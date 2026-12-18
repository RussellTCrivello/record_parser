use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rusqlite::{params, Connection};

use crate::util::{io_err, Result};

#[derive(Clone, Debug)]
pub struct PipelineConfig {
    pub workers: usize,
    pub queue_capacity: usize,
    pub shutdown_timeout_ms: u64,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        PipelineConfig {
            workers: 0,
            queue_capacity: 128,
            shutdown_timeout_ms: 5000,
        }
    }
}

struct ControlInner {
    paused: bool,
    cancel: bool,
    conn: Option<Arc<Mutex<Connection>>>,
    job_id: i64,
    last_refresh: Instant,
}

/// Shared pause/cancel state. The database is the control plane, so a second
/// process can pause or cancel a running scan without sharing memory.
#[derive(Clone)]
pub struct ControlState {
    inner: Arc<(Mutex<ControlInner>, Condvar)>,
}

impl ControlState {
    pub fn new(conn: Option<Arc<Mutex<Connection>>>, job_id: i64) -> Self {
        ControlState {
            inner: Arc::new((
                Mutex::new(ControlInner {
                    paused: false,
                    cancel: false,
                    conn,
                    job_id,
                    last_refresh: Instant::now() - Duration::from_secs(1),
                }),
                Condvar::new(),
            )),
        }
    }

    fn refresh(&self) {
        // Lock-order rule: the control mutex is never held while locking the
        // database connection. Snapshot what the query needs, drop the lock,
        // query, then re-acquire to apply the result. (Holding the control
        // lock across the query deadlocked against workers that held the
        // connection lock while waiting for progress/control state.)
        let (conn, job_id) = {
            let (lock, _) = &*self.inner;
            let inner = lock.lock().unwrap_or_else(|e| e.into_inner());
            if inner.last_refresh.elapsed() < Duration::from_millis(400) {
                return;
            }
            match inner.conn.clone() {
                Some(c) => (c, inner.job_id),
                None => return,
            }
        };
        let state: Option<i64> = conn
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .query_row(
                "SELECT state FROM processing_jobs WHERE id = ?1",
                params![job_id],
                |r| r.get(0),
            )
            .ok();
        let (lock, _) = &*self.inner;
        let mut inner = lock.lock().unwrap_or_else(|e| e.into_inner());
        inner.last_refresh = Instant::now();
        match state {
            Some(3) => inner.paused = true,
            Some(4) | Some(5) => {
                inner.cancel = true;
                inner.paused = false;
            }
            Some(0) => inner.paused = false,
            _ => {}
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.refresh();
        let (lock, _) = &*self.inner;
        lock.lock().unwrap_or_else(|e| e.into_inner()).cancel
    }

    pub fn wait_if_paused(&self) -> Result<()> {
        loop {
            self.refresh();
            let (lock, cvar) = &*self.inner;
            let inner = lock.lock().unwrap_or_else(|e| e.into_inner());
            if inner.cancel {
                return Err(io_err("job cancelled"));
            }
            if !inner.paused {
                return Ok(());
            }
            let (guard, _) = cvar
                .wait_timeout(inner, Duration::from_millis(250))
                .unwrap_or_else(|e| e.into_inner());
            drop(guard);
        }
    }

}

/// Exact accounting for one pipeline run. Invariants (asserted by the
/// regression tests): every job is in exactly one bucket --
/// `submitted_total == submitted + never_submitted()`,
/// `submitted == received + left_in_queue()`,
/// `received == handed_to_worker() + discarded`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PipelineStats {
    /// Jobs handed to `run` in total.
    pub submitted_total: usize,
    /// Jobs actually sent into the channel before the producer stopped
    /// (cancellation or channel disconnect).
    pub submitted: usize,
    /// Jobs received by a worker thread from the channel.
    pub received: usize,
    /// Jobs received by a worker but then abandoned because the job was
    /// cancelled before the worker closure ran. Counted, never lost silently.
    pub discarded: usize,
}

impl PipelineStats {
    /// Jobs the worker closure actually processed (successfully or not;
    /// per-job outcomes are the closure's business).
    pub fn handed_to_worker(&self) -> usize {
        self.received.saturating_sub(self.discarded)
    }

    /// Jobs still buffered in the channel when all workers exited
    /// (only non-zero when the run was cut short).
    pub fn left_in_queue(&self) -> usize {
        self.submitted.saturating_sub(self.received)
    }

    /// Jobs the producer never sent (cancellation stopped it first).
    pub fn never_submitted(&self) -> usize {
        self.submitted_total.saturating_sub(self.submitted)
    }
}

/// Run a bounded producer/worker pipeline. The channel capacity is the
/// backpressure mechanism: producers block instead of materializing all work.
pub fn run<F>(
    jobs: Vec<(PathBuf, [u8; 32])>,
    config: PipelineConfig,
    control: ControlState,
    worker: F,
) -> Result<PipelineStats>
where
    F: Fn((PathBuf, [u8; 32])) + Send + Sync + 'static,
{
    let worker = Arc::new(worker);
    let (sender, receiver) = sync_channel::<(PathBuf, [u8; 32])>(config.queue_capacity.max(1));
    let receiver = Arc::new(Mutex::new(receiver));
    let active = Arc::new(AtomicUsize::new(0));
    let received = Arc::new(AtomicUsize::new(0));
    let discarded = Arc::new(AtomicUsize::new(0));
    // 0 workers = all available cores (falls back to 4 when the core count
    // cannot be determined). Explicit counts are clamped to a sane maximum
    // so a stray huge value cannot exhaust thread stacks.
    let worker_count = if config.workers == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
    } else {
        config.workers.min(1024)
    };
    let mut handles = Vec::new();

    for _ in 0..worker_count {
        let receiver = receiver.clone();
        let worker = worker.clone();
        let control = control.clone();
        let active = active.clone();
        let received = received.clone();
        let discarded = discarded.clone();
        handles.push(thread::Builder::new().spawn(move || {
            loop {
                if control.is_cancelled() {
                    break;
                }
                let job = { receiver.lock().unwrap_or_else(|e| e.into_inner()).recv() };
                let (path, fingerprint) = match job {
                    Ok(value) => value,
                    Err(_) => break,
                };
                received.fetch_add(1, Ordering::Relaxed);
                active.fetch_add(1, Ordering::Relaxed);
                if control.wait_if_paused().is_err() {
                    // Cancelled after receiving this job: account it as
                    // discarded (never silently lost) and stop consuming.
                    discarded.fetch_add(1, Ordering::Relaxed);
                    active.fetch_sub(1, Ordering::Relaxed);
                    break;
                }
                worker((path, fingerprint));
                active.fetch_sub(1, Ordering::Relaxed);
            }
        })?);
    }

    // The producing thread must not keep a Receiver clone alive: if every
    // worker exits (e.g. cancellation) while the producer is blocked in
    // `send` on a full queue, the channel would never disconnect and the
    // blocked send would hang forever. Dropping our clone here means the
    // Receiver is owned only by workers, so their exit disconnects the
    // channel and unblocks the producer with an error.
    drop(receiver);

    let submitted_total = jobs.len();
    let mut submitted = 0usize;
    for (path, fingerprint) in jobs {
        if control.is_cancelled() {
            break;
        }
        if sender.send((path, fingerprint)).is_err() {
            break;
        }
        submitted += 1;
    }
    if crate::ingest::trace_enabled() {
        eprintln!(
            "[trace] pipeline_producer submitted={}/{} received={} active={}",
            submitted,
            submitted_total,
            received.load(Ordering::Relaxed),
            active.load(Ordering::Relaxed)
        );
    }
    drop(sender);

    let deadline = Instant::now() + Duration::from_millis(config.shutdown_timeout_ms);
    while active.load(Ordering::Relaxed) > 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    if active.load(Ordering::Relaxed) > 0 {
        eprintln!("warning: worker shutdown timeout reached; waiting for current jobs");
    }
    for handle in handles {
        let _ = handle.join();
    }
    let stats = PipelineStats {
        submitted_total,
        submitted,
        received: received.load(Ordering::Relaxed),
        discarded: discarded.load(Ordering::Relaxed),
    };
    if crate::ingest::trace_enabled() {
        eprintln!(
            "[trace] pipeline_done submitted={}/{} received={} discarded_after_recv={} handed_to_worker={} left_in_queue={}",
            stats.submitted,
            stats.submitted_total,
            stats.received,
            stats.discarded,
            stats.handed_to_worker(),
            stats.left_in_queue()
        );
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::path::Path;
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    /// Unique temp dir per test; removed on drop (best effort).
    struct TestDir(PathBuf);

    impl TestDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "datavault-pipeline-test-{}-{}-{}",
                std::process::id(),
                tag,
                n
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            TestDir(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct ControlDb {
        #[allow(dead_code)]
        dir: TestDir,
        db_path: PathBuf,
        control: ControlState,
    }

    /// Fresh control-plane DB with one job row (id=1, state=0 running) and a
    /// ControlState connected to it, mirroring cross-process control: tests
    /// flip the row through separate short-lived connections.
    fn setup(tag: &str) -> ControlDb {
        let dir = TestDir::new(tag);
        let db_path = dir.path().join("control.db");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch("PRAGMA journal_mode=WAL;").unwrap();
        conn.execute(
            "CREATE TABLE processing_jobs (id INTEGER PRIMARY KEY, state INTEGER NOT NULL)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO processing_jobs(id, state) VALUES (1, 0)",
            [],
        )
        .unwrap();
        drop(conn);
        let control_conn = Connection::open(&db_path).unwrap();
        control_conn
            .busy_timeout(Duration::from_secs(5))
            .unwrap();
        let control = ControlState::new(Some(Arc::new(Mutex::new(control_conn))), 1);
        ControlDb {
            dir,
            db_path,
            control,
        }
    }

    fn set_state(db: &ControlDb, state: i64) {
        let conn = Connection::open(&db.db_path).unwrap();
        conn.busy_timeout(Duration::from_secs(5)).unwrap();
        conn.execute(
            "UPDATE processing_jobs SET state = ?1 WHERE id = 1",
            params![state],
        )
        .unwrap();
    }

    fn make_jobs(n: usize) -> Vec<(PathBuf, [u8; 32])> {
        (0..n)
            .map(|i| {
                (
                    PathBuf::from(format!("job-{i:05}")),
                    [(i & 0xff) as u8; 32],
                )
            })
            .collect()
    }

    fn cfg(workers: usize, cap: usize) -> PipelineConfig {
        PipelineConfig {
            workers,
            queue_capacity: cap,
            shutdown_timeout_ms: 5000,
        }
    }

    /// Run the pipeline on a helper thread and return the report channel.
    /// Tests collect it with a bounded wait, so a hang regression (e.g. the
    /// producer blocked forever on a full queue after cancel) fails the test
    /// instead of hanging the whole suite.
    fn spawn_run<F>(
        jobs: Vec<(PathBuf, [u8; 32])>,
        config: PipelineConfig,
        control: ControlState,
        worker: F,
    ) -> mpsc::Receiver<Result<PipelineStats>>
    where
        F: Fn((PathBuf, [u8; 32])) + Send + Sync + 'static,
    {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let r = run(jobs, config, control, worker);
            let _ = tx.send(r);
        });
        rx
    }

    fn await_stats(
        rx: &mpsc::Receiver<Result<PipelineStats>>,
        timeout: Duration,
    ) -> PipelineStats {
        match rx.recv_timeout(timeout) {
            Ok(Ok(stats)) => stats,
            Ok(Err(e)) => panic!("pipeline returned error: {e}"),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                panic!("pipeline did not finish within {timeout:?} -- possible hang regression")
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                panic!("pipeline thread died without reporting")
            }
        }
    }

    /// The accounting identities every run must satisfy, cancelled or not:
    /// no job may be double-counted or vanish from the books.
    fn assert_accounting(stats: &PipelineStats) {
        assert_eq!(
            stats.submitted_total,
            stats.submitted + stats.never_submitted(),
            "total = submitted + never_submitted: {stats:?}"
        );
        assert_eq!(
            stats.submitted,
            stats.received + stats.left_in_queue(),
            "submitted = received + left_in_queue: {stats:?}"
        );
        assert_eq!(
            stats.received,
            stats.handed_to_worker() + stats.discarded,
            "received = handed_to_worker + discarded: {stats:?}"
        );
    }

    type Recorder = Arc<Mutex<HashSet<PathBuf>>>;

    fn recorder() -> (Recorder, impl Fn((PathBuf, [u8; 32])) + Send + Sync) {
        let seen: Recorder = Arc::new(Mutex::new(HashSet::new()));
        let s = seen.clone();
        (
            seen,
            move |(p, _): (PathBuf, [u8; 32])| {
                s.lock().unwrap().insert(p);
            },
        )
    }

    /// Recorder closure with a per-job delay, returning invocation count.
    fn slow_recorder(
        delay: Duration,
    ) -> (
        Recorder,
        Arc<AtomicUsize>,
        impl Fn((PathBuf, [u8; 32])) + Send + Sync,
    ) {
        let seen: Recorder = Arc::new(Mutex::new(HashSet::new()));
        let calls = Arc::new(AtomicUsize::new(0));
        let s = seen.clone();
        let c = calls.clone();
        (
            seen,
            calls,
            move |(p, _): (PathBuf, [u8; 32])| {
                c.fetch_add(1, Ordering::Relaxed);
                thread::sleep(delay);
                s.lock().unwrap().insert(p);
            },
        )
    }

    fn wait_for<F: FnMut() -> bool>(what: &str, timeout: Duration, mut f: F) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if f() {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("timed out waiting for {what}");
    }

    #[test]
    fn full_completion_exact_accounting() {
        let db = setup("full");
        let (seen, work) = recorder();
        let rx = spawn_run(make_jobs(50), cfg(2, 4), db.control.clone(), work);
        let stats = await_stats(&rx, Duration::from_secs(20));
        assert_accounting(&stats);
        assert_eq!(stats.submitted_total, 50);
        assert_eq!(stats.submitted, 50);
        assert_eq!(stats.received, 50);
        assert_eq!(stats.discarded, 0);
        assert_eq!(stats.handed_to_worker(), 50);
        assert_eq!(stats.left_in_queue(), 0);
        assert_eq!(stats.never_submitted(), 0);
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 50, "every job processed exactly once");
        for i in 0..50 {
            assert!(seen.contains(&PathBuf::from(format!("job-{i:05}"))));
        }
    }

    #[test]
    fn empty_job_list() {
        let db = setup("empty");
        let (_seen, work) = recorder();
        let rx = spawn_run(Vec::new(), cfg(2, 4), db.control.clone(), work);
        let stats = await_stats(&rx, Duration::from_secs(10));
        assert_eq!(stats, PipelineStats::default());
    }

    #[test]
    fn zero_workers_uses_default_pool() {
        let db = setup("zeroworkers");
        let (seen, work) = recorder();
        let rx = spawn_run(make_jobs(20), cfg(0, 4), db.control.clone(), work);
        let stats = await_stats(&rx, Duration::from_secs(20));
        assert_accounting(&stats);
        assert_eq!(stats.handed_to_worker(), 20);
        assert_eq!(seen.lock().unwrap().len(), 20);
    }

    /// Regression: cancellation requested before the run starts (empty
    /// queue, nothing in flight) must terminate immediately with all work
    /// accounted as never submitted -- not processed, not lost silently.
    #[test]
    fn cancel_before_start_empty_queue() {
        let db = setup("precancel");
        set_state(&db, 4);
        let (seen, work) = recorder();
        let rx = spawn_run(make_jobs(10), cfg(2, 4), db.control.clone(), work);
        let stats = await_stats(&rx, Duration::from_secs(10));
        assert_accounting(&stats);
        assert_eq!(stats.submitted_total, 10);
        assert_eq!(stats.submitted, 0);
        assert_eq!(stats.received, 0);
        assert_eq!(stats.handed_to_worker(), 0);
        assert_eq!(stats.discarded, 0);
        assert!(seen.lock().unwrap().is_empty());
    }

    /// Regression (the original hang): cancel while the producer is blocked
    /// on a FULL bounded queue and both workers are busy. Workers exit on
    /// cancel, the channel disconnects, and the blocked send must unblock.
    /// Before the fix this hung forever.
    #[test]
    fn cancel_with_full_queue_unblocks_producer() {
        let db = setup("fullq");
        let (seen, _calls, work) = slow_recorder(Duration::from_millis(60));
        let rx = spawn_run(make_jobs(120), cfg(2, 2), db.control.clone(), work);
        thread::sleep(Duration::from_millis(500));
        set_state(&db, 4);
        let stats = await_stats(&rx, Duration::from_secs(20));
        assert_accounting(&stats);
        let handed = seen.lock().unwrap().len();
        assert_eq!(handed, stats.handed_to_worker(), "closure saw every handed job exactly once: {stats:?}");
        assert!(handed < 120, "cancel must stop new work, handed={handed}");
        assert!(stats.never_submitted() > 0, "producer must have stopped submitting: {stats:?}");
    }

    /// Cancellation landing while jobs sit buffered in the queue (workers
    /// busy): buffered jobs are left_in_queue, never silently dropped from
    /// the accounting, and no extra job is started after the in-flight ones.
    #[test]
    fn cancel_with_buffered_queue() {
        let db = setup("buffered");
        let (seen, calls, work) = slow_recorder(Duration::from_millis(600));
        let rx = spawn_run(make_jobs(6), cfg(2, 16), db.control.clone(), work);
        wait_for("both workers busy", Duration::from_secs(10), || {
            calls.load(Ordering::Relaxed) >= 2
        });
        thread::sleep(Duration::from_millis(150));
        set_state(&db, 4);
        let stats = await_stats(&rx, Duration::from_secs(20));
        assert_accounting(&stats);
        assert_eq!(stats.submitted, 6, "producer had already buffered all jobs: {stats:?}");
        // Both in-flight jobs complete. The shared 400ms control-refresh
        // throttle can mask the cancel flag for one extra receive per
        // worker, so handed may be up to 2 + workers; it must never reach
        // the full backlog, and every started job must be accounted.
        let handed = stats.handed_to_worker();
        assert!(handed >= 2 && handed <= 4, "in-flight (+throttle grace) only: {stats:?}");
        assert_eq!(seen.lock().unwrap().len(), handed);
    }

    /// Pause during processing freezes the invocation count; resume drains
    /// the whole backlog with zero loss and zero duplicates.
    #[test]
    fn pause_then_resume_no_loss() {
        let db = setup("pause");
        // Workload (~3s at 2 workers) must dwarf the ~400ms control-refresh
        // lag, or the pause would land after everything already finished.
        let (seen, calls, work) = slow_recorder(Duration::from_millis(15));
        let rx = spawn_run(make_jobs(400), cfg(2, 4), db.control.clone(), work);
        wait_for("processing started", Duration::from_secs(10), || {
            calls.load(Ordering::Relaxed) > 0
        });
        set_state(&db, 3);
        // Allow the 400ms refresh throttle + 250ms poll to settle, then
        // sample twice: while paused the count must not move.
        thread::sleep(Duration::from_millis(1500));
        let c1 = calls.load(Ordering::Relaxed);
        thread::sleep(Duration::from_millis(1200));
        let c2 = calls.load(Ordering::Relaxed);
        assert_eq!(c1, c2, "no job may be processed while paused (c1={c1}, c2={c2})");
        assert!(c1 > 0 && c1 < 400, "paused mid-stream, c1={c1}");
        assert!(
            matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)),
            "pipeline must not finish while paused"
        );
        set_state(&db, 0);
        let stats = await_stats(&rx, Duration::from_secs(30));
        assert_accounting(&stats);
        assert_eq!(stats.submitted, 400);
        assert_eq!(stats.handed_to_worker(), 400);
        assert_eq!(stats.discarded, 0, "resume must not discard received work");
        assert_eq!(calls.load(Ordering::Relaxed), 400);
        assert_eq!(seen.lock().unwrap().len(), 400, "every job exactly once after resume");
    }

    /// Cancel while paused: workers parked in wait_if_paused must exit
    /// promptly (the original code could strand them), with exact accounting.
    #[test]
    fn cancel_while_paused() {
        let db = setup("pausecancel");
        // ~3s of work at 2 workers so pause/cancel land mid-stream.
        let (seen, calls, work) = slow_recorder(Duration::from_millis(30));
        let rx = spawn_run(make_jobs(200), cfg(2, 4), db.control.clone(), work);
        wait_for("processing started", Duration::from_secs(10), || {
            calls.load(Ordering::Relaxed) > 0
        });
        set_state(&db, 3);
        thread::sleep(Duration::from_millis(1200));
        set_state(&db, 4);
        let stats = await_stats(&rx, Duration::from_secs(20));
        assert_accounting(&stats);
        assert_eq!(seen.lock().unwrap().len(), stats.handed_to_worker(), "{stats:?}");
        assert!(stats.handed_to_worker() < 200, "cancel while paused must stop completion: {stats:?}");
    }
}


