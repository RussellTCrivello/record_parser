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
            let mut inner = lock.lock().unwrap_or_else(|e| e.into_inner());
            if inner.last_refresh.elapsed() < Duration::from_millis(400) {
                return;
            }
            inner.last_refresh = Instant::now();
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

/// Run a bounded producer/worker pipeline. The channel capacity is the
/// backpressure mechanism: producers block instead of materializing all work.
pub fn run<F>(
    jobs: Vec<(PathBuf, [u8; 32])>,
    config: PipelineConfig,
    control: ControlState,
    worker: F,
) -> Result<()>
where
    F: Fn((PathBuf, [u8; 32])) + Send + Sync + 'static,
{
    let worker = Arc::new(worker);
    let (sender, receiver) = sync_channel::<(PathBuf, [u8; 32])>(config.queue_capacity.max(1));
    let receiver = Arc::new(Mutex::new(receiver));
    let active = Arc::new(AtomicUsize::new(0));
    let received = Arc::new(AtomicUsize::new(0));
    let discarded = Arc::new(AtomicUsize::new(0));
    let worker_count = if config.workers == 0 { 4 } else { config.workers };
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
    if crate::ingest::trace_enabled() {
        let recv = received.load(Ordering::Relaxed);
        let disc = discarded.load(Ordering::Relaxed);
        eprintln!(
            "[trace] pipeline_done submitted={}/{} received={} discarded_after_recv={} handed_to_worker={} left_in_queue={}",
            submitted,
            submitted_total,
            recv,
            disc,
            recv.saturating_sub(disc),
            submitted.saturating_sub(recv)
        );
    }
    Ok(())
}

