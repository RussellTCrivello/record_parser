//! Permanent end-to-end regression tests for the scan pipeline.
//!
//! These drive the real `datavault` binary across processes (scan in one
//! process, control from another), exactly like the manual reproductions
//! that found the original defects:
//!   * cancel with a full bounded queue hung the scan forever (producer
//!     blocked in `send`; job stuck in `cancel_requested`);
//!   * mid-file cancels were recorded as per-file processing errors;
//!   * `files_seen` stayed 0 for the whole run (written only at finalize);
//!   * reprocessing a known file failed with "no such table: record_fields";
//!   * a scan cancelled before any file was seen was misreported as a
//!     zero-match scan (exit 2) instead of a user-requested cancellation
//!     (exit 0) -- a genuine zero-match scan still exits 2.
//!
//! Every wait is bounded: a hang regression fails the test (child killed)
//! instead of hanging the suite. Assertions are on database state, not on
//! console text.

use rusqlite::{params, Connection};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------- helpers

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "datavault-e2e-{}-{}-{}",
            std::process::id(),
            tag,
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }
    fn path(&self) -> &Path {
        &self.0
    }
    fn sub(&self, name: &str) -> PathBuf {
        let p = self.0.join(name);
        fs::create_dir_all(&p).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// One delimited line per record; record counts are exact by construction.
fn write_corpus(dir: &Path, files: usize, lines_each: usize) {
    for i in 0..files {
        let mut content = String::with_capacity(lines_each * 48);
        for l in 0..lines_each {
            content.push_str(&format!(
                "2024-01-01T00:{:02}:{:02}Z,10.0.0.1,user{},action{}\n",
                (l / 60) % 60,
                l % 60,
                i,
                l
            ));
        }
        fs::write(dir.join(format!("f{i:04}.log")), content).unwrap();
    }
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_datavault")
}

struct ScanHandle {
    child: Child,
    _out: fs::File,
    _err: fs::File,
}

fn spawn_scan(vault: &Path, corpus: &Path, logdir: &Path, extra: &[&str]) -> ScanHandle {
    let out = fs::File::create(logdir.join("scan.out")).unwrap();
    let err = fs::File::create(logdir.join("scan.err")).unwrap();
    let child = Command::new(bin())
        .arg("--vault")
        .arg(vault)
        .arg("scan")
        .arg(corpus)
        .args(extra)
        .stdout(Stdio::from(out.try_clone().unwrap()))
        .stderr(Stdio::from(err.try_clone().unwrap()))
        .spawn()
        .expect("spawn datavault scan");
    ScanHandle {
        child,
        _out: out,
        _err: err,
    }
}

fn wait_exit(child: &mut Child, timeout: Duration, what: &str) -> ExitStatus {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait().expect("try_wait") {
            Some(status) => return status,
            None => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("{what}: process did not exit within {timeout:?} (hang regression?)");
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

fn control(vault: &Path, job_id: i64, flag: &str) {
    let out = Command::new(bin())
        .arg("--vault")
        .arg(vault)
        .arg("control")
        .arg("--job")
        .arg(job_id.to_string())
        .arg(flag)
        .output()
        .expect("run control");
    assert!(
        out.status.success(),
        "control {flag} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn db(vault: &Path) -> Connection {
    let conn = Connection::open(vault.join("vault.db")).unwrap();
    conn.busy_timeout(Duration::from_secs(10)).unwrap();
    conn
}

#[derive(Clone, Copy, Debug)]
struct JobRow {
    state: i64,
    files_seen: i64,
    files_done: i64,
    records_done: i64,
    finished: bool,
}

fn job_row(conn: &Connection, id: i64) -> JobRow {
    conn.query_row(
        "SELECT state, files_seen, files_done, records_done, finished_at IS NOT NULL
         FROM processing_jobs WHERE id = ?1",
        params![id],
        |r| {
            Ok(JobRow {
                state: r.get(0)?,
                files_seen: r.get(1)?,
                files_done: r.get(2)?,
                records_done: r.get(3)?,
                finished: r.get(4)?,
            })
        },
    )
    .unwrap_or_else(|_| panic!("job {id} not found"))
}

fn latest_job(conn: &Connection) -> i64 {
    conn.query_row("SELECT COALESCE(MAX(id), 0) FROM processing_jobs", [], |r| {
        r.get(0)
    })
    .unwrap()
}

fn try_latest_job(conn: &Connection) -> Option<i64> {
    conn.query_row("SELECT COALESCE(MAX(id), 0) FROM processing_jobs", [], |r| {
        r.get::<_, i64>(0)
    })
    .ok()
    .filter(|id| *id > 0)
}

fn scalar(conn: &Connection, sql: &str, ps: &[&dyn rusqlite::ToSql]) -> i64 {
    conn.query_row(sql, rusqlite::params_from_iter(ps.iter().copied()), |r| {
        r.get(0)
    })
    .unwrap()
}

fn count_where(conn: &Connection, sql: &str) -> i64 {
    scalar(conn, sql, &[])
}

fn dup_groups(conn: &Connection) -> i64 {
    count_where(
        conn,
        "SELECT COUNT(*) FROM (SELECT 1 FROM record_index \
         GROUP BY source_id, line_no HAVING COUNT(*) > 1)",
    )
}

fn integrity_ok(conn: &Connection) -> bool {
    let s: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    s == "ok"
}

fn wait_until<F: FnMut(&Connection) -> bool>(what: &str, timeout: Duration, conn: &Connection, mut f: F) {
    let deadline = Instant::now() + timeout;
    loop {
        if f(conn) {
            return;
        }
        if Instant::now() >= deadline {
            panic!("timed out after {timeout:?} waiting for {what}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn wait_job_exists(vault: &Path, what: &str, timeout: Duration) -> (Connection, i64) {
    // The scan process creates the vault directory/DB/schema asynchronously;
    // tolerate CannotOpen / missing-table until the job row appears.
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(conn) = Connection::open(vault.join("vault.db")) {
            let _ = conn.busy_timeout(Duration::from_secs(10));
            if let Some(id) = try_latest_job(&conn) {
                return (conn, id);
            }
        }
        if Instant::now() >= deadline {
            panic!("timed out after {timeout:?} waiting for job row ({what})");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn scan_to_completion(vault: &Path, corpus: &Path, logdir: &Path, timeout: Duration) -> i64 {
    let mut h = spawn_scan(vault, corpus, logdir, &["-j", "2", "--queue-capacity", "4"]);
    let status = wait_exit(&mut h.child, timeout, "scan");
    assert!(status.success(), "scan exited with {status}");
    let conn = db(vault);
    latest_job(&conn)
}

// ------------------------------------------------------------------- tests

/// The full manual-repro cycle, permanently: pause mid-processing (count
/// freezes), resume (progress continues), cancel (prompt clean exit, job
/// cancelled state 5, truthful files_seen, zero spurious errors), then a
/// fresh scan completes the vault exactly -- no duplicates, no loss.
#[test]
fn pause_resume_cancel_then_recovery_scan() {
    let tmp = TempDir::new("cycle");
    let corpus = tmp.sub("corpus");
    let vault = tmp.path().join("vault");
    let logs = tmp.sub("logs");
    let files = 24usize;
    let lines = 3000usize;
    write_corpus(&corpus, files, lines);

    let mut h = spawn_scan(&vault, &corpus, &logs, &["-j", "2", "--queue-capacity", "4"]);
    let (conn, job) = wait_job_exists(&vault, "scan start", Duration::from_secs(30));
    wait_until(
        "first files done",
        Duration::from_secs(90),
        &conn,
        |c| job_row(c, job).files_done >= 2,
    );

    control(&vault, job, "--pause");
    // Settle past the 400ms control-refresh throttle and any in-flight
    // file completion, then prove the count is frozen while paused.
    std::thread::sleep(Duration::from_secs(3));
    let f1 = job_row(&conn, job).files_done;
    std::thread::sleep(Duration::from_millis(1500));
    let f2 = job_row(&conn, job).files_done;
    assert_eq!(f1, f2, "files_done must freeze while paused (f1={f1}, f2={f2})");
    assert!(f2 < files as i64, "paused mid-scan, not already complete");

    control(&vault, job, "--resume");
    wait_until(
        "progress after resume",
        Duration::from_secs(90),
        &conn,
        |c| job_row(c, job).files_done >= f2 + 2,
    );

    control(&vault, job, "--cancel");
    let status = wait_exit(&mut h.child, Duration::from_secs(30), "cancelled scan");
    assert!(status.success(), "cancelled scan should exit 0, got {status}");

    let row = job_row(&conn, job);
    assert_eq!(row.state, 5, "job must finalize as cancelled (state 5): {row:?}");
    assert!(row.finished, "finished_at must be set on cancelled job");
    assert_eq!(row.files_seen, files as i64, "files_seen checkpointed early: {row:?}");
    assert!(row.files_done < files as i64, "cancelled job must not claim completion: {row:?}");
    assert_eq!(
        count_where(&conn, &format!("SELECT COUNT(*) FROM processing_errors WHERE job_id = {job}")),
        0,
        "mid-file cancel must not record per-file errors"
    );
    assert_eq!(
        count_where(&conn, "SELECT COUNT(*) FROM source_files WHERE status = 0"),
        row.files_done,
        "status=ok files must match the job's files_done counter"
    );

    // Recovery: a fresh scan finishes exactly the missed work.
    let job2 = scan_to_completion(&vault, &corpus, &logs, Duration::from_secs(300));
    let row2 = job_row(&conn, job2);
    assert_eq!(row2.state, 1, "recovery scan must complete: {row2:?}");
    assert_eq!(row2.files_seen, files as i64);
    assert!(row2.files_done >= 1, "recovery scan must process the missed files: {row2:?}");
    assert_eq!(
        count_where(&conn, "SELECT COUNT(*) FROM source_files WHERE status = 0"),
        files as i64
    );
    assert_eq!(
        count_where(&conn, "SELECT COUNT(*) FROM record_index"),
        (files * lines) as i64
    );
    assert_eq!(
        count_where(&conn, "SELECT COUNT(*) FROM content_objects"),
        files as i64
    );
    assert_eq!(dup_groups(&conn), 0, "no duplicate records after recovery");
    assert_eq!(
        count_where(&conn, &format!("SELECT COUNT(*) FROM processing_errors WHERE job_id = {job2}")),
        0
    );
    assert!(integrity_ok(&conn), "integrity_check must pass after recovery");
}

/// Cancel issued at the earliest possible moment (job row just created,
/// discovery/hashing phase): prompt exit, cancelled state, truthful
/// partial denominator, no records, no errors -- then a full scan works.
#[test]
fn cancel_during_early_phases() {
    let tmp = TempDir::new("earlycancel");
    let corpus = tmp.sub("corpus");
    let vault = tmp.path().join("vault");
    let logs = tmp.sub("logs");
    // Many tiny files in nested dirs: discovery + hashing take real time.
    let dirs = 40;
    let per_dir = 75usize;
    for d in 0..dirs {
        let sub = corpus.join(format!("d{d:02}"));
        fs::create_dir_all(&sub).unwrap();
        write_corpus(&sub, per_dir, 1);
    }
    let total = (dirs as usize * per_dir) as i64;

    let mut h = spawn_scan(&vault, &corpus, &logs, &["-j", "2", "--queue-capacity", "4"]);
    let (conn, job) = wait_job_exists(&vault, "job row at scan start", Duration::from_secs(30));
    control(&vault, job, "--cancel");
    let status = wait_exit(&mut h.child, Duration::from_secs(30), "early-cancelled scan");
    assert!(status.success(), "early cancel should exit 0, got {status}");

    let row = job_row(&conn, job);
    assert_eq!(row.state, 5, "early cancel finalizes cancelled: {row:?}");
    assert!(row.finished);
    assert!(row.files_seen <= total, "denominator never inflated: {row:?}");
    assert_eq!(
        count_where(&conn, &format!("SELECT COUNT(*) FROM processing_errors WHERE job_id = {job}")),
        0
    );
    let records = count_where(&conn, "SELECT COUNT(*) FROM record_index");
    assert!(records < total, "cancelled early scan must not complete all work (records={records})");

    let job2 = scan_to_completion(&vault, &corpus, &logs, Duration::from_secs(300));
    assert_eq!(job_row(&conn, job2).state, 1);
    assert_eq!(count_where(&conn, "SELECT COUNT(*) FROM source_files WHERE status = 0"), total);
    assert_eq!(count_where(&conn, "SELECT COUNT(*) FROM record_index"), total);
    assert_eq!(dup_groups(&conn), 0);
}

/// Pause requested at the earliest possible moment: processing freezes
/// (proven by stable counters), resume completes everything exactly once.
#[test]
fn pause_at_start_then_resume_completes() {
    let tmp = TempDir::new("earlypause");
    let corpus = tmp.sub("corpus");
    let vault = tmp.path().join("vault");
    let logs = tmp.sub("logs");
    let files = 16usize;
    let lines = 3000usize;
    write_corpus(&corpus, files, lines);

    let mut h = spawn_scan(&vault, &corpus, &logs, &["-j", "2", "--queue-capacity", "4"]);
    let (conn, job) = wait_job_exists(&vault, "job row at scan start", Duration::from_secs(30));
    control(&vault, job, "--pause");
    std::thread::sleep(Duration::from_secs(3));
    let r1 = job_row(&conn, job);
    std::thread::sleep(Duration::from_millis(1500));
    let r2 = job_row(&conn, job);
    assert_eq!(r1.files_done, r2.files_done, "frozen while paused: {r1:?} vs {r2:?}");
    assert_eq!(r1.records_done, r2.records_done, "no records processed while paused");
    assert!(r1.files_done < files as i64, "pause must land before completion: {r1:?}");

    control(&vault, job, "--resume");
    let status = wait_exit(&mut h.child, Duration::from_secs(300), "resumed scan");
    assert!(status.success(), "resumed scan should complete, got {status}");
    let row = job_row(&conn, job);
    assert_eq!(row.state, 1, "resumed scan completes: {row:?}");
    assert_eq!(count_where(&conn, "SELECT COUNT(*) FROM source_files WHERE status = 0"), files as i64);
    assert_eq!(count_where(&conn, "SELECT COUNT(*) FROM record_index"), (files * lines) as i64);
    assert_eq!(dup_groups(&conn), 0, "resume must not duplicate work");
}

/// Repeated scans: unchanged files are skipped (no rewrite, no duplicates);
/// a changed file is reprocessed cleanly -- regression for the stale
/// `record_fields` delete that failed every reprocess.
#[test]
fn repeated_scans_and_reprocess_after_change() {
    let tmp = TempDir::new("repeat");
    let corpus = tmp.sub("corpus");
    let vault = tmp.path().join("vault");
    let logs = tmp.sub("logs");
    write_corpus(&corpus, 6, 120);

    let job1 = scan_to_completion(&vault, &corpus, &logs, Duration::from_secs(120));
    let conn = db(&vault);
    assert_eq!(job_row(&conn, job1).state, 1);
    assert_eq!(count_where(&conn, "SELECT COUNT(*) FROM record_index"), 720);

    let job2 = scan_to_completion(&vault, &corpus, &logs, Duration::from_secs(120));
    let row2 = job_row(&conn, job2);
    assert_eq!(row2.state, 1);
    assert_eq!(row2.files_done, 0, "unchanged rescan must skip all files: {row2:?}");
    assert_eq!(count_where(&conn, "SELECT COUNT(*) FROM record_index"), 720);
    assert_eq!(dup_groups(&conn), 0);

    // Change one file: reprocess must replace (not duplicate) its records.
    let f0 = corpus.join("f0000.log");
    let mut content = fs::read_to_string(&f0).unwrap();
    for l in 0..30 {
        content.push_str(&format!("2024-01-01T01:00:{l:02}Z,10.0.0.2,bob,extra{l}\n"));
    }
    fs::write(&f0, content).unwrap();

    let job3 = scan_to_completion(&vault, &corpus, &logs, Duration::from_secs(120));
    let row3 = job_row(&conn, job3);
    assert_eq!(row3.state, 1, "reprocess scan must complete: {row3:?}");
    assert_eq!(row3.files_done, 1, "only the changed file reprocessed: {row3:?}");
    assert_eq!(row3.records_done, 150);
    assert_eq!(count_where(&conn, "SELECT COUNT(*) FROM record_index"), 750);
    assert_eq!(dup_groups(&conn), 0, "reprocess must not duplicate records");
    assert_eq!(
        count_where(&conn, &format!("SELECT COUNT(*) FROM processing_errors WHERE job_id = {job3}")),
        0,
        "reprocess must not error (record_fields regression)"
    );
    assert!(integrity_ok(&conn));
}

/// SIGKILL mid-scan: the job must NOT be marked complete (no false
/// success), and the next scan recovers to an exact, duplicate-free vault.
#[test]
fn sigkill_interruption_recovers_without_false_success() {
    let tmp = TempDir::new("sigkill");
    let corpus = tmp.sub("corpus");
    let vault = tmp.path().join("vault");
    let logs = tmp.sub("logs");
    let files = 12usize;
    let lines = 3000usize;
    write_corpus(&corpus, files, lines);

    let mut h = spawn_scan(&vault, &corpus, &logs, &["-j", "2", "--queue-capacity", "4"]);
    let (conn, job) = wait_job_exists(&vault, "scan start", Duration::from_secs(30));
    wait_until(
        "some files done before kill",
        Duration::from_secs(90),
        &conn,
        |c| job_row(c, job).files_done >= 2,
    );
    h.child.kill().expect("SIGKILL scan");
    let status = wait_exit(&mut h.child, Duration::from_secs(30), "killed scan");
    assert!(!status.success(), "killed scan must not report success");

    let row = job_row(&conn, job);
    assert!(!row.finished, "killed job must not be finalized complete: {row:?}");
    assert_ne!(row.state, 1, "killed job must not claim done state: {row:?}");

    let job2 = scan_to_completion(&vault, &corpus, &logs, Duration::from_secs(300));
    assert_eq!(job_row(&conn, job2).state, 1);
    assert_eq!(count_where(&conn, "SELECT COUNT(*) FROM source_files WHERE status = 0"), files as i64);
    assert_eq!(count_where(&conn, "SELECT COUNT(*) FROM record_index"), (files * lines) as i64);
    assert_eq!(dup_groups(&conn), 0, "recovery must not duplicate partial work");
    assert!(integrity_ok(&conn));
}

/// Exit-code contract for zero-match scans: a scan that genuinely matches no
/// files exits 2 with a clear message (and a finalized zero-file job row),
/// while a user-cancelled scan exits 0 (pinned by
/// `cancel_during_early_phases`). Regression: the cancelled-before-discovery
/// path initially shared the exit-2 branch because both had files_seen == 0.
#[test]
fn zero_match_scan_exits_2() {
    let tmp = TempDir::new("zeromatch");
    let corpus = tmp.sub("empty");
    let vault = tmp.path().join("vault");
    let logs = tmp.sub("logs");

    let mut h = spawn_scan(&vault, &corpus, &logs, &[]);
    let status = wait_exit(&mut h.child, Duration::from_secs(60), "zero-match scan");
    assert_eq!(status.code(), Some(2), "zero-match scan must exit 2, got {status}");

    let err_text = fs::read_to_string(logs.join("scan.err")).unwrap_or_default();
    assert!(
        err_text.contains("no input files matched"),
        "stderr must explain the zero-match exit: {err_text}"
    );

    let conn = db(&vault);
    let job = latest_job(&conn);
    assert!(job > 0, "zero-match scan still records its job row");
    let row = job_row(&conn, job);
    assert_eq!(row.files_seen, 0, "zero-match job files_seen: {row:?}");
    assert_eq!(row.state, 1, "zero-match job finalizes done (not cancelled): {row:?}");
    assert!(row.finished);
    assert_eq!(count_where(&conn, "SELECT COUNT(*) FROM record_index"), 0);
    assert!(integrity_ok(&conn));
}

/// Sensitive values are retained EXACTLY by default (encrypted at rest):
/// case and special characters preserved in storage, search, and export.
/// `--no-store-secrets` restores hash-only storage ([REDACTED] output), and
/// legacy hash-only rows are backfilled when the file is reprocessed.
/// Regression for the previous always-redact behavior, which discarded the
/// recovered password's exact value.
#[test]
fn password_preserved_exactly() {
    const PW: &str = "P@ss#W0rd!%xQ";
    let tmp = TempDir::new("pwexact");
    let corpus = tmp.sub("corpus");
    fs::write(
        corpus.join("a.log"),
        format!("user=alice host=example.com password={PW}\nexample.com|bob|{PW}\n"),
    )
    .unwrap();
    let logs = tmp.sub("logs");
    let run = |vault: &Path, args: &[&str]| -> (bool, String) {
        let out = Command::new(bin())
            .arg("--vault")
            .arg(vault)
            .args(args)
            .output()
            .expect("run datavault");
        (
            out.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    };

    // Default scan (no opt-in flags): retained encrypted, shown exactly.
    let vault = tmp.path().join("vault");
    let job = scan_to_completion(&vault, &corpus, &logs, Duration::from_secs(120));
    let conn = db(&vault);
    assert_eq!(job_row(&conn, job).state, 1);
    assert!(
        count_where(
            &conn,
            "SELECT COUNT(*) FROM field_dictionary
             WHERE category = 7 AND ciphertext IS NOT NULL AND display IS NULL"
        ) >= 1,
        "password must be stored encrypted (never plaintext display)"
    );

    let csv = tmp.path().join("out.csv");
    let (ok, out) = run(&vault, &["export", "--format", "csv", "--output", csv.to_str().unwrap()]);
    assert!(ok, "export failed: {out}");
    let body = fs::read_to_string(&csv).unwrap();
    assert!(body.contains(PW), "export must contain the exact password: {body}");
    assert!(!body.contains("[REDACTED]"), "default export must not redact: {body}");

    let (ok, out) = run(&vault, &["search", "--limit", "10"]);
    assert!(ok, "search failed: {out}");
    assert!(out.contains(PW), "metadata search must show the exact password: {out}");

    // Legacy hash-only rows backfill on reprocess (--force rescan).
    conn.execute(
        "UPDATE field_dictionary SET nonce = NULL, ciphertext = NULL, tag = NULL WHERE category = 7",
        [],
    )
    .unwrap();
    assert_eq!(
        count_where(&conn, "SELECT COUNT(*) FROM field_dictionary WHERE category = 7 AND ciphertext IS NOT NULL"),
        0
    );
    let mut h = spawn_scan(&vault, &corpus, &logs, &["--force", "-j", "1"]);
    let status = wait_exit(&mut h.child, Duration::from_secs(120), "force rescan");
    assert!(status.success(), "force rescan failed: {status}");
    assert!(
        count_where(&conn, "SELECT COUNT(*) FROM field_dictionary WHERE category = 7 AND ciphertext IS NOT NULL") >= 1,
        "reprocess must backfill encrypted retention into legacy rows"
    );

    // Opt-out: --no-store-secrets keeps hashes only and redacts output.
    let vault2 = tmp.path().join("vault2");
    let mut h = spawn_scan(&vault2, &corpus, &logs, &["--no-store-secrets", "-j", "1"]);
    let status = wait_exit(&mut h.child, Duration::from_secs(120), "no-store scan");
    assert!(status.success(), "no-store scan failed: {status}");
    let conn2 = db(&vault2);
    assert_eq!(
        count_where(&conn2, "SELECT COUNT(*) FROM field_dictionary WHERE category = 7 AND ciphertext IS NOT NULL"),
        0,
        "opt-out scan must not retain sensitive values"
    );
    let csv2 = tmp.path().join("out2.csv");
    let (ok, out) = run(&vault2, &["export", "--format", "csv", "--output", csv2.to_str().unwrap()]);
    assert!(ok, "opt-out export failed: {out}");
    let body2 = fs::read_to_string(&csv2).unwrap();
    assert!(!body2.contains(PW), "opt-out export must not contain the password");
    assert!(body2.contains("[REDACTED]"), "opt-out export must redact: {body2}");

    // Content search over retained paths also shows the line verbatim.
    let vault3 = tmp.path().join("vault3");
    let mut h = spawn_scan(
        &vault3,
        &corpus,
        &logs,
        &["--mode", "reference", "--keep-source-paths", "-j", "1"],
    );
    let status = wait_exit(&mut h.child, Duration::from_secs(120), "reference scan");
    assert!(status.success(), "reference scan failed: {status}");
    let (ok, out) = run(&vault3, &["search", "--pattern", "alice", "--limit", "3"]);
    assert!(ok, "content search failed: {out}");
    assert!(out.contains(PW), "content search must show the exact line: {out}");
}

/// Export consolidation: repeated categories in one record (two URLs, two
/// emails) land in a SINGLE uniquely-named column with values joined by
/// " | " (exact duplicates collapse) -- never url_2/email_2 overflow
/// columns, and never duplicate header names. Legacy overflow names given
/// via --columns fold back to their category.
#[test]
fn export_single_column_per_category() {
    let tmp = TempDir::new("exportcols");
    let corpus = tmp.sub("corpus");
    fs::write(
        corpus.join("a.log"),
        "INFO user=alice email=alice@one.example email=bob@two.example url=https://one.example/a url=https://two.example/b\n\
         INFO user=bob email=carol@one.example url=https://one.example/a url=https://one.example/a\n",
    )
    .unwrap();
    let vault = tmp.path().join("vault");
    let logs = tmp.sub("logs");
    let job = scan_to_completion(&vault, &corpus, &logs, Duration::from_secs(120));
    let conn = db(&vault);
    assert_eq!(job_row(&conn, job).state, 1);

    let run = |args: &[&str]| -> (bool, String) {
        let out = Command::new(bin())
            .arg("--vault")
            .arg(&vault)
            .args(args)
            .output()
            .expect("run datavault");
        (
            out.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    };

    let csv_path = tmp.path().join("out.csv");
    let (ok, out) = run(&["export", "--format", "csv", "--output", csv_path.to_str().unwrap()]);
    assert!(ok, "export failed: {out}");
    let body = fs::read_to_string(&csv_path).unwrap();
    let body = body.trim_start_matches('\u{feff}');
    let mut lines = body.lines();
    let header: Vec<&str> = lines.next().expect("header").split(',').collect();
    let unique: std::collections::HashSet<&&str> = header.iter().collect();
    assert_eq!(header.len(), unique.len(), "duplicate column names: {header:?}");
    assert!(header.contains(&"url"), "missing url column: {header:?}");
    assert!(header.contains(&"email"), "missing email column: {header:?}");
    assert!(
        !header.iter().any(|c| c.ends_with("_2") || c.ends_with("_3")),
        "overflow columns present: {header:?}"
    );
    let url_idx = header.iter().position(|c| *c == "url").unwrap();
    let email_idx = header.iter().position(|c| *c == "email").unwrap();
    let line_idx = header.iter().position(|c| *c == "line").unwrap();
    let mut by_line: std::collections::HashMap<&str, Vec<&str>> = std::collections::HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let cells: Vec<&str> = line.split(',').collect();
        by_line.insert(cells[line_idx], cells);
    }
    let row1 = &by_line["1"];
    assert_eq!(row1[url_idx], "https://one.example/a | https://two.example/b");
    assert_eq!(row1[email_idx], "alice@one.example | bob@two.example");
    let row2 = &by_line["2"];
    assert_eq!(row2[url_idx], "https://one.example/a", "exact duplicates must collapse");

    // Legacy overflow column names fold back to their category and dedupe.
    let csv2 = tmp.path().join("out2.csv");
    let (ok, out) = run(&[
        "export",
        "--format",
        "csv",
        "--output",
        csv2.to_str().unwrap(),
        "--columns",
        "url_2,email,url",
    ]);
    assert!(ok, "legacy-columns export failed: {out}");
    let body2 = fs::read_to_string(&csv2).unwrap();
    let first = body2.trim_start_matches('\u{feff}').lines().next().unwrap();
    let header2: Vec<&str> = first.split(',').collect();
    assert_eq!(header2, vec!["url", "email"], "legacy columns must normalize uniquely");
}

/// --rate-limit caps aggregate throughput (the adjustable processing-speed
/// control): a scan that finishes in well under a second unlimited must
/// take proportionally longer, while indexing exactly the same records.
#[test]
fn rate_limit_caps_throughput() {
    let tmp = TempDir::new("ratelimit");
    let corpus = tmp.sub("corpus");
    let logs = tmp.sub("logs");
    write_corpus(&corpus, 4, 1000); // 4000 records
    let vault = tmp.path().join("vault");
    let started = Instant::now();
    let mut h = spawn_scan(&vault, &corpus, &logs, &["--rate-limit", "1000"]);
    let status = wait_exit(&mut h.child, Duration::from_secs(120), "rate-limited scan");
    let elapsed = started.elapsed();
    assert!(status.success(), "rate-limited scan failed: {status}");
    // 4000 records at 1000/s with a 1000-token burst takes ~3s; assert a
    // conservative lower bound (loaded machines only make it slower).
    assert!(
        elapsed >= Duration::from_millis(1500),
        "rate limit not enforced: {elapsed:?}"
    );
    let conn = db(&vault);
    assert_eq!(count_where(&conn, "SELECT COUNT(*) FROM record_index"), 4000);
    assert_eq!(count_where(&conn, "SELECT COUNT(*) FROM processing_errors"), 0);
}

// ------------------------------------------------- intra-file chunked pass

/// Intra-file chunked analysis (DATAVAULT_CHUNK_BYTES) must be
/// observationally identical to the serial pass: exact line_count, equal
/// record counts, byte-identical exports modulo record_id (whose value
/// depends on arrival order of the chunks), and both vaults verify PASS.
#[test]
fn chunked_analysis_parity_with_serial() {
    let tmp = TempDir::new("chunkparity");
    let corpus = tmp.sub("corpus");

    // One ~3.6 MB file, exactly 60,000 lines: text records, binary-ish
    // junk, empty lines, CRLF, UTF-8, and exact duplicates (same content
    // at two line numbers). Every line ends with \n so counts are exact.
    let mut big = String::new();
    for i in 0..60_000u32 {
        match i % 7 {
            0 => big.push_str(&format!(
                "INFO user=u{i} email=u{i}@example.com host=host{i}\n"
            )),
            1 => big.push_str(&format!(
                "\u{1}BINARY\u{1} blob={} seq={}\n",
                i % 997,
                i
            )),
            2 => big.push('\n'),
            3 => big.push_str(&format!(
                "CRLF record id={} value=\"quoted, text\"\r\n",
                i
            )),
            4 => big.push_str(&format!("UTF8 héllo wörld {i} — ✓\n")),
            5 => {
                let j = i - 5;
                big.push_str(&format!(
                    "INFO user=u{j} email=u{j}@example.com host=host{j}\n"
                ));
            }
            _ => big.push_str(&format!("garbage line {i} ##$%^&*\n")),
        }
    }
    assert_eq!(big.lines().count(), 60_000, "corpus sanity");
    fs::write(corpus.join("big.log"), &big).unwrap();

    let scan = |vault: &Path, logdir: &Path, chunk: &str| {
        let out_f = fs::File::create(logdir.join("scan.out")).unwrap();
        let err_f = fs::File::create(logdir.join("scan.err")).unwrap();
        let mut child = Command::new(bin())
            .arg("--vault")
            .arg(vault)
            .arg("scan")
            .arg(&corpus)
            .env("DATAVAULT_CHUNK_BYTES", chunk)
            .stdout(Stdio::from(out_f.try_clone().unwrap()))
            .stderr(Stdio::from(err_f.try_clone().unwrap()))
            .spawn()
            .expect("spawn parity scan");
        let status = wait_exit(&mut child, Duration::from_secs(300), "parity scan");
        assert!(status.success(), "scan (chunk={chunk}) exited {status}");
    };

    let vault_c = tmp.path().join("vault_chunked");
    let vault_s = tmp.path().join("vault_serial");
    scan(&vault_c, &tmp.sub("logs_c"), "65536"); // ~55 chunks
    scan(&vault_s, &tmp.sub("logs_s"), "0"); // serial (disabled)

    // exact line counts on both sides, equal record counts
    let conn_c = db(&vault_c);
    let conn_s = db(&vault_s);
    for conn in [&conn_c, &conn_s] {
        assert_eq!(
            count_where(conn, "SELECT COALESCE(SUM(line_count), 0) FROM source_files"),
            60_000,
            "line_count must equal the exact number of lines"
        );
    }
    let rec_c = count_where(&conn_c, "SELECT COUNT(*) FROM record_index");
    let rec_s = count_where(&conn_s, "SELECT COUNT(*) FROM record_index");
    assert!(rec_c > 0, "no records ingested");
    assert_eq!(rec_c, rec_s, "record counts differ");
    assert_eq!(
        job_row(&conn_c, latest_job(&conn_c)).records_done,
        job_row(&conn_s, latest_job(&conn_s)).records_done,
        "job records_done differs"
    );
    drop(conn_c);
    drop(conn_s);

    // byte-identical exports after dropping record_id (insertion order)
    let export_sorted = |vault: &Path, csv: &Path| -> Vec<String> {
        let out = Command::new(bin())
            .arg("--vault")
            .arg(vault)
            .arg("export")
            .arg("--format")
            .arg("csv")
            .arg("--limit")
            .arg("10000000")
            .arg("--output")
            .arg(csv)
            .output()
            .expect("export");
        assert!(
            out.status.success(),
            "export failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let body = fs::read_to_string(csv).unwrap();
        let body = body.trim_start_matches('\u{feff}');
        let mut rows: Vec<String> = body
            .lines()
            .skip(1) // header
            .filter(|l| !l.is_empty())
            .map(|l| {
                l.split_once(',')
                    .map(|(_, rest)| rest.to_string())
                    .unwrap_or_else(|| l.to_string())
            })
            .collect();
        rows.sort();
        rows
    };
    let rows_c = export_sorted(&vault_c, &tmp.path().join("chunked.csv"));
    let rows_s = export_sorted(&vault_s, &tmp.path().join("serial.csv"));
    assert!(!rows_c.is_empty(), "no exported rows");
    assert_eq!(rows_c.len(), rows_s.len(), "export row counts differ");
    assert_eq!(rows_c, rows_s, "exports differ beyond record_id");

    // both vaults verify PASS
    for vault in [&vault_c, &vault_s] {
        let out = Command::new(bin())
            .arg("--vault")
            .arg(vault)
            .arg("verify")
            .output()
            .expect("verify");
        let txt = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.status.success() && txt.contains("PASS"),
            "verify failed: {txt}"
        );
    }
}

// ------------------------------------------------------------ export split

/// `--max-rows-per-file` rolls a large export into sibling part files; a
/// result that fits stays at the exact requested path (single-file
/// behaviour unchanged). All parts carry the identical header.
#[test]
fn export_splits_into_multiple_files() {
    let tmp = TempDir::new("exportsplit");
    let corpus = tmp.sub("corpus");
    write_corpus(&corpus, 4, 500); // 2000 records
    let vault = tmp.path().join("vault");
    let logs = tmp.sub("logs");
    scan_to_completion(&vault, &corpus, &logs, Duration::from_secs(120));

    let run = |args: &[&str]| -> (bool, String) {
        let out = Command::new(bin())
            .arg("--vault")
            .arg(&vault)
            .args(args)
            .output()
            .expect("run datavault");
        (
            out.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    };

    // Fits in one file: written to the exact path, no .part suffix.
    let single = tmp.path().join("single.csv");
    let (ok, out) = run(&[
        "export",
        "--format",
        "csv",
        "--output",
        single.to_str().unwrap(),
        "--max-rows-per-file",
        "1000000",
    ]);
    assert!(ok, "single export failed: {out}");
    assert!(single.exists(), "single-part export must use the exact path");
    assert!(
        !tmp.path().join("single.part001.csv").exists(),
        "no part files when everything fits"
    );

    // 2000 rows / 600 per file -> exactly four parts.
    let split = tmp.path().join("split.csv");
    let (ok, out) = run(&[
        "export",
        "--format",
        "csv",
        "--output",
        split.to_str().unwrap(),
        "--max-rows-per-file",
        "600",
        "--limit",
        "100000",
    ]);
    assert!(ok, "split export failed: {out}");
    assert!(!split.exists(), "base path must not exist when split");
    let mut total = 0usize;
    let mut headers: Vec<String> = Vec::new();
    for i in 1..=4 {
        let part = tmp.path().join(format!("split.part{:03}.csv", i));
        assert!(part.exists(), "missing part {i}: {out}");
        let body = fs::read_to_string(&part).unwrap();
        let mut lines = body.lines();
        let header = lines
            .next()
            .expect("header")
            .trim_start_matches('\u{feff}')
            .to_string();
        headers.push(header);
        total += lines.filter(|l| !l.is_empty()).count();
    }
    assert_eq!(total, 2000, "part row counts must sum to the full export");
    assert!(
        headers.iter().all(|h| *h == headers[0]),
        "every part must carry the identical header"
    );
    assert!(
        !tmp.path().join("split.part005.csv").exists(),
        "no extra parts"
    );

    // XLSX parts are valid zip files.
    let xlsx = tmp.path().join("big.xlsx");
    let (ok, out) = run(&[
        "export",
        "--format",
        "xlsx",
        "--output",
        xlsx.to_str().unwrap(),
        "--max-rows-per-file",
        "500",
    ]);
    assert!(ok, "split xlsx export failed: {out}");
    assert!(!xlsx.exists(), "base xlsx must not exist when split");
    for i in 1..=4 {
        let part = tmp.path().join(format!("big.part{:03}.xlsx", i));
        let bytes = fs::read(&part).unwrap_or_else(|e| panic!("missing part {i}: {e}"));
        assert_eq!(&bytes[..2], b"PK", "part {i} must be a zip/xlsx");
    }
}


// ------------------------------------------------------- xlsx XML safety

/// Cell text containing characters that XML 1.0 forbids (control bytes
/// carried by corpus data) must be sanitised before it reaches sheet XML.
/// Written verbatim, Excel reports "Illegal xml character" and repairs the
/// workbook by dropping the sheet's content (the exact defect behind the
/// user's `big.part001.xlsx` repair dialog).
#[test]
fn xlsx_cell_text_is_xml_safe() {
    use std::io::Read;

    let tmp = TempDir::new("xmlsafe");
    let corpus = tmp.sub("corpus");
    fs::write(
        corpus.join("dirty.txt"),
        b"user=al\x01ice token=se\x0bcret\x0cval plain=line\x1fend\x1emore\n",
    )
    .expect("write dirty corpus");
    let vault = tmp.path().join("vault");
    let logs = tmp.sub("logs");
    scan_to_completion(&vault, &corpus, &logs, Duration::from_secs(120));

    let xlsx = tmp.path().join("dirty.xlsx");
    let out = Command::new(bin())
        .arg("--vault")
        .arg(&vault)
        .args(["export", "--format", "xlsx", "--output"])
        .arg(&xlsx)
        .output()
        .expect("export");
    let txt = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "export failed: {txt}");
    assert!(xlsx.exists(), "xlsx missing");

    let file = fs::File::open(&xlsx).expect("open xlsx");
    let mut zip = zip::ZipArchive::new(file).expect("xlsx must be a readable zip");
    let mut sheets = 0usize;
    let mut saw_replacement = false;
    for i in 0..zip.len() {
        let name = zip.by_index(i).unwrap().name().to_string();
        if !name.starts_with("xl/worksheets/sheet") {
            continue;
        }
        let mut xml = String::new();
        zip.by_name(&name)
            .unwrap()
            .read_to_string(&mut xml)
            .expect("read sheet xml");
        sheets += 1;
        saw_replacement |= xml.contains('\u{FFFD}');
        for c in xml.chars() {
            let legal = matches!(
                c,
                '\u{9}' | '\u{A}' | '\u{D}'
                    | '\u{20}'..='\u{D7FF}'
                    | '\u{E000}'..='\u{FFFD}'
                    | '\u{10000}'..='\u{10FFFF}'
            );
            assert!(
                legal,
                "illegal XML character U+{:04X} in {name}",
                c as u32
            );
        }
    }
    assert!(sheets >= 1, "no worksheet parts found");
    assert!(
        saw_replacement,
        "control bytes never reached the cells; the corpus did not exercise sanitisation"
    );
}

// ------------------------------------------------- frappe import organizer

/// Values used by the organizer tests.  They are also the strings that must
/// never appear on the command's stdout/stderr.
const ORG_EMAIL_A: &str = "alice@login.example";
const ORG_EMAIL_B: &str = "bob@login.example";
const ORG_NO_PW_EMAIL: &str = "carol@nopw.example";
const ORG_PASSWORD: &str = "S3cret!two";
const ORG_DOMAIN: &str = "example.net";
const ORG_OTHER_DOMAIN: &str = "shop.example";
const ORG_USERNAME: &str = "erin";
const ORG_PHONE: &str = "5550100";

/// A vault larger than `--record-limit` is organized as several artifacts: each
/// run stops at the limit and prints the id the next chunk starts after, and the
/// chunks together cover the vault exactly once.
#[test]
fn organize_chunks_a_vault_by_record_id() {
    let tmp = TempDir::new("organizechunk");
    let corpus = tmp.sub("corpus");
    // Six records, one row each, so a limit of two needs exactly three chunks.
    let mut lines = String::new();
    for index in 1..=6 {
        lines.push_str(&format!("email=chunk{index}@login.example,password={ORG_PASSWORD}\n"));
    }
    fs::write(corpus.join("a.log"), lines).unwrap();

    let vault = tmp.path().join("vault");
    let logs = tmp.sub("logs");
    let mut h = spawn_scan(&vault, &corpus, &logs, &["-j", "1"]);
    let status = wait_exit(&mut h.child, Duration::from_secs(120), "chunk scan");
    assert!(status.success(), "scan exited with {status}");

    let conn = db(&vault);
    let total = scalar(&conn, "SELECT COUNT(*) FROM record_index", &[]);
    let highest = scalar(&conn, "SELECT MAX(id) FROM record_index", &[]);
    assert_eq!(total, 6, "the corpus must index six records");

    let mut seen: Vec<i64> = Vec::new();
    let mut after = 0i64;
    let mut chunks = 0;
    while after < highest {
        chunks += 1;
        assert!(chunks <= 6, "chunking must terminate");
        let out_db = tmp.path().join(format!("chunk{chunks}.sqlite"));
        let after_arg = after.to_string();
        let (ok, stdout, stderr) = run_dv(
            &vault,
            &[
                "organize",
                "--output",
                out_db.to_str().unwrap(),
                "--record-limit",
                "2",
                "--after-record-id",
                after_arg.as_str(),
            ],
        );
        assert!(ok, "chunk {chunks} failed: {stdout}{stderr}");

        let art = Connection::open(&out_db).unwrap();
        let mut stmt = art
            .prepare("SELECT source_record_id FROM frappe_import ORDER BY source_record_id")
            .unwrap();
        let ids: Vec<i64> = stmt
            .query_map([], |r| r.get::<_, i64>(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        if ids.is_empty() {
            break;
        }
        assert!(
            ids[0] > after,
            "a chunk must start after the id it was given ({after}): {ids:?}"
        );
        seen.extend(ids.iter().copied());
        after = *ids.last().unwrap();
        // The hint the operator copies for the next chunk.
        if after < highest {
            assert!(
                stdout.contains(&format!("--after-record-id {after}")),
                "the run must name the next chunk's start ({after}): {stdout}"
            );
        }
    }

    assert_eq!(chunks, 3, "six records at two per chunk need three chunks");
    seen.sort_unstable();
    seen.dedup();
    let expected: Vec<i64> = {
        let mut stmt = conn
            .prepare("SELECT id FROM record_index ORDER BY id")
            .unwrap();
        stmt.query_map([], |r| r.get::<_, i64>(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
    };
    assert_eq!(
        seen, expected,
        "the chunks must cover every record exactly once, with no repeats"
    );
}

fn org_corpus_sensitive() -> Vec<&'static str> {
    vec![
        ORG_EMAIL_A,
        ORG_EMAIL_B,
        ORG_NO_PW_EMAIL,
        ORG_PASSWORD,
        ORG_DOMAIN,
        ORG_OTHER_DOMAIN,
        ORG_USERNAME,
        ORG_PHONE,
    ]
}

/// Run `datavault <args>` and return (success, stdout, stderr).
fn run_dv(vault: &Path, args: &[&str]) -> (bool, String, String) {
    let out = Command::new(bin())
        .arg("--vault")
        .arg(vault)
        .args(args)
        .output()
        .expect("run datavault");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn artifact_column_names(conn: &Connection) -> Vec<String> {
    let mut stmt = conn
        .prepare("SELECT name FROM pragma_table_info('frappe_import') ORDER BY cid")
        .unwrap();
    let names: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    names
}

fn artifact_scalar(conn: &Connection, sql: &str, ps: &[&dyn rusqlite::ToSql]) -> i64 {
    scalar(conn, sql, ps)
}

/// Same as [`artifact_scalar`] with one bound parameter (no cast at the call site).
fn artifact_scalar1(conn: &Connection, sql: &str, param: &dyn rusqlite::ToSql) -> i64 {
    conn.query_row(sql, [param], |r| r.get(0)).unwrap()
}

fn artifact_text(conn: &Connection, sql: &str) -> String {
    conn.query_row(sql, [], |r| r.get(0)).unwrap()
}

/// Files the organizer may leave behind in an output directory: staging files
/// are hidden (`.<name>.<pid>.<nanos>.tmp`) and must never survive a run.
fn staging_leftovers(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".tmp") || name.ends_with("-journal"))
        .collect()
}

/// End-to-end regression for `datavault organize` (Frappe import artifact):
/// a two-email line explodes into two rows, a line without a password is
/// recorded as a skip instead of a row, the schema matches the Frappe side
/// exactly, and no corpus value reaches stdout or stderr.
#[test]
fn organize_prepares_frappe_import() {
    let tmp = TempDir::new("organize");
    let corpus = tmp.sub("corpus");
    // Bulk corpus: one record with username + password + IP.
    write_corpus(&corpus, 1, 1);
    fs::write(
        corpus.join("edge.log"),
        format!(
            "site={ORG_DOMAIN},email={ORG_EMAIL_A},email={ORG_EMAIL_B},password={ORG_PASSWORD}\n\
             site=nopw.example,email={ORG_NO_PW_EMAIL}\n"
        ),
    )
    .unwrap();

    let vault = tmp.path().join("vault");
    let logs = tmp.sub("logs");
    let mut h = spawn_scan(&vault, &corpus, &logs, &["--keep-source-paths", "-j", "1"]);
    let status = wait_exit(&mut h.child, Duration::from_secs(120), "organize scan");
    assert!(status.success(), "scan exited with {status}");
    let vault_conn = db(&vault);
    assert_eq!(count_where(&vault_conn, "SELECT COUNT(*) FROM record_index"), 3);

    let out_db = tmp.path().join("import.sqlite");
    let (ok, stdout, stderr) = run_dv(
        &vault,
        &["organize", "--output", out_db.to_str().unwrap()],
    );
    assert!(ok, "organize failed: stdout={stdout} stderr={stderr}");

    // Nothing recognizable from the corpus may be printed -- counts only.
    for value in org_corpus_sensitive() {
        assert!(
            !stdout.contains(value),
            "stdout must not print corpus values ({value}): {stdout}"
        );
        assert!(
            !stderr.contains(value),
            "stderr must not print corpus values ({value}): {stderr}"
        );
    }
    assert!(
        stdout.contains("organize: records_read=3") && stdout.contains("rows=3"),
        "summary must report counts: {stdout}"
    );
    assert!(
        stdout.contains("missing_password=1"),
        "summary must report the skip reason: {stdout}"
    );

    // Record ids straight from the vault, so the artifact can be tied back.
    let record_id = |file: &str, line: i64| -> i64 {
        vault_conn
            .query_row(
                "SELECT r.id FROM record_index r JOIN source_files s ON s.id = r.source_id
                 WHERE s.path LIKE ?1 AND r.line_no = ?2",
                params![format!("%{file}"), line],
                |r| r.get(0),
            )
            .unwrap()
    };
    let two_email_record = record_id("edge.log", 1);
    let no_password_record = record_id("edge.log", 2);

    let art = Connection::open(&out_db).unwrap();

    // Schema contract, in Frappe's column order.
    assert_eq!(
        artifact_column_names(&art),
        vec![
            "row_id",
            "source_record_id",
            "source_path",
            "source_line",
            "entry_id",
            "naming_series",
            "type",
            "url_name",
            "domain_name",
            "email_address",
            "username",
            "phone",
            "password",
            "ipv4_or_ipv6",
            "unknown",
        ]
    );
    // The consumer reads the file in one `row_id` order pass and never queries
    // provenance, so a secondary index only made the file bigger (18.7% on a
    // 200k-row corpus); the artifact must not carry one.
    assert_eq!(
        artifact_scalar(
            &art,
            "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name LIKE 'idx_%'",
            &[]
        ),
        0,
        "the artifact must not carry a secondary index"
    );
    // App 2.1.1 refuses a `format` marker it does not know, so the organizer has
    // to name the format it wrote.
    assert_eq!(
        artifact_text(&art, "SELECT value FROM organize_summary WHERE key = 'format'"),
        "frappe_import/1",
        "the artifact must name its format"
    );

    // Row count: two rows for the two emails + one bulk record.
    assert_eq!(artifact_scalar(&art, "SELECT COUNT(*) FROM frappe_import", &[]), 3);

    // The two-email line yields two rows, one value each, sharing the password.
    let emails: Vec<String> = {
        let mut stmt = art
            .prepare(
                "SELECT email_address FROM frappe_import
                 WHERE source_record_id = ?1 ORDER BY email_address",
            )
            .unwrap();
        stmt.query_map(params![two_email_record], |r| r.get::<_, String>(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
    };
    assert_eq!(
        emails,
        vec![ORG_EMAIL_A.to_string(), ORG_EMAIL_B.to_string()],
        "two emails must produce two separate rows"
    );
    let shared: i64 = scalar(
        &art,
        "SELECT COUNT(*) FROM frappe_import
         WHERE source_record_id = ?1 AND password = ?2 AND type = 'DOMAIN_EMAIL_PASSWORD'
           AND domain_name = ?3",
        &[&two_email_record, &ORG_PASSWORD, &ORG_DOMAIN],
    );
    assert_eq!(shared, 2, "both expanded rows carry the same password and type");

    // The no-password line is a skip with a reason, never a row.
    assert_eq!(
        artifact_scalar1(
            &art,
            "SELECT COUNT(*) FROM frappe_import WHERE source_record_id = ?1",
            &no_password_record
        ),
        0,
        "a record without a password must not produce a row"
    );
    let reasons: Vec<String> = {
        let mut stmt = art
            .prepare("SELECT reason FROM import_skipped WHERE source_record_id = ?1")
            .unwrap();
        stmt.query_map(params![no_password_record], |r| r.get::<_, String>(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
    };
    assert_eq!(reasons, vec!["missing_password".to_string()]);
    assert_eq!(artifact_scalar(&art, "SELECT COUNT(*) FROM import_skipped", &[]), 1);

    // Contract: no joined cells, and every row keeps password + identifier.
    let mut stmt = art
        .prepare(
            "SELECT url_name, domain_name, email_address, username, phone, password,
                    ipv4_or_ipv6, unknown FROM frappe_import",
        )
        .unwrap();
    let rows: Vec<Vec<String>> = stmt
        .query_map([], |r| (0..8).map(|i| r.get::<_, String>(i)).collect())
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(rows.len(), 3);
    for row in &rows {
        for cell in row {
            assert!(!cell.contains(" | "), "cells must never hold a joined list: {cell}");
        }
        assert!(!row[5].is_empty(), "every row must keep its password");
        assert!(
            !row[2].is_empty() || !row[3].is_empty() || !row[4].is_empty(),
            "every row must keep at least one login identifier"
        );
    }
    assert_eq!(
        artifact_scalar(
            &art,
            "SELECT COUNT(*) FROM frappe_import
             WHERE password = '' OR (email_address = '' AND username = '' AND phone = '')",
            &[]
        ),
        0,
        "no artifact row may lack a password or an identifier"
    );

    // The summary table mirrors the printed counts.
    assert_eq!(
        artifact_text(&art, "SELECT value FROM organize_summary WHERE key='records_read'"),
        "3"
    );
    assert_eq!(
        artifact_text(&art, "SELECT value FROM organize_summary WHERE key='rows_written'"),
        "3"
    );
    assert_eq!(
        artifact_text(
            &art,
            "SELECT value FROM organize_summary WHERE key='skipped_missing_password'"
        ),
        "1"
    );
    assert!(staging_leftovers(tmp.path()).is_empty());
}

/// The artifact replaces an existing file only after the new one is complete:
/// a failed run leaves the previous file byte-identical, a later run replaces
/// it wholesale (fresh row ids, new row count), and no staging file survives.
#[test]
fn organize_replaces_output_atomically() {
    let tmp = TempDir::new("organizeatomic");
    let corpus = tmp.sub("corpus");
    fs::write(
        corpus.join("a.log"),
        format!("site={ORG_DOMAIN},email={ORG_EMAIL_A},password={ORG_PASSWORD}\n"),
    )
    .unwrap();
    let vault = tmp.path().join("vault");
    let logs = tmp.sub("logs");
    let mut h = spawn_scan(&vault, &corpus, &logs, &["-j", "1"]);
    let status = wait_exit(&mut h.child, Duration::from_secs(120), "atomic scan");
    assert!(status.success(), "scan exited with {status}");

    let out_dir = tmp.sub("out");
    let out_db = out_dir.join("import.sqlite");
    let (ok, stdout, stderr) = run_dv(&vault, &["organize", "--output", out_db.to_str().unwrap()]);
    assert!(ok, "first organize failed: {stdout}{stderr}");
    {
        let art = Connection::open(&out_db).unwrap();
        assert_eq!(artifact_scalar(&art, "SELECT COUNT(*) FROM frappe_import", &[]), 1);
    }

    // A failing run (output directory not writable) must not touch the file.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let previous = fs::read(&out_db).unwrap();
        fs::set_permissions(&out_dir, fs::Permissions::from_mode(0o500)).unwrap();
        let (ok, stdout, stderr) =
            run_dv(&vault, &["organize", "--output", out_db.to_str().unwrap()]);
        fs::set_permissions(&out_dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!ok, "organize into a read-only directory must fail: {stdout}{stderr}");
        assert!(
            stderr.contains("organize failed"),
            "failure must be reported with a reason: {stderr}"
        );
        for value in org_corpus_sensitive() {
            assert!(!stderr.contains(value) && !stdout.contains(value), "no values on failure");
        }
        assert_eq!(
            fs::read(&out_db).unwrap(),
            previous,
            "a failed run must leave the previous artifact byte-identical"
        );
        assert!(staging_leftovers(&out_dir).is_empty(), "no staging file may survive a failure");
        let art = Connection::open(&out_db).unwrap();
        assert_eq!(artifact_scalar(&art, "SELECT COUNT(*) FROM frappe_import", &[]), 1);
        let integrity: String = art.query_row("PRAGMA integrity_check", [], |r| r.get(0)).unwrap();
        assert_eq!(integrity, "ok", "the surviving artifact must still be a healthy database");
    }

    // A later successful run replaces the file with a complete new artifact.
    fs::write(
        corpus.join("b.log"),
        format!(
            "site={ORG_OTHER_DOMAIN},user={ORG_USERNAME},password={ORG_PASSWORD},phone={ORG_PHONE}\n"
        ),
    )
    .unwrap();
    let mut h = spawn_scan(&vault, &corpus, &logs, &["-j", "1"]);
    let status = wait_exit(&mut h.child, Duration::from_secs(120), "atomic rescan");
    assert!(status.success(), "rescan exited with {status}");
    let (ok, stdout, stderr) = run_dv(&vault, &["organize", "--output", out_db.to_str().unwrap()]);
    assert!(ok, "second organize failed: {stdout}{stderr}");
    let art = Connection::open(&out_db).unwrap();
    assert_eq!(
        artifact_scalar(&art, "SELECT COUNT(*) FROM frappe_import", &[]),
        2,
        "the replacement artifact is the new file, not an append"
    );
    assert_eq!(
        artifact_scalar(&art, "SELECT MIN(row_id) FROM frappe_import", &[]),
        1,
        "row ids restart in the replaced file"
    );
    let integrity: String = art.query_row("PRAGMA integrity_check", [], |r| r.get(0)).unwrap();
    assert_eq!(integrity, "ok");
    assert!(staging_leftovers(&out_dir).is_empty());
}

/// `--dry-run` reports the same counts but creates no file (and no directory
/// content), and an unopenable vault fails with a non-zero exit instead of
/// writing an empty artifact.
#[test]
fn organize_dry_run_writes_nothing() {
    let tmp = TempDir::new("organizedry");
    let corpus = tmp.sub("corpus");
    fs::write(
        corpus.join("a.log"),
        format!("site={ORG_DOMAIN},email={ORG_EMAIL_A},password={ORG_PASSWORD}\n"),
    )
    .unwrap();
    let vault = tmp.path().join("vault");
    let logs = tmp.sub("logs");
    let mut h = spawn_scan(&vault, &corpus, &logs, &["-j", "1"]);
    let status = wait_exit(&mut h.child, Duration::from_secs(120), "dry-run scan");
    assert!(status.success(), "scan exited with {status}");

    let out_dir = tmp.sub("out");
    let out_db = out_dir.join("import.sqlite");
    let (ok, stdout, stderr) = run_dv(
        &vault,
        &["organize", "--output", out_db.to_str().unwrap(), "--dry-run"],
    );
    assert!(ok, "dry run failed: {stdout}{stderr}");
    assert!(!out_db.exists(), "a dry run must not create the output file");
    assert!(
        fs::read_dir(&out_dir).unwrap().next().is_none(),
        "a dry run must not create anything in the output directory"
    );
    assert!(
        stdout.contains("organize: records_read=1") && stdout.contains("rows=1"),
        "a dry run must still report the plan: {stdout}"
    );
    assert!(stdout.contains("dry run"), "the summary must say it was a dry run: {stdout}");
    for value in org_corpus_sensitive() {
        assert!(!stdout.contains(value) && !stderr.contains(value), "no values in a dry run");
    }

    // The same run without --dry-run produces the file the dry run described.
    let (ok, stdout, stderr) = run_dv(&vault, &["organize", "--output", out_db.to_str().unwrap()]);
    assert!(ok, "real run failed: {stdout}{stderr}");
    let art = Connection::open(&out_db).unwrap();
    assert_eq!(artifact_scalar(&art, "SELECT COUNT(*) FROM frappe_import", &[]), 1);

    // An unopenable vault: non-zero exit, and still no file at a new path.
    let missing_vault = tmp.path().join("no-such-vault");
    let never = tmp.sub("never");
    let never_db = never.join("import.sqlite");
    let (ok, _, stderr) = run_dv(
        &missing_vault,
        &["organize", "--output", never_db.to_str().unwrap()],
    );
    assert!(!ok, "organize without a vault must fail");
    assert!(
        stderr.contains("cannot open vault"),
        "the failure must name the cause: {stderr}"
    );
    assert!(!never_db.exists(), "a failed run must not create the output file");
    assert_eq!(fs::read_dir(&never).unwrap().count(), 0);
}

/// Multi-value fields explode into separate rows, and `--max-expansions` caps
/// that explosion: the artifact holds the cap, the summary reports exactly what
/// was dropped, and no cell holds a joined list.
#[test]
fn organize_caps_expansions() {
    let tmp = TempDir::new("organizecap");
    let corpus = tmp.sub("corpus");
    // Two emails x two usernames x one password = four rows from one record.
    fs::write(
        corpus.join("a.log"),
        format!(
            "site={ORG_DOMAIN},email={ORG_EMAIL_A},email={ORG_EMAIL_B},\
             user={ORG_USERNAME},user=erin2,password={ORG_PASSWORD}\n"
        ),
    )
    .unwrap();
    let vault = tmp.path().join("vault");
    let logs = tmp.sub("logs");
    let mut h = spawn_scan(&vault, &corpus, &logs, &["-j", "1"]);
    let status = wait_exit(&mut h.child, Duration::from_secs(120), "cap scan");
    assert!(status.success(), "scan exited with {status}");

    let out_db = tmp.path().join("capped.sqlite");
    let (ok, stdout, stderr) = run_dv(
        &vault,
        &[
            "organize",
            "--output",
            out_db.to_str().unwrap(),
            "--max-expansions",
            "2",
        ],
    );
    assert!(ok, "capped organize failed: {stdout}{stderr}");
    assert!(
        stdout.contains("rows=2") && stdout.contains("planned_rows=4")
            && stdout.contains("capped_rows=2") && stdout.contains("capped_records=1"),
        "the cap must be reported: {stdout}"
    );
    for value in org_corpus_sensitive() {
        assert!(!stdout.contains(value) && !stderr.contains(value), "no values in the summary");
    }

    let art = Connection::open(&out_db).unwrap();
    assert_eq!(artifact_scalar(&art, "SELECT COUNT(*) FROM frappe_import", &[]), 2);
    assert_eq!(
        artifact_text(&art, "SELECT value FROM organize_summary WHERE key='rows_capped'"),
        "2"
    );
    assert_eq!(
        artifact_text(&art, "SELECT value FROM organize_summary WHERE key='records_capped'"),
        "1"
    );
    assert_eq!(
        artifact_text(&art, "SELECT value FROM organize_summary WHERE key='max_expansions'"),
        "2"
    );
    // Identical record provenance, one value per cell, no joined lists.
    assert_eq!(
        artifact_scalar(
            &art,
            "SELECT COUNT(DISTINCT source_record_id || ':' || source_line) FROM frappe_import",
            &[]
        ),
        1
    );
    let mut stmt = art
        .prepare("SELECT url_name, domain_name, email_address, username, phone, password, ipv4_or_ipv6, unknown FROM frappe_import")
        .unwrap();
    let cells: Vec<Vec<String>> = stmt
        .query_map([], |r| (0..8).map(|i| r.get::<_, String>(i)).collect())
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    for cell in cells.iter().flatten() {
        assert!(!cell.contains(" | "), "no cell may hold a joined list: {cell}");
    }
    // Each capped row still carries the password and one identifier.
    for row in &cells {
        assert_eq!(row[5], ORG_PASSWORD);
        assert!(!row[2].is_empty() && !row[3].is_empty());
    }
}

/// `[REDACTED]` is ordinary text: a source password that is literally that
/// string is imported exactly, and a vault scanned with `--no-store-secrets`
/// imports its placeholders verbatim too.  No value is filtered for its text.
#[test]
fn organize_imports_placeholder_text_verbatim() {
    let tmp = TempDir::new("organizeplaceholder");
    let corpus = tmp.sub("corpus");
    const LITERAL: &str = "[REDACTED]";
    fs::write(
        corpus.join("a.log"),
        format!(
            "site={ORG_DOMAIN},email={ORG_EMAIL_A},password={LITERAL}\n\
             site={ORG_OTHER_DOMAIN},email={ORG_EMAIL_B},password={ORG_PASSWORD}\n"
        ),
    )
    .unwrap();
    let vault = tmp.path().join("vault");
    let logs = tmp.sub("logs");

    // 1) Retention on: the literal is a real stored password.
    let mut h = spawn_scan(&vault, &corpus, &logs, &["-j", "1"]);
    let status = wait_exit(&mut h.child, Duration::from_secs(120), "literal scan");
    assert!(status.success(), "scan exited with {status}");
    {
        let conn = db(&vault);
        let retained: i64 = count_where(
            &conn,
            "SELECT COUNT(*) FROM field_dictionary
             WHERE category = 7 AND ciphertext IS NOT NULL",
        );
        assert_eq!(retained, 2, "both passwords must be retained exactly");
    }

    let out_db = tmp.path().join("literal.sqlite");
    let (ok, stdout, stderr) = run_dv(&vault, &["organize", "--output", out_db.to_str().unwrap()]);
    assert!(ok, "organize failed: {stdout}{stderr}");
    let art = Connection::open(&out_db).unwrap();
    assert_eq!(
        artifact_scalar(&art, "SELECT COUNT(*) FROM frappe_import", &[]),
        2,
        "both records must be imported"
    );
    let literal_pw: String = art
        .query_row(
            "SELECT password FROM frappe_import WHERE email_address = ?1",
            params![ORG_EMAIL_A],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(literal_pw, LITERAL, "the literal password must be imported as text");
    let other_pw: String = art
        .query_row(
            "SELECT password FROM frappe_import WHERE email_address = ?1",
            params![ORG_EMAIL_B],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(other_pw, ORG_PASSWORD, "the ordinary password is untouched");
    let types: Vec<String> = {
        let mut stmt = art.prepare("SELECT DISTINCT type FROM frappe_import").unwrap();
        stmt.query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
    };
    assert_eq!(types, vec!["DOMAIN_EMAIL_PASSWORD".to_string()]);
    assert_eq!(artifact_scalar(&art, "SELECT COUNT(*) FROM import_skipped", &[]), 0);
    for value in org_corpus_sensitive() {
        assert!(!stdout.contains(value) && !stderr.contains(value), "no values in the summary");
    }

    // 2) --no-store-secrets: the placeholder is imported verbatim, not skipped.
    let withheld_vault = tmp.path().join("vault-withheld");
    let mut h = spawn_scan(&withheld_vault, &corpus, &logs, &["--no-store-secrets", "-j", "1"]);
    let status = wait_exit(&mut h.child, Duration::from_secs(120), "withheld scan");
    assert!(status.success(), "scan exited with {status}");
    let withheld_db = tmp.path().join("withheld.sqlite");
    let (ok, stdout, stderr) =
        run_dv(&withheld_vault, &["organize", "--output", withheld_db.to_str().unwrap()]);
    assert!(ok, "organize failed: {stdout}{stderr}");
    assert!(
        !stdout.contains("password_not_stored"),
        "there is no withheld-password skip any more: {stdout}"
    );
    let withheld = Connection::open(&withheld_db).unwrap();
    assert_eq!(
        artifact_scalar(&withheld, "SELECT COUNT(*) FROM frappe_import", &[]),
        2,
        "a --no-store-secrets vault imports its placeholders"
    );
    assert_eq!(
        artifact_scalar(
            &withheld,
            "SELECT COUNT(*) FROM frappe_import WHERE password = '[REDACTED]'",
            &[]
        ),
        2
    );
    assert_eq!(artifact_scalar(&withheld, "SELECT COUNT(*) FROM import_skipped", &[]), 0);
}

/// Organizing is read-only for the vault: the table contents are identical
/// before and after, the integrity check still passes, and the artifact's
/// provenance points at the vault's own records.
#[test]
fn organize_leaves_the_vault_unchanged() {
    let tmp = TempDir::new("organizevault");
    let corpus = tmp.sub("corpus");
    write_corpus(&corpus, 2, 2);
    fs::write(
        corpus.join("edge.log"),
        format!(
            "site={ORG_DOMAIN},email={ORG_EMAIL_A},email={ORG_EMAIL_B},password={ORG_PASSWORD}\n\
             site=nopw.example,email={ORG_NO_PW_EMAIL}\n"
        ),
    )
    .unwrap();
    let vault = tmp.path().join("vault");
    let logs = tmp.sub("logs");
    let mut h = spawn_scan(&vault, &corpus, &logs, &["--keep-source-paths", "-j", "1"]);
    let status = wait_exit(&mut h.child, Duration::from_secs(120), "vault-state scan");
    assert!(status.success(), "scan exited with {status}");

    let snapshot = |conn: &Connection| -> Vec<String> {
        let mut parts = Vec::new();
        for table in [
            "record_index",
            "source_files",
            "field_dictionary",
            "classification_dictionary",
            "processing_jobs",
            "meta",
            "content_objects",
        ] {
            let n: i64 = conn
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .unwrap_or(-1);
            parts.push(format!("{table}={n}"));
        }
        let sums: (i64, i64, i64, i64) = conn
            .query_row(
                "SELECT COALESCE(SUM(id),0), COALESCE(SUM(line_no),0),
                        COALESCE(SUM(category_mask),0), COALESCE(SUM(confidence),0)
                 FROM record_index",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        parts.push(format!("sums={sums:?}"));
        let mut meta: Vec<(String, String)> = {
            let mut stmt = conn.prepare("SELECT key, value FROM meta ORDER BY key").unwrap();
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };
        meta.sort();
        parts.push(format!("meta={meta:?}"));
        parts
    };

    let vault_conn = db(&vault);
    let before = snapshot(&vault_conn);

    let out_db = tmp.path().join("import.sqlite");
    let (ok, stdout, stderr) = run_dv(
        &vault,
        &["organize", "--output", out_db.to_str().unwrap(), "--max-expansions", "4"],
    );
    assert!(ok, "organize failed: {stdout}{stderr}");

    let after = snapshot(&vault_conn);
    assert_eq!(before, after, "organize must not modify the vault");
    assert!(integrity_ok(&vault_conn), "vault integrity must survive organizing");

    // Provenance: artifact record ids exist in the vault, and stored paths match.
    let art = Connection::open(&out_db).unwrap();
    let artifact_ids: Vec<i64> = {
        let mut stmt =
            art.prepare("SELECT DISTINCT source_record_id FROM frappe_import ORDER BY 1").unwrap();
        stmt.query_map([], |r| r.get::<_, i64>(0)).unwrap().map(|r| r.unwrap()).collect()
    };
    assert!(!artifact_ids.is_empty());
    for id in &artifact_ids {
        let exists: i64 = vault_conn
            .query_row("SELECT COUNT(*) FROM record_index WHERE id = ?1", params![id], |r| r.get(0))
            .unwrap();
        assert_eq!(exists, 1, "artifact row must point at a real vault record");
    }
    // Each artifact row carries the vault's own stored path and line for that
    // record (vaults scanned without --keep-source-paths store keyed ids).
    for id in &artifact_ids {
        let stored: String = vault_conn
            .query_row(
                "SELECT s.path FROM record_index r JOIN source_files s ON s.id = r.source_id
                 WHERE r.id = ?1",
                params![id],
                |row| row.get(0),
            )
            .unwrap();
        let lines: Vec<(String, i64)> = {
            let mut stmt = art
                .prepare(
                    "SELECT DISTINCT source_path, source_line FROM frappe_import
                     WHERE source_record_id = ?1",
                )
                .unwrap();
            stmt.query_map(params![id], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };
        assert_eq!(lines.len(), 1, "one vault record keeps one provenance row set");
        assert_eq!(lines[0].0, stored, "artifact path must be the vault's stored path");
        let vault_line: i64 = vault_conn
            .query_row("SELECT line_no FROM record_index WHERE id = ?1", params![id], |r| r.get(0))
            .unwrap();
        assert_eq!(lines[0].1, vault_line, "artifact line must be the vault's line");
    }
}

/// The command prints counts and reasons under every flag combination — never
/// a corpus value — and `--quiet` prints nothing at all.
#[test]
fn organize_prints_no_values_under_any_flag() {
    let tmp = TempDir::new("organizequiet");
    let corpus = tmp.sub("corpus");
    fs::write(
        corpus.join("a.log"),
        format!(
            "site={ORG_DOMAIN},email={ORG_EMAIL_A},email={ORG_EMAIL_B},\
             user={ORG_USERNAME},password={ORG_PASSWORD},phone={ORG_PHONE}\n"
        ),
    )
    .unwrap();
    let vault = tmp.path().join("vault");
    let logs = tmp.sub("logs");
    let mut h = spawn_scan(&vault, &corpus, &logs, &["-j", "1"]);
    let status = wait_exit(&mut h.child, Duration::from_secs(120), "quiet scan");
    assert!(status.success(), "scan exited with {status}");

    let out_db = tmp.path().join("flags.sqlite");
    let out = out_db.to_str().unwrap();
    let variants: [&[&str]; 6] = [
        &["--extra-as-unknown"],
        &["--type", "EMAIL_PASSWORD"],
        &["--max-expansions", "1"],
        &["--record-limit", "1"],
        &["--dry-run"],
        &["--quiet"],
    ];
    for extra in variants {
        let mut args = vec!["organize", "--output", out];
        args.extend_from_slice(extra);
        let (ok, stdout, stderr) = run_dv(&vault, &args);
        assert!(ok, "organize {extra:?} failed: {stdout}{stderr}");
        for value in org_corpus_sensitive() {
            assert!(
                !stdout.contains(value) && !stderr.contains(value),
                "organize {extra:?} leaked {value}: stdout={stdout} stderr={stderr}"
            );
        }
        if extra == &["--quiet"] {
            assert!(stdout.trim().is_empty(), "--quiet must print nothing: {stdout}");
        }
    }

    // Every summary value is a count or a fixed token, never source text.
    let art = Connection::open(&out_db).unwrap();
    let mut stmt = art.prepare("SELECT key, value FROM organize_summary").unwrap();
    let pairs: Vec<(String, String)> = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert!(!pairs.is_empty());
    for (key, value) in &pairs {
        let known_token = value == "frappe_import/1"
            || value.chars().all(|c| c.is_ascii_digit())
            || (key == "type" && (value.is_empty() || value.chars().all(|c| c.is_ascii_uppercase() || c == '_')));
        assert!(known_token, "summary {key}={value} must be a count or fixed token");
    }

    // A filter that matches nothing still yields a valid, empty artifact.
    let empty_db = tmp.path().join("empty.sqlite");
    let (ok, stdout, stderr) = run_dv(
        &vault,
        &[
            "organize",
            "--output",
            empty_db.to_str().unwrap(),
            "--classification",
            "NO_SUCH_CLASSIFICATION",
        ],
    );
    assert!(ok, "empty organize failed: {stdout}{stderr}");
    let empty = Connection::open(&empty_db).unwrap();
    assert_eq!(artifact_scalar(&empty, "SELECT COUNT(*) FROM frappe_import", &[]), 0);
    assert_eq!(artifact_scalar(&empty, "SELECT COUNT(*) FROM import_skipped", &[]), 0);
    let integrity: String =
        empty.query_row("PRAGMA integrity_check", [], |r| r.get(0)).unwrap();
    assert_eq!(integrity, "ok");
    assert_eq!(
        artifact_text(&empty, "SELECT value FROM organize_summary WHERE key='records_read'"),
        "0"
    );
}

/// The artifact is a well-formed database whose index is usable, and every
/// skip reason is one the Frappe side understands.
#[test]
fn organize_artifact_is_a_healthy_usable_database() {
    let tmp = TempDir::new("organizehealth");
    let corpus = tmp.sub("corpus");
    write_corpus(&corpus, 1, 2);
    fs::write(
        corpus.join("edge.log"),
        format!(
            "site={ORG_DOMAIN},email={ORG_EMAIL_A},email={ORG_EMAIL_B},password={ORG_PASSWORD}\n\
             site=nopw.example,email={ORG_NO_PW_EMAIL}\n\
             site=onlypass.example,password={ORG_PASSWORD}\n"
        ),
    )
    .unwrap();
    let vault = tmp.path().join("vault");
    let logs = tmp.sub("logs");
    let mut h = spawn_scan(&vault, &corpus, &logs, &["-j", "1"]);
    let status = wait_exit(&mut h.child, Duration::from_secs(120), "health scan");
    assert!(status.success(), "scan exited with {status}");

    let out_db = tmp.path().join("health.sqlite");
    let (ok, stdout, stderr) = run_dv(&vault, &["organize", "--output", out_db.to_str().unwrap()]);
    assert!(ok, "organize failed: {stdout}{stderr}");

    let art = Connection::open(&out_db).unwrap();
    let integrity: String = art.query_row("PRAGMA integrity_check", [], |r| r.get(0)).unwrap();
    assert_eq!(integrity, "ok");
    let fk: i64 = art
        .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| r.get(0))
        .unwrap_or(0);
    assert_eq!(fk, 0);

    // The plan the importer depends on: its paged read walks the primary key in
    // `row_id` order, with no sort and no index lookup.
    let mut stmt = art
        .prepare(
            "EXPLAIN QUERY PLAN SELECT row_id FROM frappe_import \
             WHERE row_id > 0 ORDER BY row_id",
        )
        .unwrap();
    let plan: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(3))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert!(
        plan.iter().any(|line| line.contains("INTEGER PRIMARY KEY")),
        "the reader's paged scan must use the rowid key: {plan:?}"
    );
    assert!(
        !plan.iter().any(|line| line.contains("TEMP B-TREE") || line.contains("USE TEMP")),
        "the reader's paged scan must not sort: {plan:?}"
    );
    assert_eq!(
        artifact_scalar(
            &art,
            "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name LIKE 'idx_%'",
            &[]
        ),
        0,
        "no secondary index may be built for a scan the reader does by rowid"
    );

    // Skip reasons form a closed set.
    let mut stmt = art.prepare("SELECT DISTINCT reason FROM import_skipped").unwrap();
    let reasons: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert!(!reasons.is_empty(), "the corpus must exercise skip reasons");
    for reason in &reasons {
        assert!(
            ["missing_password", "missing_identifier"].contains(&reason.as_str()),
            "unexpected skip reason: {reason}"
        );
    }

    // All three tables exist with the documented columns.
    let tables: Vec<String> = {
        let mut stmt = art
            .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
            .unwrap();
        stmt.query_map([], |r| r.get::<_, String>(0)).unwrap().map(|r| r.unwrap()).collect()
    };
    assert_eq!(tables, vec!["frappe_import", "import_skipped", "organize_summary"]);
    let skip_columns: Vec<String> = {
        let mut stmt = art
            .prepare("SELECT name FROM pragma_table_info('import_skipped') ORDER BY cid")
            .unwrap();
        stmt.query_map([], |r| r.get::<_, String>(0)).unwrap().map(|r| r.unwrap()).collect()
    };
    assert_eq!(skip_columns, vec!["skip_id", "source_record_id", "reason"]);
    let summary_columns: Vec<String> = {
        let mut stmt = art
            .prepare("SELECT name FROM pragma_table_info('organize_summary') ORDER BY cid")
            .unwrap();
        stmt.query_map([], |r| r.get::<_, String>(0)).unwrap().map(|r| r.unwrap()).collect()
    };
    assert_eq!(summary_columns, vec!["key", "value"]);
}

// ------------------------------------------- organize: value-level contracts

/// One artifact cell of the record that came from a given corpus line.
fn organize_cell(conn: &Connection, line: i64, column: &str) -> String {
    conn.query_row(
        &format!("SELECT {column} FROM frappe_import WHERE source_line = ?1"),
        [line],
        |row| row.get(0),
    )
    .unwrap_or_else(|error| panic!("no {column} for line {line}: {error}"))
}

/// Every value the vault holds must reach the artifact unchanged: letter case,
/// inner spaces, a `|` that happens to be the export joiner, a URL with query
/// and fragment, an IPv6 address, and the optional `unknown` column.
///
/// The only transformation that may happen is the vault's own scan-time
/// normalisation (`Example.COM` is stored as `example.com`); the organizer
/// adds nothing and removes nothing.
#[test]
fn organize_copies_every_value_exactly_as_the_vault_holds_it() {
    let tmp = TempDir::new("organize-verbatim");
    let corpus = tmp.sub("corpus");
    fs::write(
        corpus.join("values.log"),
        "\
email=Alice@Example.COM password=p@ss word | with pipe
username=  ADMIN  password=spaced
password=phone-pass phone=+31 6 1234 5678
email=ip@example.com password=ip-pass ip=2001:db8::1
url=https://example.com/a?b=c#d email=url@example.com password=url-pass
email=extra@example.com password=ok note=free text value
",
    )
    .unwrap();

    let vault = tmp.path().join("vault");
    let logs = tmp.sub("logs");
    let mut h = spawn_scan(&vault, &corpus, &logs, &["--store-secrets", "-j", "1"]);
    let status = wait_exit(&mut h.child, Duration::from_secs(120), "verbatim scan");
    assert!(status.success(), "scan exited with {status}");

    let out_db = tmp.path().join("import.sqlite");
    let (ok, stdout, stderr) = run_dv(
        &vault,
        &[
            "organize",
            "--output",
            out_db.to_str().unwrap(),
            "--extra-as-unknown",
        ],
    );
    assert!(ok, "organize failed: stdout={stdout} stderr={stderr}");

    let conn = Connection::open(&out_db).unwrap();
    assert_eq!(count_where(&conn, "SELECT COUNT(*) FROM frappe_import"), 6);
    assert_eq!(count_where(&conn, "SELECT COUNT(*) FROM import_skipped"), 0);

    // 1. Email keeps its case; the password keeps spaces *and* the joiner.
    assert_eq!(organize_cell(&conn, 1, "type"), "EMAIL_PASSWORD");
    assert_eq!(organize_cell(&conn, 1, "email_address"), "Alice@Example.COM");
    assert_eq!(organize_cell(&conn, 1, "password"), "p@ss word | with pipe");

    // 2. A padded non-password value arrives trimmed, as the app stores it.
    assert_eq!(organize_cell(&conn, 2, "type"), "USERNAME_PASSWORD");
    assert_eq!(organize_cell(&conn, 2, "username"), "ADMIN");
    assert_eq!(organize_cell(&conn, 2, "password"), "spaced");

    // 3. Phone numbers keep their punctuation and spacing.
    assert_eq!(organize_cell(&conn, 3, "type"), "PHONE_PASSWORD");
    assert_eq!(organize_cell(&conn, 3, "phone"), "+31 6 1234 5678");
    assert_eq!(organize_cell(&conn, 3, "password"), "phone-pass");

    // 4. IPv6 addresses are carried through as text.
    assert_eq!(organize_cell(&conn, 4, "type"), "EMAIL_PASSWORD_IP");
    assert_eq!(organize_cell(&conn, 4, "ipv4_or_ipv6"), "2001:db8::1");

    // 5. A URL keeps its path, query and fragment; the domain it implies is
    //    stored lower-cased by the scan, and reaches the artifact that way.
    assert_eq!(organize_cell(&conn, 5, "type"), "URL_DOMAIN_EMAIL_PASSWORD");
    assert_eq!(organize_cell(&conn, 5, "url_name"), "https://example.com/a?b=c#d");
    assert_eq!(organize_cell(&conn, 5, "domain_name"), "example.com");
    assert_eq!(organize_cell(&conn, 5, "password"), "url-pass");

    // 6. Non-credential data goes to `unknown` only when asked for.
    assert_eq!(organize_cell(&conn, 6, "type"), "EMAIL_PASSWORD");
    assert_eq!(organize_cell(&conn, 6, "unknown"), "free text value");

    // The joiner appears in the password cell because the source value has it,
    // never because two values were joined into one cell.
    assert_eq!(
        count_where(
            &conn,
            "SELECT COUNT(*) FROM frappe_import WHERE url_name LIKE '% | %' \
             OR domain_name LIKE '% | %' OR email_address LIKE '% | %' \
             OR username LIKE '% | %' OR phone LIKE '% | %' \
             OR ipv4_or_ipv6 LIKE '% | %' OR unknown LIKE '% | %'"
        ),
        0
    );
}

/// The 140-character ceiling the app enforces (`len(value) > 140`, counted in
/// code points) holds end to end: a value at the limit is imported, one over
/// it is dropped, and the record still produces its row.
#[test]
fn organize_enforces_the_value_length_ceiling() {
    let tmp = TempDir::new("organize-length");
    let corpus = tmp.sub("corpus");
    let base = "https://example.com/";
    let keep = format!("{}{}", base, "u".repeat(140 - base.len()));
    let drop = format!("{}{}", base, "u".repeat(141 - base.len()));
    assert_eq!(keep.chars().count(), 140);
    assert_eq!(drop.chars().count(), 141);
    fs::write(
        corpus.join("lengths.log"),
        format!(
            "url={keep} email=kept140@example.com password=ok\n\
             url={drop} email=drop141@example.com password=ok\n"
        ),
    )
    .unwrap();

    let vault = tmp.path().join("vault");
    let logs = tmp.sub("logs");
    let mut h = spawn_scan(&vault, &corpus, &logs, &["--store-secrets", "-j", "1"]);
    let status = wait_exit(&mut h.child, Duration::from_secs(120), "length scan");
    assert!(status.success(), "scan exited with {status}");

    let out_db = tmp.path().join("import.sqlite");
    let (ok, stdout, stderr) =
        run_dv(&vault, &["organize", "--output", out_db.to_str().unwrap()]);
    assert!(ok, "organize failed: stdout={stdout} stderr={stderr}");

    let conn = Connection::open(&out_db).unwrap();
    assert_eq!(count_where(&conn, "SELECT COUNT(*) FROM frappe_import"), 2);
    assert_eq!(organize_cell(&conn, 1, "type"), "URL_DOMAIN_EMAIL_PASSWORD");
    assert_eq!(organize_cell(&conn, 1, "url_name").chars().count(), 140);
    // The over-long value is dropped, the rest of the record is imported.
    assert_eq!(organize_cell(&conn, 2, "type"), "DOMAIN_EMAIL_PASSWORD");
    assert_eq!(organize_cell(&conn, 2, "url_name"), "");
    assert_eq!(
        count_where(
            &conn,
            "SELECT COUNT(*) FROM organize_summary \
             WHERE key = 'rejected_value_too_long' AND value = '1'"
        ),
        1
    );
}

// --------------------------------------------- structured extract (JSONL)

/// `extract` reads files directly: no vault, no scan, no database.
fn run_extract(args: &[&str]) -> (bool, String, String) {
    let out = Command::new(bin())
        .args(args)
        .output()
        .expect("run datavault extract");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Just enough JSON reading for assertions: the artifact is one object per
/// line with flat string/number/null fields, so a field lookup needs no parser.
fn json_field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{}\":", key);
    let start = line.find(&needle)? + needle.len();
    let rest = &line[start..];
    if let Some(stripped) = rest.strip_prefix("null") {
        let _ = stripped;
        return None;
    }
    if let Some(stripped) = rest.strip_prefix('"') {
        // Values never contain an unescaped quote here; the extractor escapes
        // them, so scan to the first quote that is not preceded by a backslash.
        let bytes = stripped.as_bytes();
        let mut escaped = false;
        for (index, byte) in bytes.iter().enumerate() {
            match (escaped, *byte) {
                (false, b'\\') => escaped = true,
                (false, b'"') => return Some(&stripped[..index]),
                _ => escaped = false,
            }
        }
        return None;
    }
    let end = rest.find([',', '}']).unwrap_or(rest.len());
    Some(&rest[..end])
}

fn read_lines(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .expect("artifact readable")
        .lines()
        .map(|line| line.to_string())
        .collect()
}

/// The six primary structures, exactly one identifier each, every URL field
/// decomposed, passwords lossless -- driven through the real CLI.
#[test]
fn extract_classifies_real_records_end_to_end() {
    let tmp = TempDir::new("extract");
    let input = tmp.path().join("records.txt");
    fs::write(
        &input,
        "https://accounts.google.com/signin|user@example.com|hunter2\n\
         user@example.com|hunter2\n\
         https://mail.example.co.uk/x|+31 6 1234 5678|secret\n\
         +1 415 555 0100:pw\n\
         https://portal.company.org:8080/app|john_doe|pa:ss|word\n\
         john_doe:pw\n\
         URL=https://example.com/login | EMAIL=user@example.org | PASS=p@ss:w0rd\n",
    )
    .unwrap();
    let out = tmp.path().join("out.jsonl");
    let (ok, stdout, stderr) = run_extract(&[
        "extract",
        input.to_str().unwrap(),
        "--output",
        out.to_str().unwrap(),
    ]);
    assert!(ok, "extract failed: {stdout}{stderr}");

    let lines = read_lines(&out);
    assert_eq!(lines.len(), 7, "every record is written: {lines:#?}");
    let types: Vec<&str> = lines
        .iter()
        .map(|line| json_field(line, "record_type").unwrap())
        .collect();
    assert_eq!(
        types,
        vec![
            "URL_EMAIL_PASSWORD",
            "EMAIL_PASSWORD",
            "URL_PHONE_PASSWORD",
            "PHONE_PASSWORD",
            "URL_USERNAME_PASSWORD",
            "USERNAME_PASSWORD",
            "URL_EMAIL_PASSWORD",
        ]
    );

    // Exactly one identifier field is populated per record.
    for line in &lines {
        let populated = ["email", "phone_original", "username"]
            .iter()
            .filter(|key| json_field(line, key).is_some())
            .count();
        assert_eq!(populated, 1, "one identifier per record: {line}");
    }

    // URL decomposition, including the registrable domain.
    assert_eq!(json_field(&lines[0], "domain"), Some("google.com"));
    assert_eq!(json_field(&lines[0], "subdomain"), Some("accounts"));
    assert_eq!(json_field(&lines[0], "url_original"), Some("https://accounts.google.com/signin"));
    assert_eq!(json_field(&lines[0], "path"), Some("/signin"));
    assert_eq!(json_field(&lines[2], "domain"), Some("example.co.uk"));
    assert_eq!(json_field(&lines[2], "subdomain"), Some("mail"));
    assert_eq!(json_field(&lines[2], "phone_normalized"), Some("+31612345678"));
    assert_eq!(json_field(&lines[3], "phone_normalized"), Some("+14155550100"));

    // Absent URL: every URL field is null (never "" and never invented).
    for key in [
        "url_original", "url_normalized", "hostname", "domain", "subdomain", "scheme", "port",
        "path", "query", "fragment",
    ] {
        assert_eq!(json_field(&lines[1], key), None, "{key} must be null without a URL");
    }
    assert_eq!(json_field(&lines[1], "scheme"), None);

    // Ports and non-default schemes survive.
    assert_eq!(json_field(&lines[4], "port"), Some("8080"));
    assert_eq!(json_field(&lines[4], "domain"), Some("company.org"));

    // A password that contains the delimiter is kept whole and flagged.
    assert_eq!(json_field(&lines[4], "password"), Some("pa:ss|word"));
    assert_eq!(json_field(&lines[4], "classification_status"), Some("NEEDS_REVIEW"));
    assert_eq!(json_field(&lines[4], "review_required"), Some("true"));

    // Labelled form: `PASS=` wins over the delimiter split.
    assert_eq!(json_field(&lines[6], "password"), Some("p@ss:w0rd"));
    assert_eq!(json_field(&lines[6], "email"), Some("user@example.org"));
    assert_eq!(json_field(&lines[6], "source_format"), Some("labelled"));

    // Nothing recognizable from the input may appear in the summary.
    for secret in ["hunter2", "secret", "p@ss:w0rd", "john_doe", "user@example.com"] {
        assert!(!stdout.contains(secret), "summary leaked {secret}: {stdout}");
    }
    assert!(stdout.contains("verified=ok"), "artifact verified: {stdout}");
    assert!(stdout.contains("public_suffix: rules="), "{stdout}");
}

/// The artifact is deterministic and complete: same input, same bytes; and
/// CRLF line endings behave exactly like LF.
#[test]
fn extract_is_deterministic_and_handles_crlf() {
    let tmp = TempDir::new("extractdet");
    let lf = tmp.path().join("lf.txt");
    let crlf = tmp.path().join("crlf.txt");
    let body = "user@example.com:hunter2\nhttps://example.com/x|bob|pw\n";
    fs::write(&lf, body).unwrap();
    fs::write(&crlf, body.replace('\n', "\r\n")).unwrap();

    let out_a = tmp.path().join("a.jsonl");
    let out_b = tmp.path().join("b.jsonl");
    let out_crlf = tmp.path().join("c.jsonl");
    for (input, out) in [(&lf, &out_a), (&lf, &out_b), (&crlf, &out_crlf)] {
        let (ok, stdout, stderr) = run_extract(&[
            "extract",
            input.to_str().unwrap(),
            "--output",
            out.to_str().unwrap(),
        ]);
        assert!(ok, "extract failed: {stdout}{stderr}");
    }

    let a = read_lines(&out_a);
    let b = read_lines(&out_b);
    assert_eq!(a, b, "two runs over the same input must agree byte for byte");
    // source_file differs, so compare everything else.
    let crlf_fields: Vec<(Option<String>, Option<String>)> = read_lines(&out_crlf)
        .iter()
        .map(|line| {
            (
                json_field(line, "password").map(|v| v.to_string()),
                json_field(line, "raw_record").map(|v| v.to_string()),
            )
        })
        .collect();
    assert_eq!(
        crlf_fields,
        vec![
            (Some("hunter2".to_string()), Some("user@example.com:hunter2".to_string())),
            (Some("pw".to_string()), Some("https://example.com/x|bob|pw".to_string())),
        ],
        "a trailing CR is a line ending, not part of the password"
    );
}

/// `--valid-only` drops the flagged records and says how many; the artifact
/// verifies against the number written.
#[test]
fn extract_valid_only_filters_and_counts() {
    let tmp = TempDir::new("extractvalid");
    let input = tmp.path().join("mixed.txt");
    fs::write(
        &input,
        "user@example.com:hunter2\n\
         user@example.com:a:b:c\n\
         this line is prose and nothing else\n",
    )
    .unwrap();
    let out = tmp.path().join("valid.jsonl");
    let (ok, stdout, stderr) = run_extract(&[
        "extract",
        input.to_str().unwrap(),
        "--output",
        out.to_str().unwrap(),
        "--valid-only",
    ]);
    assert!(ok, "extract failed: {stdout}{stderr}");
    let lines = read_lines(&out);
    assert_eq!(lines.len(), 1, "{lines:#?}");
    assert_eq!(json_field(&lines[0], "password"), Some("hunter2"));
    // The prose line is not a record at all (it is rejected with a reason); the
    // ambiguous one is a record but needs review, so `--valid-only` drops it.
    assert!(stdout.contains("filtered=1"), "filtered records are counted: {stdout}");
    assert!(stdout.contains("rejected=1"), "{stdout}");
    assert!(stdout.contains("records=1"), "{stdout}");
    assert!(stdout.contains("rejects: no_fields=1"), "{stdout}");
}

/// `--record-limit` stops early without producing a partial last line, and a
/// line longer than `--max-line-bytes` is truncated *and* flagged.
#[test]
fn extract_limits_and_truncation_are_disclosed() {
    let tmp = TempDir::new("extractlimit");
    let input = tmp.path().join("many.txt");
    let mut body = String::new();
    for index in 0..10 {
        body.push_str(&format!("user{}@example.com:pw{}\n", index, index));
    }
    fs::write(&input, body).unwrap();
    let out = tmp.path().join("limit.jsonl");
    let (ok, stdout, stderr) = run_extract(&[
        "extract",
        input.to_str().unwrap(),
        "--output",
        out.to_str().unwrap(),
        "--record-limit",
        "3",
        "--no-duplicate-scan",
    ]);
    assert!(ok, "extract failed: {stdout}{stderr}");
    assert_eq!(read_lines(&out).len(), 3);

    let long = tmp.path().join("long.txt");
    let mut huge = String::from("user@example.com:");
    huge.push_str(&"a".repeat(5000));
    huge.push('\n');
    fs::write(&long, &huge).unwrap();
    let out_long = tmp.path().join("long.jsonl");
    let (ok, stdout, stderr) = run_extract(&[
        "extract",
        long.to_str().unwrap(),
        "--output",
        out_long.to_str().unwrap(),
        "--max-line-bytes",
        "4096",
    ]);
    assert!(ok, "extract failed: {stdout}{stderr}");
    let lines = read_lines(&out_long);
    assert_eq!(lines.len(), 1);
    assert!(
        lines[0].contains("\"line_truncated\""),
        "truncation must be flagged: {}",
        lines[0]
    );
    assert!(stdout.contains("line_truncated=1"), "{stdout}");
    assert!(stdout.contains("truncated: 1"), "the count is reported: {stdout}");
    // The record keeps what was read, and nothing pretends the line was whole.
    let password = json_field(&lines[0], "password").unwrap();
    assert_eq!(password.len(), 4096 - "user@example.com:".len(), "cut at the byte cap");
}

/// Duplicate analysis flags without merging: three levels, three records kept.
#[test]
fn extract_flags_duplicates_without_merging() {
    let tmp = TempDir::new("extractdup");
    let input = tmp.path().join("dups.txt");
    fs::write(
        &input,
        "https://example.com/login|user@example.com|pw\n\
         user@example.com|pw\n\
         user@example.com|other\n\
         https://other.example.org/x|user@example.com|pw\n",
    )
    .unwrap();
    let out = tmp.path().join("dups.jsonl");
    let (ok, stdout, stderr) = run_extract(&[
        "extract",
        input.to_str().unwrap(),
        "--output",
        out.to_str().unwrap(),
    ]);
    assert!(ok, "extract failed: {stdout}{stderr}");
    let lines = read_lines(&out);
    assert_eq!(lines.len(), 4, "duplicates are never merged: {lines:#?}");
    let second = &lines[1];
    assert!(second.contains("duplicate_exact") || second.contains("duplicate_same_account"));
    assert!(
        json_field(&lines[2], "password") == Some("other"),
        "different passwords stay separate records"
    );
    assert!(lines[3].contains("\"identifier_seen_on_other_domain\""));
    assert!(stdout.contains("duplicates: records_flagged="), "{stdout}");
    // A password is never an identifier: `pw` is not reported as an account.
    assert_eq!(json_field(&lines[1], "username"), None);
}

/// A file that is not there fails loudly instead of writing an empty artifact,
/// and no staging files are left behind on success.
#[test]
fn extract_reports_missing_input_and_leaves_no_staging_files() {
    let tmp = TempDir::new("extractmissing");
    let out = tmp.path().join("out.jsonl");
    let (ok, _stdout, stderr) = run_extract(&[
        "extract",
        tmp.path().join("nope.txt").to_str().unwrap(),
        "--output",
        out.to_str().unwrap(),
    ]);
    assert!(!ok);
    assert!(stderr.contains("does not exist"), "{stderr}");

    let input = tmp.path().join("ok.txt");
    fs::write(&input, "user@example.com:pw\n").unwrap();
    let (ok, stdout, stderr) = run_extract(&[
        "extract",
        input.to_str().unwrap(),
        "--output",
        out.to_str().unwrap(),
        "--quiet",
    ]);
    assert!(ok, "extract failed: {stdout}{stderr}");
    assert!(stdout.is_empty(), "--quiet prints no summary: {stdout}");
    let leftovers: Vec<String> = fs::read_dir(tmp.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "staging files left behind: {leftovers:?}");
}

/// Lines that are not records are separated, not stored and not lost.
#[test]
fn extract_separates_non_records_into_a_rejects_artifact() {
    let tmp = TempDir::new("extractrejects");
    let input = tmp.path().join("mixed.txt");
    fs::write(
        &input,
        "user@example.com:hunter2\n\
         just some prose about nothing\n\
         # a comment line\n\
         lone@example.com\n\
         https://example.com/only-a-url\n\
         10.0.0.1, 10.0.0.2\n\
         https://portal.example.org/x|jdoe|pw\n",
    )
    .unwrap();
    let out = tmp.path().join("records.jsonl");
    let (ok, stdout, stderr) = run_extract(&[
        "extract",
        input.to_str().unwrap(),
        "--output",
        out.to_str().unwrap(),
    ]);
    assert!(ok, "extract failed: {stdout}{stderr}");

    let records = read_lines(&out);
    assert_eq!(records.len(), 2, "only real records: {records:#?}");
    assert!(stdout.contains("records=2"), "{stdout}");
    assert!(stdout.contains("rejected=5"), "{stdout}");
    assert!(stdout.contains("rejects: no_fields="), "{stdout}");
    assert!(stdout.contains("no_password="), "{stdout}");
    assert!(stdout.contains("url_only="), "{stdout}");

    // The default rejects path sits beside the artifact, and every line is
    // there with its reason and its exact text.
    let rejects_path = tmp.path().join("records.rejects.jsonl");
    let rejects = read_lines(&rejects_path);
    assert_eq!(rejects.len(), 5, "{rejects:#?}");
    let mut reasons: Vec<&str> = rejects
        .iter()
        .map(|line| json_field(line, "reason").unwrap())
        .collect();
    reasons.sort_unstable();
    assert_eq!(reasons, vec!["no_fields", "no_fields", "no_fields", "no_password", "url_only"]);
    assert_eq!(stdout.contains("no_fields=3"), true, "{stdout}");
    assert!(rejects.iter().any(|line| json_field(line, "raw_record") == Some("lone@example.com")));
    assert!(rejects
        .iter()
        .any(|line| json_field(line, "raw_record") == Some("just some prose about nothing")));
    assert!(stdout.contains("rejects:") && stdout.contains("verified=ok"), "{stdout}");

    // `--rejects-output` relocates it; `--no-rejects` keeps only the counts.
    let elsewhere = tmp.path().join("elsewhere.jsonl");
    let (ok, stdout, _) = run_extract(&[
        "extract",
        input.to_str().unwrap(),
        "--output",
        out.to_str().unwrap(),
        "--rejects-output",
        elsewhere.to_str().unwrap(),
        "--quiet",
    ]);
    assert!(ok);
    assert!(stdout.is_empty(), "--quiet prints no summary");
    assert_eq!(read_lines(&elsewhere).len(), 5);
    let (ok, stdout, _) = run_extract(&[
        "extract",
        input.to_str().unwrap(),
        "--output",
        out.to_str().unwrap(),
        "--no-rejects",
    ]);
    assert!(ok);
    assert!(stdout.contains("rejected=5"), "{stdout}");
    assert!(!tmp.path().join("records2.rejects.jsonl").exists());

    // `--keep-unclassified` writes the complete stream into the artifact.
    let complete = tmp.path().join("complete.jsonl");
    let (ok, stdout, _) = run_extract(&[
        "extract",
        input.to_str().unwrap(),
        "--output",
        complete.to_str().unwrap(),
        "--keep-unclassified",
        "--no-duplicate-scan",
    ]);
    assert!(ok);
    assert_eq!(read_lines(&complete).len(), 7, "every line is kept: {stdout}");
    assert!(stdout.contains("rejected=0"), "{stdout}");
    assert!(stdout.contains("UNCLASSIFIED="), "{stdout}");
}

/// Noise around a record — row numbers, timestamps, log levels, wrappers,
/// dangling separators — is harmonised, and every removal is disclosed.
#[test]
fn extract_harmonises_noisy_lines() {
    let tmp = TempDir::new("extractnoise");
    let input = tmp.path().join("noise.txt");
    fs::write(
        &input,
        "42. user@example.com:pw1\n\
         [7] admin|pa$$2\n\
         2026-12-26 12:00:01 INFO jane@example.com:secret3\n\
         - https://example.com/x|bob|pw4\n\
         \"user@example.com:pw5\"\n\
         <https://example.com/y|bob|pw6>\n\
         user@example.com:pw7 |\n\
         123|user@example.com|pw8\n\
         2026-12-26T12:00:01.123Z WARN [42] https://example.com:8443/a|bob|pw9\n",
    )
    .unwrap();
    let out = tmp.path().join("noise.jsonl");
    let (ok, stdout, stderr) = run_extract(&[
        "extract",
        input.to_str().unwrap(),
        "--output",
        out.to_str().unwrap(),
        "--no-duplicate-scan",
    ]);
    assert!(ok, "extract failed: {stdout}{stderr}");

    let records = read_lines(&out);
    assert_eq!(records.len(), 9, "every noisy line still yields a record: {records:#?}");
    let types: Vec<&str> = records
        .iter()
        .map(|line| json_field(line, "record_type").unwrap())
        .collect();
    assert_eq!(
        types,
        vec![
            "EMAIL_PASSWORD",
            "USERNAME_PASSWORD",
            "EMAIL_PASSWORD",
            "URL_USERNAME_PASSWORD",
            "EMAIL_PASSWORD",
            "URL_USERNAME_PASSWORD",
            "EMAIL_PASSWORD",
            "EMAIL_PASSWORD",
            "URL_USERNAME_PASSWORD",
        ]
    );
    // Passwords are what remained after the decoration, never what it hid.
    let passwords: Vec<&str> = records
        .iter()
        .map(|line| json_field(line, "password").unwrap())
        .collect();
    assert_eq!(
        passwords,
        vec!["pw1", "pa$$2", "secret3", "pw4", "pw5", "pw6", "pw7", "pw8", "pw9"]
    );
    // Every removal is named...
    for (index, note) in [
        (0, "leading_line_number_removed"),
        (1, "leading_line_number_removed"),
        (2, "leading_timestamp_removed"),
        (3, "leading_marker_removed"),
        (4, "wrapper_removed"),
        (5, "wrapper_removed"),
        (6, "trailing_separator_removed"),
        (7, "leading_line_number_removed"),
    ] {
        assert!(
            records[index].contains(note),
            "record {} must disclose {}: {}",
            index + 1,
            note,
            records[index]
        );
    }
    // ...including a stack of them.
    for note in [
        "leading_timestamp_removed",
        "leading_log_level_removed",
        "leading_line_number_removed",
    ] {
        assert!(records[8].contains(note), "stacked note {note} on the last record");
    }
    // The raw line is always the original, untouched.
    assert_eq!(
        json_field(&records[0], "raw_record"),
        Some("42. user@example.com:pw1"),
        "raw_record keeps the line as read"
    );
    // (quotes are escaped in the artifact, so the exact bytes are compared)
    assert_eq!(
        json_field(&records[4], "raw_record"),
        Some("\\\"user@example.com:pw5\\\""),
        "the wrapped raw line is kept exactly as read"
    );
}
