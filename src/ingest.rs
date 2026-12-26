use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use rusqlite::{params, Connection};

use crate::archive;
use crate::db;
use crate::recognize::{Analysis, Registry};
use crate::util::*;
use crate::walk::{self, WalkOptions};

#[derive(Clone, Debug)]
pub struct ScanConfig {
    pub mode: Mode,
    pub walk: WalkOptions,
    pub threads: usize,
    pub batch_size: usize,
    pub buffer_kb: usize,
    pub compression_level: u32,
    pub store_secrets: bool,
    pub force: bool,
    pub custom_recognizers: bool,
    pub progress: bool,
    pub max_line_bytes: usize,
    pub include_binary: bool,
    pub no_source_paths: bool,
    pub max_display_bytes: usize,
    pub queue_capacity: usize,
    pub retry_limit: usize,
    pub shutdown_timeout_ms: u64,
    pub max_memory_mb: usize,
    /// Aggregate throughput cap in records/second across all workers.
    /// 0 = unlimited (full speed).
    pub rate_limit_per_sec: usize,
    /// Intra-file parallel analysis: files larger than this many bytes are
    /// analysed across rayon workers in line-aligned byte ranges.
    /// 0 disables the feature (fully serial per-file analysis).
    pub chunk_bytes: u64,
}

impl Default for ScanConfig {
    fn default() -> Self {
        ScanConfig {
            mode: Mode::Reference,
            walk: WalkOptions::default(),
            threads: 0,
            batch_size: 500,
            buffer_kb: 64,
            compression_level: 6,
            // Sensitive values are retained exactly (encrypted at rest) by
            // default; --no-store-secrets opts back into hash-only storage.
            store_secrets: true,
            force: false,
            custom_recognizers: false,
            progress: true,
            max_line_bytes: 1024 * 1024,
            include_binary: false,
            no_source_paths: true,
            max_display_bytes: 256,
            queue_capacity: 128,
            retry_limit: 0,
            shutdown_timeout_ms: 5000,
            max_memory_mb: 0,
            rate_limit_per_sec: 0,
            chunk_bytes: env_chunk_bytes(),
        }
    }
}

/// Bytes per intra-file analysis chunk (files larger than this are split
/// across workers). Override with DATAVAULT_CHUNK_BYTES; 0 disables.
const DEFAULT_CHUNK_BYTES: u64 = 32 * 1024 * 1024;

fn env_chunk_bytes() -> u64 {
    std::env::var("DATAVAULT_CHUNK_BYTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_CHUNK_BYTES)
}

/// Bounded memoization for the two dictionary lookups every record needs
/// (field values and classifications). The first encounter of a value still
/// runs the real upsert -- including the legacy hash-only backfill in
/// `upsert_field` -- later encounters reuse the id without SQL. Once the cap
/// is reached, lookups fall through to SQL, so memory stays bounded no
/// matter how many distinct values a corpus contains.
const DICT_CACHE_LIMIT: usize = 1 << 18;

pub struct DictCache {
    fields: Mutex<HashMap<(i32, [u8; 16]), i64>>,
    classes: Mutex<HashMap<(String, String), i64>>,
}

impl Default for DictCache {
    fn default() -> Self {
        DictCache {
            fields: Mutex::new(HashMap::new()),
            classes: Mutex::new(HashMap::new()),
        }
    }
}

impl DictCache {
    fn classification_id(
        &self,
        tx: &rusqlite::Transaction,
        classification: &str,
        tags: &str,
    ) -> Result<i64> {
        let key = (classification.to_string(), tags.to_string());
        {
            let g = self.classes.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(id) = g.get(&key) {
                return Ok(*id);
            }
        }
        let id = classification_id(tx, classification, tags)?;
        let mut g = self.classes.lock().unwrap_or_else(|e| e.into_inner());
        if g.len() < DICT_CACHE_LIMIT {
            g.insert(key, id);
        }
        Ok(id)
    }

    fn field_id(&self, tx: &rusqlite::Transaction, f: &crate::recognize::Field) -> Result<i64> {
        let key = (f.category.code(), f.value_hash);
        {
            let g = self.fields.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(id) = g.get(&key) {
                return Ok(*id);
            }
        }
        let id = upsert_field(tx, f)?;
        let mut g = self.fields.lock().unwrap_or_else(|e| e.into_inner());
        if g.len() < DICT_CACHE_LIMIT {
            g.insert(key, id);
        }
        Ok(id)
    }
}

/// Shared token-bucket throttle capping aggregate scan throughput at a
/// records/second rate across all workers (the user-facing "processing
/// speed" control). Unset/zero means unlimited. Sleeps happen in short
/// slices outside the lock so pause/cancel stay responsive.
pub struct RateLimiter {
    rate: f64,
    state: Mutex<(Instant, f64)>,
}

impl RateLimiter {
    pub fn new(rate_per_sec: f64) -> Self {
        let rate = rate_per_sec.max(0.0);
        RateLimiter {
            rate,
            state: Mutex::new((Instant::now(), rate)),
        }
    }

    pub fn acquire(&self, tokens: f64, control: &crate::pipeline::ControlState) {
        if self.rate <= 0.0 || tokens <= 0.0 {
            return;
        }
        loop {
            let wait = {
                let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let now = Instant::now();
                let elapsed = now.duration_since(g.0).as_secs_f64();
                let cap = self.rate.max(tokens);
                g.1 = (g.1 + elapsed * self.rate).min(cap);
                g.0 = now;
                if g.1 >= tokens {
                    g.1 -= tokens;
                    return;
                }
                Duration::from_secs_f64((tokens - g.1) / self.rate)
            };
            if control.is_cancelled() {
                return;
            }
            std::thread::sleep(wait.min(Duration::from_millis(50)));
        }
    }
}

#[derive(Default, Debug)]
pub struct ScanSummary {
    pub files_seen: usize,
    pub files_done: usize,
    pub files_skipped: usize,
    pub records: usize,
    pub errors: Vec<String>,
    pub new_content_objects: usize,
    pub formats: HashMap<&'static str, usize>,
    pub warnings: HashMap<String, usize>,
    pub retries: usize,
    /// True when the job was finalized as cancelled (state 5). Lets the CLI
    /// distinguish "cancelled before any file was seen" (files_seen == 0,
    /// exit 0 -- the user asked for cancellation) from a genuine zero-match
    /// scan (exit 2).
    pub cancelled: bool,
    pub elapsed_ms: u128,
}

struct Draft {
    line_no: i64,
    byte_offset: i64,
    length: i64,
    analysis: Analysis,
}

fn lock<'a>(m: &'a Arc<Mutex<Connection>>) -> std::sync::MutexGuard<'a, Connection> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn progress_lock<'a>(m: &'a Arc<Mutex<Progress>>) -> std::sync::MutexGuard<'a, Progress> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn stored_source_key(path: &str, key: &[u8], no_source_paths: bool) -> String {
    if no_source_paths {
        format!("hmac:{}", hex(&hmac_sha256(key, path.as_bytes())))
    } else {
        path.to_string()
    }
}

fn classification_id(
    tx: &rusqlite::Transaction,
    classification: &str,
    tags: &str,
) -> Result<i64> {
    tx.execute(
        "INSERT OR IGNORE INTO classification_dictionary(classification, tags)
         VALUES (?1, ?2)",
        params![classification, tags],
    )?;
    Ok(tx.query_row(
        "SELECT id FROM classification_dictionary WHERE classification = ?1 AND tags = ?2",
        params![classification, tags],
        |r| r.get(0),
    )?)
}

fn upsert_field(tx: &rusqlite::Transaction, f: &crate::recognize::Field) -> Result<i64> {
    let _tm = crate::util::timing::timer(&crate::util::timing::UPSERT);
    let (nonce, ct, tag): (Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>) =
        match &f.encrypted {
            Some((n, c, t)) => (Some(n.clone()), Some(c.clone()), Some(t.to_vec())),
            None => (None, None, None),
        };
    // Probe first: after warm-up almost every lookup is a hit, and a read
    // costs a fraction of the write an unconditional upsert performs (the
    // write also lands in the WAL and inflates every commit). Writes happen
    // only for genuinely new values, plus the legacy backfill: a row
    // interned by an older scan with hash-only storage (no display) is
    // completed here when the value is reprocessed with retention enabled,
    // without disturbing rows that already carry a value.
    let existing: Option<(i64, bool, bool)> = tx
        .query_row(
            "SELECT id, display IS NOT NULL, ciphertext IS NOT NULL FROM field_dictionary
             WHERE category = ?1 AND value_hash = ?2",
            params![f.category.code(), f.value_hash.to_vec()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .ok();
    if let Some((id, has_display, has_ct)) = existing {
        let needs_display = !has_display && f.display.is_some();
        let needs_ct = !has_ct && f.encrypted.is_some();
        if !needs_display && !needs_ct {
            return Ok(id);
        }
        // Fill only the columns the row is missing (identical to the
        // COALESCE arms of the previous unconditional upsert).
        tx.execute(
            "UPDATE field_dictionary SET
               display = COALESCE(display, ?2),
               nonce = COALESCE(nonce, ?3),
               ciphertext = COALESCE(ciphertext, ?4),
               tag = COALESCE(tag, ?5)
             WHERE id = ?1",
            params![id, f.display, nonce, ct, tag],
        )?;
        return Ok(id);
    }
    let dict_id: i64 = tx.query_row(
        "INSERT INTO field_dictionary
         (category, value_hash, display, nonce, ciphertext, tag)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         RETURNING id",
        params![f.category.code(), f.value_hash.to_vec(), f.display, nonce, ct, tag],
        |r| r.get(0),
    )?;
    Ok(dict_id)
}

fn pack_analysis_fields(
    tx: &rusqlite::Transaction,
    analysis: &Analysis,
) -> Result<(Vec<u8>, i64)> {
    let mut entries = Vec::with_capacity(analysis.fields.len());
    for f in &analysis.fields {
        let dict_id = upsert_field(tx, f)?;
        entries.push((f.index, dict_id, f.confidence, f.ambiguous, f.category.code()));
    }
    Ok(pack_fields(&entries))
}

fn pack_analysis_fields_cached(
    tx: &rusqlite::Transaction,
    cache: &DictCache,
    analysis: &Analysis,
) -> Result<(Vec<u8>, i64)> {
    let mut entries = Vec::with_capacity(analysis.fields.len());
    for f in &analysis.fields {
        let dict_id = cache.field_id(tx, f)?;
        entries.push((f.index, dict_id, f.confidence, f.ambiguous, f.category.code()));
    }
    Ok(pack_fields(&entries))
}

/// True when the boxed error is SQLite `SQLITE_BUSY` — including
/// `SQLITE_BUSY_SNAPSHOT`, which the busy handler never sees: a deferred
/// transaction that reads first and writes after another connection
/// committed fails instantly with "database is locked".
fn is_sqlite_busy(e: &(dyn std::error::Error + Send + Sync + 'static)) -> bool {
    e.downcast_ref::<rusqlite::Error>()
        .map(|re| {
            matches!(
                re,
                rusqlite::Error::SqliteFailure(f, _)
                    if f.code == rusqlite::ffi::ErrorCode::DatabaseBusy
            )
        })
        .unwrap_or(false)
}

/// Insert one batch of records. The transaction reads dictionary rows
/// before inserting, so a concurrent commit (the control CLI's DDL or
/// state update, an observation command opening the vault) can poison it
/// with `SQLITE_BUSY_SNAPSHOT`, which bypasses `busy_timeout`. An
/// `IMMEDIATE` transaction avoids that but was measured +15..27% slower
/// on the high-volume corpus (the write lock is held across the
/// dictionary probes), so instead the batch is retried on a fresh
/// snapshot — free when nothing contends, correct when something does.
fn insert_batch(
    conn: &Arc<Mutex<Connection>>,
    source_id: i64,
    content_id: Option<i64>,
    drafts: &[Draft],
    cache: &DictCache,
) -> Result<()> {
    let mut wait_ms = 5u64;
    loop {
        match insert_batch_once(conn, source_id, content_id, drafts, cache) {
            Ok(()) => return Ok(()),
            Err(e) if is_sqlite_busy(e.as_ref()) && wait_ms <= 160 => {
                trace_stage(&format!(
                    "insert_batch busy, retrying snapshot in {wait_ms}ms"
                ));
                std::thread::sleep(std::time::Duration::from_millis(wait_ms));
                wait_ms *= 2;
            }
            Err(e) => return Err(e),
        }
    }
}

fn insert_batch_once(
    conn: &Arc<Mutex<Connection>>,
    source_id: i64,
    content_id: Option<i64>,
    drafts: &[Draft],
    cache: &DictCache,
) -> Result<()> {
    let _tm = crate::util::timing::timer(&crate::util::timing::INSERT);
    let mut guard = lock(conn);
    let tx = guard.transaction()?;
    {
        let mut ins_record = tx.prepare(
            "INSERT INTO record_index
             (source_id, line_no, byte_offset, length, exact_fp, norm_fp, class_id,
              category_mask, field_data, confidence, status, content_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        )?;

        for d in drafts {
            let a = &d.analysis;
            let class_id = cache.classification_id(&tx, &a.classification, &a.tags.join("|"))?;
            let (field_data, category_mask) = pack_analysis_fields_cached(&tx, cache, a)?;
            let record_status = if a.tags.contains(&"INVALID") { 1 } else { 0 };
            {
                let _tm = crate::util::timing::timer(&crate::util::timing::RECORD);
                ins_record.execute(params![
                    source_id,
                    d.line_no,
                    d.byte_offset,
                    d.length,
                    a.exact_fp.to_vec(),
                    a.norm_fp.to_vec(),
                    class_id,
                    category_mask,
                    field_data,
                    a.confidence as i64,
                    record_status,
                    content_id,
                ])?;
            }
        }
    }
    {
        let _tm = crate::util::timing::timer(&crate::util::timing::COMMIT);
        tx.commit()?;
    }
    Ok(())
}

fn update_packed_record(conn: &Connection, record_id: i64, analysis: &Analysis) -> Result<()> {
    let tx = conn.unchecked_transaction()?;
    let class_id = classification_id(&tx, &analysis.classification, &analysis.tags.join("|"))?;
    let (field_data, category_mask) = pack_analysis_fields(&tx, analysis)?;
    tx.execute(
        "UPDATE record_index SET class_id = ?2, category_mask = ?3, field_data = ?4,
         confidence = ?5, norm_fp = ?6, status = ?7 WHERE id = ?1",
        params![
            record_id,
            class_id,
            category_mask,
            field_data,
            analysis.confidence as i64,
            analysis.norm_fp.to_vec(),
            if analysis.tags.contains(&"INVALID") { 1 } else { 0 },
        ],
    )?;
    tx.commit()?;
    Ok(())
}

struct FileStat {
    records: usize,
    new_content: bool,
    formats: HashMap<&'static str, usize>,
    warnings: HashMap<String, usize>,
}

#[derive(Default)]
struct Aggregate {
    files: usize,
    records: usize,
    new_content: usize,
    formats: HashMap<&'static str, usize>,
    warnings: HashMap<String, usize>,
}

struct Progress {
    total_files: usize,
    total_bytes: u64,
    files_done: usize,
    records: usize,
    bytes_done: u64,
    current: String,
    started: Instant,
    last_print: Instant,
    enabled: bool,
    finished: bool,
}

/// A rendered progress line plus the counters to checkpoint into
/// processing_jobs. Produced while holding the progress lock; emitted
/// (stderr + database) only after the lock is dropped. Lock-order rule:
/// the progress mutex is never held while acquiring the database mutex —
/// the previous design did exactly that (print -> write_job_metrics)
/// while the worker error path acquired them in the opposite order,
/// deadlocking cancelled scans.
struct ProgressSnapshot {
    line: String,
    files_done: u64,
    records: u64,
}

fn emit_progress(snap: Option<ProgressSnapshot>, conn: &Arc<Mutex<Connection>>, job_id: i64) {
    let _tm = crate::util::timing::timer(&crate::util::timing::PROGRESS);
    if let Some(s) = snap {
        eprint!("{}", s.line);
        let _ = std::io::stderr().flush();
        let _ = lock(conn).execute(
            "UPDATE processing_jobs SET files_done = ?2, records_done = ?3 WHERE id = ?1",
            params![job_id, s.files_done as i64, s.records as i64],
        );
    }
}

impl Progress {
    fn new(total_files: usize, total_bytes: u64, enabled: bool) -> Self {
        Progress {
            total_files,
            total_bytes,
            files_done: 0,
            records: 0,
            bytes_done: 0,
            current: String::new(),
            started: Instant::now(),
            last_print: Instant::now() - Duration::from_millis(600),
            enabled,
            finished: false,
        }
    }

    fn start_file(&mut self, path: &Path) -> Option<ProgressSnapshot> {
        self.current = path.to_string_lossy().into_owned();
        self.maybe_snapshot()
    }

    fn add_records(&mut self, records: usize, bytes: u64) -> Option<ProgressSnapshot> {
        self.records += records;
        self.bytes_done = self.bytes_done.saturating_add(bytes);
        self.maybe_snapshot()
    }

    fn finish_file(&mut self, path: &Path) -> Option<ProgressSnapshot> {
        self.files_done += 1;
        self.current = path.to_string_lossy().into_owned();
        self.maybe_snapshot()
    }

    fn finish(&mut self) -> Option<ProgressSnapshot> {
        if self.enabled && !self.finished && self.total_files > 0 {
            self.finished = true;
            return self.snapshot();
        }
        None
    }

    fn maybe_snapshot(&mut self) -> Option<ProgressSnapshot> {
        if self.enabled && self.last_print.elapsed() >= Duration::from_millis(500) {
            self.snapshot()
        } else {
            None
        }
    }

    fn snapshot(&mut self) -> Option<ProgressSnapshot> {
        self.last_print = Instant::now();
        Some(ProgressSnapshot {
            line: self.render(),
            files_done: self.files_done as u64,
            records: self.records as u64,
        })
    }

    fn render(&self) -> String {
        let percent = if self.total_bytes > 0 {
            (self.bytes_done as f64 / self.total_bytes as f64 * 100.0).min(100.0)
        } else if self.total_files > 0 {
            self.files_done as f64 / self.total_files as f64 * 100.0
        } else {
            100.0
        };
        let elapsed = self.started.elapsed().as_secs_f64();
        let rate = if elapsed > 0.001 {
            self.bytes_done as f64 / elapsed
        } else {
            0.0
        };
        let current = if self.current.chars().count() > 48 {
            format!("...{}", self.current.chars().rev().take(45).collect::<String>().chars().rev().collect::<String>())
        } else {
            self.current.clone()
        };
        format!(
            "\rscan progress: {}/{} files ({:.1}%) | {} records | {} / {} | {} | {}",
            self.files_done,
            self.total_files,
            percent,
            self.records,
            progress_bytes(self.bytes_done),
            progress_bytes(self.total_bytes),
            format!("{}/s", progress_bytes(rate as u64)),
            current
        )
    }
}

fn progress_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{} B", bytes)
    }
}

fn process_file(
    conn: &Arc<Mutex<Connection>>,
    vault_root: &Path,
    key: &[u8],
    registry: &Registry,
    path: &Path,
    fp: [u8; 32],
    cfg: &ScanConfig,
    job_id: i64,
    progress: &Arc<Mutex<Progress>>,
    control: &crate::pipeline::ControlState,
    cache: &DictCache,
    rate: Option<&RateLimiter>,
) -> Result<FileStat> {
    let path_str = path.to_string_lossy().into_owned();
    let snap = progress_lock(progress).start_file(path);
    emit_progress(snap, conn, job_id);
    control.wait_if_paused()?;
    if !cfg.include_binary {
        let mut probe_file = File::open(path)?;
        let mut probe = [0u8; 8192];
        let n = probe_file.read(&mut probe)?;
        if probe[..n].contains(&0) {
            let mut warnings = HashMap::new();
            warnings.insert("binary file skipped (use --include-binary to process)".to_string(), 1);
            let snap = progress_lock(progress).finish_file(path);
            emit_progress(snap, conn, job_id);
            return Ok(FileStat {
                records: 0,
                new_content: false,
                formats: HashMap::new(),
                warnings,
            });
        }
    }
    let stored_path = stored_source_key(&path_str, key, cfg.no_source_paths);
    // Hashing, candidate byte comparison, and payload compression inside
    // put_content_parallel run WITHOUT holding the shared connection lock;
    // only short SQL phases take it. Workers therefore overlap whole-file
    // IO instead of serializing on it (previously the entire put_content,
    // including DEFLATE of the payload, ran under the global lock).
    // The fingerprint is the one run_scan already computed for change
    // detection: passing it in avoids reading and hashing every changed
    // file a second time.
    let (content_id, created) = {
        let _tm = crate::util::timing::timer(&crate::util::timing::ARCHIVE);
        archive::put_content_parallel_with_fp(
            conn,
            vault_root,
            path,
            fp,
            cfg.mode,
            cfg.compression_level,
            !cfg.no_source_paths,
        )?
    };

    let guard = lock(conn);
    let existing: Option<(i64, i64)> = guard
        .query_row(
            "SELECT id, status FROM source_files WHERE path = ?1",
            params![stored_path],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok();
    if let Some((sid, _)) = existing {
        // NOTE: fields live packed in record_index.field_data since schema
        // v3 (migrate_v3 drops the old record_fields table). Deleting the
        // record rows below removes their packed fields too; there is no
        // record_fields table to clean up. (Previously this DELETE ran
        // against the dropped table and every reprocess of a known file
        // failed with "no such table: record_fields".)
        guard.execute("DELETE FROM record_index WHERE source_id = ?1", params![sid])?;
        guard.execute(
            "UPDATE source_files SET fingerprint = ?2, size_bytes = ?3, mode = ?4,
             content_id = ?5, indexed_at = ?6, status = 2, job_id = ?7 WHERE id = ?1",
            params![sid, fp.to_vec(), file_size(path) as i64, cfg.mode.code(), content_id, now(), job_id],
        )?;
    } else {
        guard.execute(
            "INSERT INTO source_files
             (path, fingerprint, size_bytes, mode, content_id, indexed_at, status, job_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 2, ?7)",
            params![stored_path, fp.to_vec(), file_size(path) as i64, cfg.mode.code(), content_id, now(), job_id],
        )?;
    }
    let source_id: i64 = guard.query_row(
        "SELECT id FROM source_files WHERE path = ?1",
        params![stored_path],
        |r| r.get(0),
    )?;
    drop(guard);

    let cid = if cfg.mode.stores_payload() { Some(content_id) } else { None };
    // Large files analyse in parallel: line-aligned byte ranges across the
    // rayon pool (see chunked_line_pass). Everything else keeps the serial
    // per-file path. Both produce identical records -- line numbers, byte
    // offsets, analysis, format/warning totals -- and identical progress
    // accounting; only the insertion order within one large file follows
    // completion order (the same run-to-run nondeterminism the pipeline
    // already has across files).
    let (total, line_no, formats, warnings) = if cfg.chunk_bytes > 0 && file_size(path) > cfg.chunk_bytes {
        chunked_line_pass(
            conn, path, key, registry, cfg, source_id, cid, job_id, progress, control, cache, rate,
        )?
    } else {
        serial_line_pass(
            conn, path, key, registry, cfg, source_id, cid, job_id, progress, control, cache, rate,
        )?
    };

    let snap = progress_lock(progress).finish_file(path);
    emit_progress(snap, conn, job_id);

    {
        let guard = lock(conn);
        guard.execute(
            "UPDATE source_files SET line_count = ?2, status = 0 WHERE id = ?1",
            params![source_id, line_no],
        )?;
    }
    Ok(FileStat { records: total, new_content: created, formats, warnings })
}

/// Result of one file's line pass: (records, line_count, formats, warnings).
type LinePass = (usize, i64, HashMap<&'static str, usize>, HashMap<String, usize>);

/// Serial per-file line pass: the original single-threaded loop, unchanged
/// in behaviour. Returns (records, line_count, formats, warnings).
#[allow(clippy::too_many_arguments)]
fn serial_line_pass(
    conn: &Arc<Mutex<Connection>>,
    path: &Path,
    key: &[u8],
    registry: &Registry,
    cfg: &ScanConfig,
    source_id: i64,
    cid: Option<i64>,
    job_id: i64,
    progress: &Arc<Mutex<Progress>>,
    control: &crate::pipeline::ControlState,
    cache: &DictCache,
    rate: Option<&RateLimiter>,
) -> Result<LinePass> {
    let mut reader = BufReader::with_capacity(cfg.buffer_kb.max(1) * 1024, File::open(path)?);
    let mut buf = Vec::new();
    let mut offset: i64 = 0;
    let mut line_no: i64 = 0;
    let mut batch: Vec<Draft> = Vec::with_capacity(cfg.batch_size);
    let mut total = 0usize;
    let mut formats: HashMap<&'static str, usize> = HashMap::new();
    let mut warnings: HashMap<String, usize> = HashMap::new();
    let mut progress_offset: i64 = 0;

    loop {
        buf.clear();
        let n = {
            let _rt = crate::util::timing::timer(&crate::util::timing::READ);
            reader.read_until(b'\n', &mut buf)?
        };
        if n == 0 {
            break;
        }
        line_no += 1;
        let raw_len = buf.len() as i64;
        while buf.last().map(|b| *b == b'\n' || *b == b'\r').unwrap_or(false) {
            buf.pop();
        }
        // Borrow valid UTF-8 directly instead of allocating a String per
        // line (read_lossy always copied); only invalid UTF-8 pays the
        // lossy conversion, with identical content either way.
        let owned;
        let line: &str = match std::str::from_utf8(&buf) {
            Ok(s) => s,
            Err(_) => {
                owned = String::from_utf8_lossy(&buf).into_owned();
                &owned
            }
        };
        if line.trim().is_empty() {
            offset += raw_len;
            continue;
        }
        let analysis = if cfg.max_line_bytes > 0 && buf.len() > cfg.max_line_bytes {
            crate::recognize::oversized_analysis(&line)
        } else {
            registry.analyze(&line, key, cfg.store_secrets)
        };
        *formats.entry(analysis.format).or_insert(0) += 1;
        for warning in &analysis.warnings {
            *warnings.entry(warning.clone()).or_insert(0) += 1;
        }
        batch.push(Draft {
            line_no,
            byte_offset: offset,
            length: line.len() as i64,
            analysis,
        });
        if batch.len() >= cfg.batch_size {
            control.wait_if_paused()?;
            let count = batch.len();
            total += count;
            if let Some(rl) = rate {
                rl.acquire(count as f64, control);
            }
            insert_batch(conn, source_id, cid, &batch, cache)?;
            batch.clear();
            let next_offset = offset + raw_len;
            let snap = progress_lock(progress).add_records(count, (next_offset - progress_offset) as u64);
            emit_progress(snap, conn, job_id);
            progress_offset = next_offset;
        }
        offset += raw_len;
    }
    if !batch.is_empty() {
        let count = batch.len();
        total += count;
        if let Some(rl) = rate {
            rl.acquire(count as f64, control);
        }
        insert_batch(conn, source_id, cid, &batch, cache)?;
        batch.clear();
        let snap = progress_lock(progress).add_records(count, (offset - progress_offset) as u64);
        emit_progress(snap, conn, job_id);
        progress_offset = offset;
    }
    if progress_offset < offset {
        let snap = progress_lock(progress).add_records(0, (offset - progress_offset) as u64);
        emit_progress(snap, conn, job_id);
    }
    Ok((total, line_no, formats, warnings))
}

/// Message from an analysis chunk worker to the insert stream. Batches flow
/// in arrival order (the same cross-file nondeterminism the pipeline already
/// has); line numbers are final because each chunk's first line is known
/// from the discovery pass.
enum ChunkMsg {
    Batch(Vec<Draft>, u64),
    Done(HashMap<&'static str, usize>, HashMap<String, usize>, u64),
    Failed(String),
}

/// Line-aligned byte ranges for intra-file parallel analysis. Each range is
/// `(start, end, first_line, expected_lines)`; boundaries sit immediately
/// after a newline so no line ever spans two chunks, and the line numbers
/// reproduce the serial pass exactly (every read_until call counts, empty
/// lines included; an unterminated final line counts once).
fn find_chunk_ranges(path: &Path, target: u64) -> Result<(Vec<(u64, u64, i64, i64)>, i64)> {
    let _tm = crate::util::timing::timer(&crate::util::timing::RANGES);
    let mut file = File::open(path)?;
    let mut buf = vec![0u8; 4 * 1024 * 1024];
    let mut ranges: Vec<(u64, u64, i64, i64)> = Vec::new();
    let mut chunk_start: u64 = 0;
    let mut chunk_first_line: i64 = 1;
    let mut lf_in_chunk: i64 = 0;
    let mut pos: u64 = 0;
    let mut last_byte: u8 = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        last_byte = buf[n - 1];
        let mut from = 0usize;
        while let Some(rel) = buf[..n][from..].iter().position(|&b| b == b'\n') {
            let idx = from + rel;
            let after = pos + idx as u64 + 1;
            lf_in_chunk += 1;
            if after - chunk_start >= target {
                ranges.push((chunk_start, after, chunk_first_line, lf_in_chunk));
                chunk_start = after;
                chunk_first_line += lf_in_chunk;
                lf_in_chunk = 0;
            }
            from = idx + 1;
        }
        pos += n as u64;
    }
    if chunk_start < pos {
        let mut lines = lf_in_chunk;
        if last_byte != b'\n' {
            lines += 1;
        }
        ranges.push((chunk_start, pos, chunk_first_line, lines));
    }
    if ranges.is_empty() {
        ranges.push((0, pos, 1, 0));
    }
    let total_lines = ranges.last().map(|r| r.2 + r.3 - 1).unwrap_or(0).max(0);
    Ok((ranges, total_lines))
}

/// Analyse one byte range of a file. Runs on a rayon worker; sends batches
/// and a final Done to the assembler. Mirrors the serial line loop exactly
/// (trim, UTF-8, empty-line skip, oversized gate, analysis, format/warning
/// counts) -- keep the two in sync.
#[allow(clippy::too_many_arguments)]
fn analyze_chunk(
    path: &Path,
    cfg: &ScanConfig,
    registry: &Registry,
    key: &[u8],
    start: u64,
    end: u64,
    first_line: i64,
    expected_lines: i64,
    tx: &mpsc::SyncSender<ChunkMsg>,
) -> Result<()> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(start))?;
    let mut reader = BufReader::with_capacity(cfg.buffer_kb.max(1) * 1024, file);
    // Bound the reader to this chunk's byte range: ranges are line-aligned,
    // so no line ever spans two chunks.
    let mut take = (&mut reader).take(end - start);
    let mut buf = Vec::new();
    let mut local_offset: i64 = 0;
    let mut line_local: i64 = 0;
    let mut batch: Vec<Draft> = Vec::with_capacity(cfg.batch_size);
    let mut formats: HashMap<&'static str, usize> = HashMap::new();
    let mut warnings: HashMap<String, usize> = HashMap::new();
    let mut covered: u64 = 0;
    loop {
        buf.clear();
        let n = {
            let _rt = crate::util::timing::timer(&crate::util::timing::READ);
            take.read_until(b'\n', &mut buf)?
        };
        if n == 0 {
            break;
        }
        line_local += 1;
        let raw_len = buf.len() as i64;
        while buf.last().map(|b| *b == b'\n' || *b == b'\r').unwrap_or(false) {
            buf.pop();
        }
        let owned;
        let line: &str = match std::str::from_utf8(&buf) {
            Ok(s) => s,
            Err(_) => {
                owned = String::from_utf8_lossy(&buf).into_owned();
                &owned
            }
        };
        if line.trim().is_empty() {
            local_offset += raw_len;
            continue;
        }
        let analysis = if cfg.max_line_bytes > 0 && buf.len() > cfg.max_line_bytes {
            crate::recognize::oversized_analysis(&line)
        } else {
            registry.analyze(&line, key, cfg.store_secrets)
        };
        *formats.entry(analysis.format).or_insert(0) += 1;
        for warning in &analysis.warnings {
            *warnings.entry(warning.clone()).or_insert(0) += 1;
        }
        batch.push(Draft {
            line_no: first_line + line_local - 1,
            byte_offset: start as i64 + local_offset,
            length: line.len() as i64,
            analysis,
        });
        if batch.len() >= cfg.batch_size {
            let after = (local_offset + raw_len) as u64;
            let delta = after - covered;
            covered = after;
            if tx.send(ChunkMsg::Batch(std::mem::take(&mut batch), delta)).is_err() {
                return Ok(()); // assembler gone: shutting down
            }
        }
        local_offset += raw_len;
    }
    if line_local != expected_lines {
        let _ = tx.send(ChunkMsg::Failed(format!(
            "chunk line-count mismatch: read {line_local}, expected {expected_lines}"
        )));
        return Ok(());
    }
    // Flush the remainder (mirrors the serial tail flush): every pushed
    // draft must reach the assembler, not just full batch_size windows.
    if !batch.is_empty() {
        let delta = local_offset as u64 - covered;
        covered = local_offset as u64;
        if tx
            .send(ChunkMsg::Batch(std::mem::take(&mut batch), delta))
            .is_err()
        {
            return Ok(()); // assembler gone: shutting down
        }
    }
    let trailing = (end - start) - covered;
    if tx.send(ChunkMsg::Done(formats, warnings, trailing)).is_err() {
        return Ok(());
    }
    Ok(())
}

/// Drain chunk messages and insert batches as they arrive. Arrival order
/// (not line order) decides insertion order within one large file; line
/// numbers and byte offsets stay exact either way.
#[allow(clippy::too_many_arguments)]
fn insert_chunk_stream(
    rx: mpsc::Receiver<ChunkMsg>,
    conn: &Arc<Mutex<Connection>>,
    source_id: i64,
    cid: Option<i64>,
    job_id: i64,
    progress: &Arc<Mutex<Progress>>,
    control: &crate::pipeline::ControlState,
    cache: &DictCache,
    rate: Option<&RateLimiter>,
    chunk_count: usize,
    total_lines: i64,
) -> Result<LinePass> {
    let mut total = 0usize;
    let mut formats: HashMap<&'static str, usize> = HashMap::new();
    let mut warnings: HashMap<String, usize> = HashMap::new();
    let mut done_count = 0usize;
    while done_count < chunk_count {
        match rx.recv() {
            Ok(ChunkMsg::Batch(batch, bytes)) => {
                control.wait_if_paused()?;
                let count = batch.len();
                total += count;
                if let Some(rl) = rate {
                    rl.acquire(count as f64, control);
                }
                insert_batch(conn, source_id, cid, &batch, cache)?;
                let snap = progress_lock(progress).add_records(count, bytes);
                emit_progress(snap, conn, job_id);
            }
            Ok(ChunkMsg::Done(f, w, trailing)) => {
                for (k, v) in f {
                    *formats.entry(k).or_insert(0) += v;
                }
                for (k, v) in w {
                    *warnings.entry(k).or_insert(0) += v;
                }
                if trailing > 0 {
                    let snap = progress_lock(progress).add_records(0, trailing);
                    emit_progress(snap, conn, job_id);
                }
                done_count += 1;
            }
            Ok(ChunkMsg::Failed(msg)) => {
                return Err(io_err(&format!("intra-file chunk failed: {msg}")));
            }
            Err(_) => {
                return Err(io_err("intra-file chunk worker exited unexpectedly"));
            }
        }
    }
    Ok((total, total_lines, formats, warnings))
}

/// Parallel analysis for one large file: the file is split into
/// line-aligned byte ranges, each analysed on a rayon worker, and batches
/// are inserted as they arrive through a bounded channel (backpressure keeps
/// memory flat regardless of file size). Falls back to the serial pass when
/// the file yields fewer than two ranges (no suitable newline boundary).
#[allow(clippy::too_many_arguments)]
fn chunked_line_pass(
    conn: &Arc<Mutex<Connection>>,
    path: &Path,
    key: &[u8],
    registry: &Registry,
    cfg: &ScanConfig,
    source_id: i64,
    cid: Option<i64>,
    job_id: i64,
    progress: &Arc<Mutex<Progress>>,
    control: &crate::pipeline::ControlState,
    cache: &DictCache,
    rate: Option<&RateLimiter>,
) -> Result<LinePass> {
    let (ranges, total_lines) = find_chunk_ranges(path, cfg.chunk_bytes)?;
    if ranges.len() < 2 {
        return serial_line_pass(
            conn, path, key, registry, cfg, source_id, cid, job_id, progress, control, cache, rate,
        );
    }
    let chunk_count = ranges.len();
    let (tx, rx) = mpsc::sync_channel::<ChunkMsg>(8);
    let mut assembled: Result<LinePass> = Err(io_err("chunk assembly did not run"));
    rayon::scope(|s| {
        for &(start, end, first_line, expected) in &ranges {
            let tx = tx.clone();
            s.spawn(move |_| {
                let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    analyze_chunk(path, cfg, registry, key, start, end, first_line, expected, &tx)
                }));
                match res {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        let _ = tx.send(ChunkMsg::Failed(format!("intra-file chunk: {e}")));
                    }
                    Err(_) => {
                        let _ = tx.send(ChunkMsg::Failed(
                            "intra-file chunk worker panicked".to_string(),
                        ));
                    }
                }
            });
        }
        drop(tx);
        assembled = insert_chunk_stream(
            rx, conn, source_id, cid, job_id, progress, control, cache, rate, chunk_count,
            total_lines,
        );
    });
    assembled
}

#[derive(Default, Debug)]
pub struct DuplicateSummary {
    pub file_groups: usize,
    pub exact_groups: usize,
    pub normalized_groups: usize,
    pub exact_duplicate_records: usize,
    pub normalized_duplicate_records: usize,
}

fn grouped_count(conn: &Connection, table: &str, column: &str) -> Result<(usize, usize)> {
    let sql = format!(
        "SELECT COUNT(*), COALESCE(SUM(n), 0) FROM (
             SELECT COUNT(*) AS n FROM {} GROUP BY {} HAVING COUNT(*) > 1
         )",
        table, column
    );
    let (groups, members) = conn.query_row(&sql, [], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
    })?;
    Ok((groups as usize, members as usize))
}

/// Duplicate groups are computed on demand, not materialized into a second
/// fingerprint table. This avoids storing every fingerprint twice.
pub fn duplicate_summary(conn: &Connection) -> Result<DuplicateSummary> {
    let (file_groups, _) = grouped_count(conn, "source_files", "fingerprint")?;
    let (exact_groups, exact_members) = grouped_count(conn, "record_index", "exact_fp")?;
    let (normalized_groups, normalized_members) = grouped_count(conn, "record_index", "norm_fp")?;
    Ok(DuplicateSummary {
        file_groups,
        exact_groups,
        normalized_groups,
        exact_duplicate_records: exact_members,
        normalized_duplicate_records: normalized_members,
    })
}

fn effective_queue_capacity(cfg: &ScanConfig) -> usize {
    let base = cfg.queue_capacity.max(1);
    if cfg.max_memory_mb == 0 {
        return base;
    }
    let by_memory = (cfg.max_memory_mb.max(1) * 1024 * 1024 / 65_536).max(1);
    base.min(by_memory)
}

/// Stage tracing for pipeline diagnosis. Enabled with DATAVAULT_TRACE=1;
/// prints one line per stage boundary with exact counts so a scan that
/// stops progressing can be located to a single stage.
pub fn trace_enabled() -> bool {
    std::env::var_os("DATAVAULT_TRACE").is_some()
}

pub fn trace_stage(msg: &str) {
    if trace_enabled() {
        eprintln!("[trace] {}", msg);
    }
}

/// Finalize a scan cancelled before the processing pipeline started
/// (before/during discovery, or during change-detection hashing): mark the
/// job cancelled (state 5), checkpoint the truthful `files_seen`
/// denominator (files discovered/considered so far -- never inflated to a
/// total that was never established), and return an empty summary.
/// Cancellation is not recorded as a per-file processing error.
fn cancelled_before_processing(
    shared: &Arc<Mutex<Connection>>,
    job_id: i64,
    files_seen: usize,
    skipped: usize,
    started: std::time::Instant,
) -> Result<ScanSummary> {
    {
        let guard = lock(shared);
        guard.execute(
            "UPDATE processing_jobs SET state = 5, finished_at = ?2, files_seen = ?3,
             files_done = 0, records_done = 0 WHERE id = ?1",
            params![job_id, now(), files_seen as i64],
        )?;
    }
    trace_stage(&format!(
        "finalize_cancelled_early job_id={} files_seen={} skipped_unchanged={}",
        job_id, files_seen, skipped
    ));
    Ok(ScanSummary {
        files_seen,
        files_done: 0,
        files_skipped: skipped,
        records: 0,
        errors: Vec::new(),
        new_content_objects: 0,
        formats: Default::default(),
        warnings: Default::default(),
        retries: 0,
        cancelled: true,
        elapsed_ms: started.elapsed().as_millis(),
    })
}

pub fn run_scan(vault: &crate::db::Vault, cfg: &ScanConfig) -> Result<ScanSummary> {
    let started = std::time::Instant::now();

    let scan_conn = Connection::open(vault.db_path())?;
    db::pragmas(&scan_conn)?;
    db::set_meta(&scan_conn, "no_source_paths", if cfg.no_source_paths { "1" } else { "0" })?;
    db::set_meta(&scan_conn, "max_display_bytes", &cfg.max_display_bytes.to_string())?;
    db::set_meta(&scan_conn, "store_secrets", if cfg.store_secrets { "1" } else { "0" })?;
    let shared = Arc::new(Mutex::new(scan_conn));
    let _record_indexes = ScanIndexes(shared.clone());
    let mut registry = Registry::new()?;
    if cfg.custom_recognizers {
        registry.register(Box::new(crate::recognize::DemoRecognizer));
    }

    let job_id = {
        let guard = lock(&shared);
        guard.execute(
            "INSERT INTO processing_jobs(kind, root, mode, started_at, state)
             VALUES ('scan', ?1, ?2, ?3, 0)",
            params![
                cfg.walk.roots.first().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default(),
                cfg.mode.code(),
                now()
            ],
        )?;
        guard.last_insert_rowid()
    };

    // Control plane first: the job row (and therefore a target for
    // `control --pause/--resume/--cancel` from another process) exists
    // before discovery, and every stage below polls it. Previously the row
    // was created after discovery, so early-stage control was impossible
    // and a cancel issued then had no job to attach to.
    let control = crate::pipeline::ControlState::new(Some(shared.clone()), job_id);

    if control.wait_if_paused().is_err() {
        trace_stage(&format!("cancelled_before_discovery job_id={}", job_id));
        return cancelled_before_processing(&shared, job_id, 0, 0, started);
    }

    let (files, walk_errors) = walk::discover(&cfg.walk, Some(&control))?;
    trace_stage(&format!(
        "discover roots={:?} files={} walk_errors={}",
        cfg.walk.roots.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
        files.len(),
        walk_errors.len()
    ));
    if control.is_cancelled() {
        // Discovery stopped early: files_seen is the partial count found
        // so far, which is the truthful denominator for this aborted scan.
        trace_stage(&format!(
            "cancelled_during_discovery job_id={} partial_files={}",
            job_id,
            files.len()
        ));
        return cancelled_before_processing(&shared, job_id, files.len(), 0, started);
    }

    // Incremental: skip files whose content fingerprint is unchanged.
    // Hashing runs in parallel batches across cores (the dominant cost of
    // change detection on large trees); the database lock is taken only
    // briefly per file for lookups and error rows, and control is polled
    // between batches so pause/cancel observe the same states as before.
    // `changed` keeps discovery order, so downstream accounting matches
    // the old serial loop exactly.
    use rayon::prelude::*;
    // Hoisted out of the closure: capturing `&vault` would require
    // `Vault: Sync` (it holds a rusqlite Connection), but the closure
    // only needs the key bytes, which are Sync.
    let vault_key: &Vec<u8> = &vault.key;
    let mut changed: Vec<(PathBuf, [u8; 32])> = Vec::new();
    let mut skipped = 0usize;
    let mut cancelled_early = false;
    let hash_pool = rayon::ThreadPoolBuilder::new()
        .num_threads(cfg.walk.threads)
        .build()
        .unwrap_or_else(|_| rayon::ThreadPoolBuilder::new().build().unwrap());
    const HASH_BATCH: usize = 512;
    let mut idx = 0usize;
    while idx < files.len() {
        if control.wait_if_paused().is_err() {
            cancelled_early = true;
            break;
        }
        let end = (idx + HASH_BATCH).min(files.len());
        let batch: Vec<(PathBuf, String, std::result::Result<[u8; 32], String>)> =
            hash_pool.install(|| {
                files[idx..end]
                    .par_iter()
                    .map(|path| {
                        let actual_path = path.to_string_lossy().into_owned();
                        let ps =
                            stored_source_key(&actual_path, vault_key, cfg.no_source_paths);
                        let hashed = archive::hash_file(path)
                            .map_err(|e| format!("hash: {}", e));
                        (path.clone(), ps, hashed)
                    })
                    .collect()
            });
        for (path, ps, hashed) in batch {
            let fp = match hashed {
                Ok(f) => f,
                Err(msg) => {
                    let guard = lock(&shared);
                    guard.execute(
                        "INSERT INTO processing_errors(job_id, path, line_no, error_kind, created_at)
                         VALUES (?1, ?2, NULL, ?3, ?4)",
                        params![job_id, ps, msg, now()],
                    )?;
                    continue;
                }
            };
            let existing: Option<(Vec<u8>, i64, i64)> = {
                let guard = lock(&shared);
                guard
                    .query_row(
                        "SELECT fingerprint, status, mode FROM source_files WHERE path = ?1",
                        params![ps],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .ok()
            };
            let unchanged = existing.as_ref().map(|(old, status, mode)| {
                old.as_slice() == fp.as_slice() && *status == 0 && *mode == cfg.mode.code()
            }).unwrap_or(false);
            if unchanged && !cfg.force {
                skipped += 1;
            } else {
                changed.push((path, fp));
            }
        }
        idx = end;
    }

    trace_stage(&format!(
        "change_detect job_id={} changed={} skipped_unchanged={}",
        job_id,
        changed.len(),
        skipped
    ));
    // Bulk-load mode: only when files actually need reprocessing do we
    // drop the four per-record indexes (each record INSERT otherwise
    // maintains four B-trees plus WAL amplification — measured at ~50%
    // of scan wall time). The ScanIndexes guard rebuilds them on exit;
    // a no-op rescan never touches them (IF NOT EXISTS makes the guard's
    // ensure a no-op when they were never dropped).
    if !changed.is_empty() {
        let guard = lock(&shared);
        db::drop_record_indexes(&guard)?;
        trace_stage("record_indexes deferred for bulk load");
    }
    // Checkpoint the denominator immediately: a killed/cancelled scan must
    // report how many files it saw, not files_seen=0 (previously only the
    // final UPDATE wrote it, so interrupted jobs always showed 0 seen).
    {
        let guard = lock(&shared);
        guard.execute(
            "UPDATE processing_jobs SET files_seen = ?2, files_done = 0, records_done = 0 WHERE id = ?1",
            params![job_id, files.len() as i64],
        )?;
    }

    if cancelled_early {
        // Cancel requested during hashing: process nothing, finalize as
        // cancelled with exact accounting (the files_seen checkpoint above
        // is rewritten with the same truthful value by the helper).
        return cancelled_before_processing(&shared, job_id, files.len(), skipped, started);
    }

    let total_bytes = changed.iter().map(|(path, _)| file_size(path)).sum();
    let progress = Arc::new(Mutex::new(Progress::new(
        changed.len(),
        total_bytes,
        cfg.progress,
    )));
    let errors = Arc::new(Mutex::new(walk_errors));
    let totals = Arc::new(Mutex::new(Aggregate::default()));
    let key = vault.key.clone();
    let root = vault.root.clone();
    let registry = Arc::new(registry);
    let cfg = cfg.clone();
    let cache = Arc::new(DictCache::default());
    let rate_limiter = if cfg.rate_limit_per_sec > 0 {
        Some(Arc::new(RateLimiter::new(cfg.rate_limit_per_sec as f64)))
    } else {
        None
    };
    let pipe_cfg = crate::pipeline::PipelineConfig {
        workers: cfg.threads,
        queue_capacity: effective_queue_capacity(&cfg),
        shutdown_timeout_ms: cfg.shutdown_timeout_ms,
    };

    let mut pending = changed;
    let mut retries = 0;
    loop {
        let failed = Arc::new(Mutex::new(Vec::new()));
        let process = {
            let shared = shared.clone();
            let root = root.clone();
            let key = key.clone();
            let registry = registry.clone();
            let progress = progress.clone();
            let errors = errors.clone();
            let totals = totals.clone();
            let failed = failed.clone();
            let cfg = cfg.clone();
            let control = control.clone();
            let cache = cache.clone();
            let rate_limiter = rate_limiter.clone();
            move |(path, fp): (PathBuf, [u8; 32])| {
                let res = process_file(&shared, &root, &key, &registry, &path, fp, &cfg, job_id, &progress, &control, &cache, rate_limiter.as_deref());
                match res {
                    Ok(stat) => {
                        let mut t = totals.lock().unwrap_or_else(|e| e.into_inner());
                        t.files += 1;
                        t.records += stat.records;
                        if stat.new_content {
                            t.new_content += 1;
                        }
                        for (format, count) in stat.formats {
                            *t.formats.entry(format).or_insert(0) += count;
                        }
                        for (warning, count) in stat.warnings {
                            *t.warnings.entry(warning).or_insert(0) += count;
                        }
                    }
                    Err(e) => {
                        if control.is_cancelled() {
                            // The job was cancelled mid-file (wait_if_paused
                            // inside process_file). This is not a file error:
                            // record nothing, retry nothing. Any partial
                            // source_files row keeps status=2 and is
                            // reprocessed by the next scan.
                            trace_stage(&format!(
                                "worker_aborted_cancelled path={} error={}",
                                path.display(),
                                e
                            ));
                        } else {
                            // Lock-order rule: take each lock, do its work,
                            // and drop it before acquiring the next. The old
                            // code held errors -> database -> failed ->
                            // progress simultaneously, which deadlocked
                            // against progress printing (progress -> database).
                            {
                                let mut errs = errors.lock().unwrap_or_else(|e| e.into_inner());
                                errs.push(format!("{}: {}", path.display(), e));
                            }
                            let path_string = stored_source_key(path.to_string_lossy().as_ref(), &key, cfg.no_source_paths);
                            {
                                let guard = lock(&shared);
                                let _ = guard.execute(
                                    "INSERT INTO processing_errors(job_id, path, line_no, error_kind, created_at)
                                     VALUES (?1, ?2, NULL, ?3, ?4)",
                                    params![job_id, path_string, format!("{}", e), now()],
                                );
                                let _ = guard.execute(
                                    "UPDATE source_files SET status = 2 WHERE path = ?1",
                                    params![path_string],
                                );
                            }
                            failed.lock().unwrap_or_else(|e| e.into_inner()).push((path.clone(), fp));
                            let snap = progress_lock(&progress).finish_file(&path);
                            emit_progress(snap, &shared, job_id);
                        }
                    }
                }
            }
        };
        trace_stage(&format!(
            "pipeline_start attempt={} pending={} workers={} queue_capacity={}",
            retries, pending.len(), pipe_cfg.workers, pipe_cfg.queue_capacity
        ));
        let stats = crate::pipeline::run(pending.clone(), pipe_cfg.clone(), control.clone(), process)?;
        trace_stage(&format!(
            "pipeline_stats attempt={} submitted_total={} submitted={} received={} discarded={} handed_to_worker={} left_in_queue={} never_submitted={}",
            retries,
            stats.submitted_total,
            stats.submitted,
            stats.received,
            stats.discarded,
            stats.handed_to_worker(),
            stats.left_in_queue(),
            stats.never_submitted()
        ));
        let remaining = failed.lock().unwrap_or_else(|e| e.into_inner()).clone();
        trace_stage(&format!(
            "pipeline_end attempt={} failed={} cancelled={}",
            retries,
            remaining.len(),
            control.is_cancelled()
        ));
        if remaining.is_empty() || retries >= cfg.retry_limit || control.is_cancelled() {
            break;
        }
        retries += 1;
        pending = remaining;
    }
    {
        let snap = progress_lock(&progress).finish();
        emit_progress(snap, &shared, job_id);
        if cfg.progress {
            eprintln!();
        }
    }

    let aggregate = totals.lock().unwrap_or_else(|e| e.into_inner());
    let files_done = aggregate.files;
    let records = aggregate.records;
    let new_content = aggregate.new_content;
    let formats = aggregate.formats.clone();
    let warnings = aggregate.warnings.clone();
    drop(aggregate);
    let cancelled = {
        let guard = lock(&shared);
        let final_state = if control.is_cancelled() {
            5
        } else if errors.lock().unwrap_or_else(|e| e.into_inner()).is_empty() {
            1
        } else {
            2
        };
        guard.execute(
            "UPDATE processing_jobs SET state = ?2, finished_at = ?3, files_seen = ?4,
             files_done = ?5, records_done = ?6 WHERE id = ?1",
            params![job_id, final_state, now(), files.len() as i64, files_done as i64, records as i64],
        )?;
        trace_stage(&format!(
            "finalize job_id={} state={} files_seen={} files_done={} records={} new_content={} retries={}",
            job_id, final_state, files.len(), files_done, records, new_content, retries
        ));
        db::checkpoint(&guard)?;
        // Bounded bookkeeping: a scan is the one command that adds a job row on
        // every run, so it is also the right place to fold old history away.
        // Guarded by a cheap count, so an ordinary scan writes nothing here.
        crate::db::prune_bookkeeping_if_large(&guard)?;
        final_state == 5
    };

    let errs = errors.lock().unwrap_or_else(|e| e.into_inner()).clone();

    Ok(ScanSummary {
        files_seen: files.len(),
        files_done,
        files_skipped: skipped,
        records,
        errors: errs,
        new_content_objects: new_content,
        formats,
        warnings,
        retries,
        cancelled,
        elapsed_ms: started.elapsed().as_millis(),
    })
}

pub fn resume(vault: &crate::db::Vault, cfg: &ScanConfig) -> Result<ScanSummary> {
    let pending: Vec<String> = {
        let mut stmt = vault.conn.prepare(
            "SELECT DISTINCT root FROM processing_jobs
             WHERE state != 1 AND root IS NOT NULL AND root != ''",
        )?;
        let rows = stmt.query_map([], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        rows
    };
    let mut cfg2 = cfg.clone();
    if !pending.is_empty() && cfg2.walk.roots.is_empty() {
        cfg2.walk.roots = pending.into_iter().map(PathBuf::from).collect();
    }
    run_scan(vault, &cfg2)
}

pub fn duplicate_report(vault: &crate::db::Vault) -> Result<DuplicateSummary> {
    duplicate_summary(&vault.conn)
}

pub fn reclassify(vault: &crate::db::Vault, limit: usize, store_secrets: bool) -> Result<usize> {
    let registry = Registry::new()?;
    let max_display = db::get_meta(&vault.conn, "max_display_bytes")?
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(256);
    let rows: Vec<(i64, String, i64, i64, i64, i64, Option<i64>)> = {
        let mut stmt = vault.conn.prepare(
            "SELECT r.id, s.path, r.byte_offset, r.length, r.class_id, s.mode, r.content_id
             FROM record_index r JOIN source_files s ON s.id = r.source_id
             ORDER BY r.id LIMIT ?1",
        )?;
        let collected = stmt.query_map(params![limit as i64], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?))
        })?
        .collect::<std::result::Result<_, _>>()?;
        collected
    };
    // Retrieve + recognize in parallel chunks (file IO and the regex
    // analysis dominate reclassify cost); each chunk reads through its
    // own connection, and updates are applied sequentially on the single
    // vault connection in original row order, so the final state and
    // count match the old serial loop exactly.
    use rayon::prelude::*;
    const RECLASSIFY_CHUNK: usize = 128;
    let db_path = vault.db_path();
    let root = vault.root.clone();
    let key: &Vec<u8> = &vault.key;
    let analyzed: Vec<Result<Vec<(i64, Analysis)>>> = rows
        .par_chunks(RECLASSIFY_CHUNK)
        .map(|chunk| {
            let conn = Connection::open(&db_path)?;
            let mut out = Vec::with_capacity(chunk.len());
            for (rid, path, offset, length, _class, mode_code, content_id) in chunk {
                let line = match archive::retrieve_line(
                    &conn,
                    &root,
                    path,
                    Mode::from_code(*mode_code),
                    *content_id,
                    *offset,
                    *length,
                ) {
                    Ok(l) => l,
                    Err(_) => continue,
                };
                let analysis =
                    registry.analyze_with_limit(&line, key, store_secrets, max_display);
                out.push((*rid, analysis));
            }
            Ok(out)
        })
        .collect();
    let mut count = 0;
    for chunk_result in analyzed {
        for (rid, analysis) in chunk_result? {
            update_packed_record(&vault.conn, rid, &analysis)?;
            count += 1;
        }
    }
    Ok(count)
}

pub fn migrate_to_archive(vault: &crate::db::Vault, target: Mode, level: u32) -> Result<usize> {
    let no_paths = db::get_meta(&vault.conn, "no_source_paths")?
        .map(|v| v == "1")
        .unwrap_or(false);
    let rows: Vec<(i64, String)> = {
        let mut stmt = vault.conn.prepare(
            "SELECT id, path FROM source_files WHERE mode = 0 ORDER BY id",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<std::result::Result<_, _>>()?;
        rows
    };
    // Parallel compression: hashing, candidate comparison and DEFLATE
    // (the dominant cost) run across cores through put_content_parallel,
    // which is race-safe for identical content converging on one payload.
    // Each file's row updates run on the same shared connection right
    // after its content is stored, so a failure leaves exactly the files
    // processed before it migrated -- same as the old serial loop.
    use rayon::prelude::*;
    let shared = Arc::new(Mutex::new(Connection::open(vault.db_path())?));
    db::pragmas(&lock(&shared))?;
    let root = vault.root.clone();
    let results: Vec<Result<bool>> = rows
        .par_iter()
        .map(|(id, path)| {
            let p = Path::new(path);
            if !p.exists() {
                return Ok(false);
            }
            let (content_id, _) = archive::put_content_parallel(
                &shared,
                &root,
                p,
                target,
                level,
                !no_paths,
            )?;
            let guard = lock(&shared);
            guard.execute(
                "UPDATE source_files SET mode = ?2, content_id = ?3 WHERE id = ?1",
                params![*id, target.code(), content_id],
            )?;
            guard.execute(
                "UPDATE record_index SET content_id = ?2 WHERE source_id = ?1",
                params![*id, content_id],
            )?;
            Ok(true)
        })
        .collect();
    let mut migrated = 0;
    for r in results {
        if r? {
            migrated += 1;
        }
    }
    db::checkpoint(&vault.conn)?;
    Ok(migrated)
}

/// Restores the scan-deferred `record_index` secondary indexes when the
/// scan exits — normal completion, cancellation, or error. Runs inside
/// `Drop` so no exit path can leave the vault without its query indexes;
/// the next `db::open` would rebuild them anyway (init_schema).
struct ScanIndexes(Arc<Mutex<Connection>>);

impl Drop for ScanIndexes {
    fn drop(&mut self) {
        let guard = match self.0.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        match crate::db::ensure_record_indexes(&guard) {
            Ok(()) => trace_stage("record_indexes rebuilt"),
            Err(e) => trace_stage(&format!("record_indexes rebuild FAILED: {}", e)),
        }
    }
}

pub fn index_maintenance(vault: &crate::db::Vault) -> Result<()> {
    // Also the recovery path for indexes left deferred by a killed scan.
    crate::db::ensure_record_indexes(&vault.conn)?;
    vault.conn.execute_batch("ANALYZE; PRAGMA optimize;")?;
    db::checkpoint(&vault.conn)?;
    Ok(())
}
