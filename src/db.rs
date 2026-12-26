use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, OptionalExtension};

use crate::util::*;

pub const SCHEMA: &str = include_str!("../migrations/001_init.sql");
pub const MIGRATION_002: &str = include_str!("../migrations/002_drop_unused_indexes.sql");
pub const MIGRATION_003: &str = include_str!("../migrations/003_packed_fields.sql");
pub const MIGRATION_004: &str = include_str!("../migrations/004_compact_columns.sql");
pub const MIGRATION_005: &str = include_str!("../migrations/005_report_statistics.sql");

pub struct Vault {
    pub root: PathBuf,
    pub conn: Connection,
    pub key: Vec<u8>,
}

impl Vault {
    pub fn open(root: &Path, create: bool) -> Result<Vault> {
        let db_path = root.join("vault.db");
        if !create && !db_path.exists() {
            return Err(io_err("vault does not exist; run `datavault scan` first"));
        }
        if create {
            ensure_dir(root)?;
            ensure_dir(&root.join("archive"))?;
            ensure_dir(&root.join("exports"))?;
        }
        let conn = Connection::open(&db_path)?;
        pragmas(&conn)?;
        init_schema(&conn)?;
        let key = load_key(root)?;
        Ok(Vault { root: root.to_path_buf(), conn, key })
    }

    pub fn db_path(&self) -> PathBuf {
        self.root.join("vault.db")
    }

    pub fn export_dir(&self) -> PathBuf {
        self.root.join("exports")
    }

    pub fn db_total_size(&self) -> u64 {
        let base = self.db_path();
        let mut total = file_size(&base);
        for suffix in ["-wal", "-shm"] {
            let p = PathBuf::from(format!("{}{}", base.display(), suffix));
            total += file_size(&p);
        }
        total
    }
}

pub fn pragmas(conn: &Connection) -> Result<()> {
    // Sized for high-end hardware: the page cache scales with RAM
    // (64 MiB..1 GiB) instead of a fixed 16 MiB, mmap lets the OS page
    // cache serve database pages without read syscalls, and a larger
    // WAL autocheckpoint avoids checkpoint stalls mid-scan. WAL +
    // synchronous=NORMAL keep crash safety (scans are resumable).
    let cache_kib = sqlite_cache_kib();
    conn.execute_batch(
        "PRAGMA page_size=4096;
         PRAGMA journal_mode=WAL;
         PRAGMA synchronous=NORMAL;
         PRAGMA foreign_keys=ON;
         PRAGMA temp_store=MEMORY;
         PRAGMA busy_timeout=10000;",
    )?;
    conn.execute_batch(&format!(
        "PRAGMA cache_size={};
         PRAGMA mmap_size=268435456;
         PRAGMA journal_size_limit=67108864;
         PRAGMA wal_autocheckpoint=10000;",
        cache_kib
    ))?;
    Ok(())
}

fn table_exists(conn: &Connection, name: &str) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        params![name],
        |r| r.get::<_, i64>(0),
    )? > 0)
}

fn column_exists(conn: &Connection, table: &str, column: &str) -> Result<bool> {
    let sql = format!("PRAGMA table_info({})", table);
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name == column {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Convert v1/v2 rows to packed field references and dictionary-encoded
/// classification/tags. This is a one-time format migration; it is idempotent
/// and runs only when schema_version < 3.
/// Final index set, identical to migrations/004_compact_columns.sql.
/// Table rebuilds in migrate_v4 drop the rebuilt table (and its indexes), so
/// `init_schema` re-creates this set whenever `schema_is_current` says anything
/// is missing.  IF NOT EXISTS makes it a no-op for databases that already have
/// the indexes.
/// The per-record indexes on `record_index`. Every record INSERT maintains
/// all of them (B-tree pages + WAL amplification), which measures as roughly
/// half of total scan wall time. Scans therefore drop them for the bulk load
/// and rebuild them before finishing — see `ingest::ScanIndexes`. Everything
/// else (dictionary, file, archive, error indexes) is small or per-file and
/// stays.
///
/// `idx_ri_status` is a *partial* index: only rows whose status is not ok are
/// indexed, so `search --status error` walks a handful of index entries instead
/// of scanning every record to find the rare ones, while a healthy vault pays
/// almost nothing to maintain it (no page for the common case at all).
const RECORD_INDEXES: &str = "CREATE INDEX IF NOT EXISTS idx_ri_source ON record_index(source_id);
         CREATE INDEX IF NOT EXISTS idx_ri_exact ON record_index(exact_fp);
         CREATE INDEX IF NOT EXISTS idx_ri_norm ON record_index(norm_fp);
         CREATE INDEX IF NOT EXISTS idx_ri_class ON record_index(class_id);
         CREATE INDEX IF NOT EXISTS idx_ri_status ON record_index(id) WHERE status <> 0;";

/// Drop the per-record indexes before a bulk load (write path only; the
/// rows themselves are untouched). Idempotent.
pub fn drop_record_indexes(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "DROP INDEX IF EXISTS idx_ri_source;
         DROP INDEX IF EXISTS idx_ri_exact;
         DROP INDEX IF EXISTS idx_ri_norm;
         DROP INDEX IF EXISTS idx_ri_class;
         DROP INDEX IF EXISTS idx_ri_status;",
    )?;
    Ok(())
}

/// Rebuild the per-record indexes if they are missing (after a deferred
/// scan, or an interrupted one whose guard never ran). Idempotent.
pub fn ensure_record_indexes(conn: &Connection) -> Result<()> {
    conn.execute_batch(RECORD_INDEXES)?;
    Ok(())
}

fn ensure_indexes(conn: &Connection) -> Result<()> {
    let record_indexes = RECORD_INDEXES.replace('\n', " ");
    conn.execute_batch(&format!(
        "{record_indexes}
         CREATE INDEX IF NOT EXISTS idx_cd_classification ON classification_dictionary(classification);
         CREATE INDEX IF NOT EXISTS idx_sf_fingerprint ON source_files(fingerprint);
         CREATE INDEX IF NOT EXISTS idx_co_fingerprint ON content_objects(fingerprint);
         CREATE INDEX IF NOT EXISTS idx_ab_content ON archive_blocks(content_id, ordinal);
         CREATE INDEX IF NOT EXISTS idx_pe_job ON processing_errors(job_id);",
    ))?;
    Ok(())
}

fn migrate_v3(conn: &Connection) -> Result<()> {
    let tx = conn.unchecked_transaction()?;

    // Packed-field columns must exist before the UPDATEs below. Add them
    // behind column_exists checks: a bare ALTER .. ADD COLUMN fails if the
    // column is already present (early builds varied).
    if !column_exists(&tx, "record_index", "class_id")? {
        tx.execute_batch("ALTER TABLE record_index ADD COLUMN class_id INTEGER NOT NULL DEFAULT 0")?;
    }
    if !column_exists(&tx, "record_index", "category_mask")? {
        tx.execute_batch("ALTER TABLE record_index ADD COLUMN category_mask INTEGER NOT NULL DEFAULT 0")?;
    }
    if !column_exists(&tx, "record_index", "field_data")? {
        tx.execute_batch("ALTER TABLE record_index ADD COLUMN field_data BLOB NOT NULL DEFAULT x''")?;
    }

    if column_exists(&tx, "record_index", "classification")? {
        let rows: Vec<(i64, String, String)> = {
            let mut stmt = tx.prepare("SELECT id, classification, tags FROM record_index")?;
            let collected = stmt.query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?
                .collect::<std::result::Result<_, _>>()?;
            collected
        };
        for (record_id, classification, tags) in rows {
            tx.execute(
                "INSERT OR IGNORE INTO classification_dictionary(classification, tags)
                 VALUES (?1, ?2)",
                params![classification, tags],
            )?;
            let class_id: i64 = tx.query_row(
                "SELECT id FROM classification_dictionary WHERE classification = ?1 AND tags = ?2",
                params![classification, tags],
                |r| r.get(0),
            )?;
            tx.execute(
                "UPDATE record_index SET class_id = ?2 WHERE id = ?1",
                params![record_id, class_id],
            )?;
        }
    }

    if table_exists(&tx, "record_fields")? {
        let rows: Vec<(i64, i64, i64, i64, i64, i32)> = {
            let mut stmt = tx.prepare(
                "SELECT rf.record_id, rf.ordinal, rf.dict_id, rf.confidence,
                        rf.ambiguous, fd.category
                 FROM record_fields rf JOIN field_dictionary fd ON fd.id = rf.dict_id
                 ORDER BY rf.record_id, rf.ordinal",
            )?;
            let collected = stmt.query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
            })?
                .collect::<std::result::Result<_, _>>()?;
            collected
        };
        let mut grouped: HashMap<i64, Vec<(usize, i64, u16, bool, i32)>> = HashMap::new();
        for (record_id, ordinal, dict_id, confidence, ambiguous, category) in rows {
            grouped.entry(record_id).or_default().push((
                ordinal as usize,
                dict_id,
                confidence as u16,
                ambiguous != 0,
                category,
            ));
        }
        for (record_id, entries) in grouped {
            let (data, mask) = pack_fields(&entries);
            tx.execute(
                "UPDATE record_index SET field_data = ?2, category_mask = ?3 WHERE id = ?1",
                params![record_id, data, mask],
            )?;
        }
        tx.execute("DROP TABLE record_fields", [])?;
    }

    tx.execute("DROP TABLE IF EXISTS duplicate_groups", [])?;
    if column_exists(&tx, "record_index", "classification")? {
        tx.execute_batch("ALTER TABLE record_index DROP COLUMN classification")?;
    }
    if column_exists(&tx, "record_index", "tags")? {
        tx.execute_batch("ALTER TABLE record_index DROP COLUMN tags")?;
    }
    tx.commit()?;
    // Dropped tables/columns leave free pages; reclaim them immediately so the
    // migration does not report the pre-migration file size as managed storage.
    conn.execute_batch("VACUUM;")?;
    Ok(())
}

/// v4 removes columns that do not justify their per-row/per-value storage cost.
/// Each rebuild preserves the primary identifiers and all remaining data.
fn migrate_v4(conn: &Connection) -> Result<()> {
    conn.execute_batch(MIGRATION_004)?;
    conn.execute_batch("PRAGMA foreign_keys=OFF")?;
    let tx = conn.unchecked_transaction()?;

    if column_exists(&tx, "content_objects", "created_at")? {
        tx.execute_batch(
            "CREATE TABLE content_objects_v4 (
                id INTEGER PRIMARY KEY,
                fingerprint BLOB NOT NULL,
                size_bytes INTEGER NOT NULL,
                compressed_bytes INTEGER NOT NULL DEFAULT 0,
                block_count INTEGER NOT NULL DEFAULT 0,
                codec INTEGER NOT NULL DEFAULT 0,
                reference_path TEXT NOT NULL,
                ref_count INTEGER NOT NULL DEFAULT 0,
                verified INTEGER NOT NULL DEFAULT 0
            );
            INSERT INTO content_objects_v4
                (id, fingerprint, size_bytes, compressed_bytes, block_count, codec,
                 reference_path, ref_count, verified)
                SELECT id, fingerprint, size_bytes, compressed_bytes, block_count, codec,
                       reference_path, ref_count, verified FROM content_objects;
            DROP TABLE content_objects;
            ALTER TABLE content_objects_v4 RENAME TO content_objects;",
        )?;
    }

    if column_exists(&tx, "source_files", "modified_ns")? {
        tx.execute_batch(
            "CREATE TABLE source_files_v4 (
                id INTEGER PRIMARY KEY,
                path TEXT NOT NULL UNIQUE,
                fingerprint BLOB NOT NULL,
                size_bytes INTEGER NOT NULL,
                line_count INTEGER NOT NULL DEFAULT 0,
                mode INTEGER NOT NULL DEFAULT 0,
                content_id INTEGER REFERENCES content_objects(id),
                indexed_at INTEGER NOT NULL,
                status INTEGER NOT NULL DEFAULT 0,
                job_id INTEGER
            );
            INSERT INTO source_files_v4
                (id, path, fingerprint, size_bytes, line_count, mode, content_id,
                 indexed_at, status, job_id)
                SELECT id, path, fingerprint, size_bytes, line_count, mode, content_id,
                       indexed_at, status, job_id FROM source_files;
            DROP TABLE source_files;
            ALTER TABLE source_files_v4 RENAME TO source_files;",
        )?;
    }

    if column_exists(&tx, "field_dictionary", "ref_count")? {
        tx.execute_batch(
            "CREATE TABLE field_dictionary_v4 (
                id INTEGER PRIMARY KEY,
                category INTEGER NOT NULL,
                value_hash BLOB NOT NULL,
                display TEXT,
                nonce BLOB,
                ciphertext BLOB,
                tag BLOB,
                UNIQUE(category, value_hash)
            );
            INSERT INTO field_dictionary_v4
                (id, category, value_hash, display, nonce, ciphertext, tag)
                SELECT id, category, value_hash, display, nonce, ciphertext, tag
                FROM field_dictionary;
            DROP TABLE field_dictionary;
            ALTER TABLE field_dictionary_v4 RENAME TO field_dictionary;",
        )?;
    }

    if column_exists(&tx, "record_index", "field_count")?
        || column_exists(&tx, "record_index", "delimiter_id")?
    {
        tx.execute_batch(
            "CREATE TABLE record_index_v4 (
                id INTEGER PRIMARY KEY,
                source_id INTEGER NOT NULL REFERENCES source_files(id),
                line_no INTEGER,
                byte_offset INTEGER NOT NULL,
                length INTEGER NOT NULL,
                exact_fp BLOB NOT NULL,
                norm_fp BLOB NOT NULL,
                class_id INTEGER NOT NULL REFERENCES classification_dictionary(id),
                category_mask INTEGER NOT NULL DEFAULT 0,
                field_data BLOB NOT NULL DEFAULT x'',
                confidence INTEGER NOT NULL,
                status INTEGER NOT NULL DEFAULT 0,
                content_id INTEGER
            );
            INSERT INTO record_index_v4
                (id, source_id, line_no, byte_offset, length, exact_fp, norm_fp,
                 class_id, category_mask, field_data, confidence, status, content_id)
                SELECT id, source_id, line_no, byte_offset, length, exact_fp, norm_fp,
                       class_id, category_mask, field_data, confidence, status, content_id
                FROM record_index;
            DROP TABLE record_index;
            ALTER TABLE record_index_v4 RENAME TO record_index;
            CREATE INDEX idx_ri_source ON record_index(source_id);",
        )?;
    }

    // Backfill dangling class_id references (Stage 3 candidate B, proven
    // by fixture: PRAGMA foreign_key_check reported the class_id=0 rows).
    // Rows migrated from shapes without text classifications kept the
    // ADD COLUMN default class_id = 0, which references no dictionary
    // row. Point every orphan at an explicit ('unknown', '') sentinel so
    // the upgraded database satisfies its own foreign keys. This runs
    // for every <4 upgrade (v1/v2 reach it after migrate_v3; v3 reaches
    // it directly), inside the same transaction as the rebuilds.
    if column_exists(&tx, "record_index", "class_id")?
        && table_exists(&tx, "classification_dictionary")?
    {
        // Insert the sentinel only when an orphan actually exists, so
        // clean upgrades do not gain an unused dictionary row.
        tx.execute(
            "INSERT OR IGNORE INTO classification_dictionary(classification, tags)
             SELECT 'unknown', ''
             WHERE EXISTS (
                 SELECT 1 FROM record_index
                 WHERE class_id NOT IN (SELECT id FROM classification_dictionary))",
            [],
        )?;
        tx.execute(
            "UPDATE record_index
             SET class_id = (SELECT id FROM classification_dictionary
                             WHERE classification = 'unknown' AND tags = '')
             WHERE class_id NOT IN (SELECT id FROM classification_dictionary)",
            [],
        )?;
    }

    tx.commit()?;
    conn.execute_batch("PRAGMA foreign_keys=ON; VACUUM;")?;
    Ok(())
}

/// Explicitly replace stored source paths with keyed HMAC identifiers. This is
/// never run implicitly during migration; it is an operator-requested action.
pub fn remove_source_paths(conn: &Connection, key: &[u8]) -> Result<usize> {
    let rows: Vec<(i64, String)> = {
        let mut stmt = conn.prepare(
            "SELECT id, path FROM source_files WHERE path NOT LIKE 'hmac:%'",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<std::result::Result<_, _>>()?;
        rows
    };
    let tx = conn.unchecked_transaction()?;
    let mut changed = 0;
    for (id, path) in rows {
        let replacement = format!("hmac:{}", hex(&hmac_sha256(key, path.as_bytes())));
        tx.execute(
            "UPDATE source_files SET path = ?2 WHERE id = ?1",
            params![id, replacement],
        )?;
        changed += 1;
    }
    tx.execute(
        "UPDATE content_objects SET reference_path = '' WHERE reference_path != ''",
        [],
    )?;
    set_meta(conn, "no_source_paths", "1")?;
    tx.commit()?;
    conn.execute_batch("VACUUM;")?;
    Ok(changed)
}

/// Meta rows every vault must carry.  Inserted with `INSERT OR IGNORE`, so a
/// vault that already has them has nothing to write.
///
/// `job_retention` / `stats_retention` bound the append-only bookkeeping tables
/// (`processing_jobs`, `storage_statistics`); 0 keeps everything.
const META_DEFAULTS: [(&str, &str); 6] = [
    ("export_retention_days", "0"),
    ("store_secrets", "1"),
    ("no_source_paths", "1"),
    ("max_display_bytes", "256"),
    ("job_retention", "200"),
    ("stats_retention", "500"),
];

/// Every index the schema requires.  Kept in one place so "is this vault up to
/// date?" is one query instead of nine DDL statements.
const EXPECTED_INDEXES: [&str; 10] = [
    "idx_ri_source",
    "idx_ri_exact",
    "idx_ri_norm",
    "idx_ri_class",
    "idx_ri_status",
    "idx_cd_classification",
    "idx_sf_fingerprint",
    "idx_co_fingerprint",
    "idx_ab_content",
    "idx_pe_job",
];

/// True when this vault needs no DDL and no default rows: current schema
/// version, every required index present, every default meta key present.
///
/// This is what keeps a read-only command cheap and side-effect free.  Before
/// this check, *every* invocation -- including `search`, `stats`, `report`,
/// `export` and `verify` -- executed nine `CREATE INDEX IF NOT EXISTS`
/// statements and four `INSERT OR IGNORE`s against the vault.  Those statements
/// change nothing, but each one still opens a write transaction, so concurrent
/// readers serialised on the write lock and a command that only reads could
/// leave WAL frames (and `-wal`/`-shm` files) behind.
fn schema_is_current(conn: &Connection) -> Result<bool> {
    if !table_exists(conn, "record_index")? {
        return Ok(false);
    }
    let version = get_meta(conn, "schema_version")?
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(1);
    if version < 5 {
        return Ok(false);
    }
    let index_placeholders = vec!["?"; EXPECTED_INDEXES.len()].join(",");
    let index_count: i64 = conn.query_row(
        &format!(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name IN ({})",
            index_placeholders
        ),
        rusqlite::params_from_iter(EXPECTED_INDEXES.iter().copied()),
        |r| r.get(0),
    )?;
    if index_count as usize != EXPECTED_INDEXES.len() {
        return Ok(false);
    }
    let key_placeholders = vec!["?"; META_DEFAULTS.len()].join(",");
    let key_count: i64 = conn.query_row(
        &format!("SELECT COUNT(*) FROM meta WHERE key IN ({})", key_placeholders),
        rusqlite::params_from_iter(META_DEFAULTS.iter().map(|(key, _)| *key)),
        |r| r.get(0),
    )?;
    Ok(key_count as usize == META_DEFAULTS.len())
}

pub fn init_schema(conn: &Connection) -> Result<()> {
    if !table_exists(conn, "record_index")? {
        conn.execute_batch(SCHEMA)?;
        set_meta(conn, "schema_version", "5")?;
    } else {
        let version = get_meta(conn, "schema_version")?
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(1);
        if version < 3 {
            conn.execute_batch(MIGRATION_002)?;
            conn.execute_batch(MIGRATION_003)?;
            migrate_v3(conn)?;
            set_meta(conn, "schema_version", "3")?;
        }
        if version < 4 {
            migrate_v4(conn)?;
            set_meta(conn, "schema_version", "4")?;
        }
        if version < 5 {
            conn.execute_batch(MIGRATION_005)?;
            set_meta(conn, "schema_version", "5")?;
        }
        if schema_is_current(conn)? {
            // Nothing to create and nothing to insert: leave the vault
            // untouched, so a read command never takes the write lock.
            return Ok(());
        }
    }
    for (key, value) in META_DEFAULTS {
        conn.execute(
            "INSERT OR IGNORE INTO meta(key, value) VALUES (?1, ?2)",
            params![key, value],
        )?;
    }
    ensure_indexes(conn)?;
    Ok(())
}

/// Keep the append-only bookkeeping tables bounded.
///
/// `processing_jobs`, `processing_errors` and `storage_statistics` grow with
/// every scan and every `stats --persist`, and nothing ever removed a row: on a
/// long-lived vault `jobs`, `report` and `stats` get slower forever because
/// their inputs never shrink.  Retention comes from the vault's own `meta`
/// (`job_retention`, `stats_retention`); 0 keeps everything.
///
/// A job that has not finished yet is never pruned: it is the row a running
/// `control` or `resume` needs to find.
pub fn prune_bookkeeping(conn: &Connection) -> Result<(u64, u64, u64)> {
    let keep_jobs: i64 = get_meta(conn, "job_retention")?
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(200);
    let keep_stats: i64 = get_meta(conn, "stats_retention")?
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(500);
    let mut jobs = 0u64;
    let mut errors = 0u64;
    let mut statistics = 0u64;
    if keep_jobs > 0 {
        jobs = conn.execute(
            "DELETE FROM processing_jobs
             WHERE finished_at IS NOT NULL
               AND id NOT IN (SELECT id FROM processing_jobs
                              WHERE finished_at IS NOT NULL
                              ORDER BY id DESC LIMIT ?1)",
            params![keep_jobs],
        )? as u64;
        // Errors of pruned jobs go with them; errors that belong to no job are
        // kept, because they describe a failure someone may still need to see.
        errors = conn.execute(
            "DELETE FROM processing_errors
             WHERE job_id IS NOT NULL
               AND job_id NOT IN (SELECT id FROM processing_jobs)",
            [],
        )? as u64;
    }
    if keep_stats > 0 {
        statistics = conn.execute(
            "DELETE FROM storage_statistics
             WHERE id NOT IN (SELECT id FROM storage_statistics ORDER BY id DESC LIMIT ?1)",
            params![keep_stats],
        )? as u64;
    }
    Ok((jobs, errors, statistics))
}

/// Prune only when the bookkeeping has grown well past its retention.
///
/// Called at the end of a scan: an ordinary scan pays one `COUNT(*)` and
/// nothing else, while a vault that has been running for a year folds its own
/// history back down without anyone remembering to run maintenance.
pub fn prune_bookkeeping_if_large(conn: &Connection) -> Result<()> {
    let keep_jobs: i64 = get_meta(conn, "job_retention")?
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(200);
    if keep_jobs <= 0 {
        return Ok(());
    }
    let jobs: i64 = conn.query_row("SELECT COUNT(*) FROM processing_jobs", [], |r| r.get(0))?;
    if jobs <= keep_jobs * 2 {
        return Ok(());
    }
    prune_bookkeeping(conn)?;
    Ok(())
}

fn load_key(root: &Path) -> Result<Vec<u8>> {
    let path = root.join("vault.key");
    if path.exists() {
        let bytes = fs::read(&path)?;
        if bytes.len() < 32 {
            return Err(io_err("vault.key is shorter than 32 bytes"));
        }
        return Ok(bytes[..32].to_vec());
    }
    let key = random_bytes(32)?;
    fs::write(&path, &key)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(key)
}

pub fn get_meta(conn: &Connection, key: &str) -> Result<Option<String>> {
    Ok(conn
        .query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| r.get(0))
        .optional()?)
}

pub fn set_meta(conn: &Connection, key: &str, value: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO meta(key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
}

pub fn checkpoint(conn: &Connection) -> Result<()> {
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    Ok(())
}

pub fn integrity_check(conn: &Connection) -> Result<Vec<String>> {
    let mut stmt = conn.prepare("PRAGMA integrity_check")?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub fn foreign_key_check(conn: &Connection) -> Result<usize> {
    let mut stmt = conn.prepare("PRAGMA foreign_key_check")?;
    let rows = stmt.query_map([], |_| Ok(()))?;
    Ok(rows.count())
}

/// Backup = force a checkpoint, then copy the database file and archive tree.
/// This is a file-level snapshot, not the SQLite Online Backup API; see README.
pub fn backup(root: &Path, dest: &Path) -> Result<()> {
    let src_db = root.join("vault.db");
    if !src_db.exists() {
        return Err(io_err("vault.db does not exist; nothing to back up"));
    }
    ensure_dir(dest)?;
    let dst_db = dest.join("vault.db");
    {
        let conn = Connection::open(&src_db)?;
        checkpoint(&conn)?;
    }
    fs::copy(&src_db, &dst_db)?;
    let key = root.join("vault.key");
    if key.exists() {
        fs::copy(&key, dest.join("vault.key"))?;
    }
    copy_tree(&root.join("archive"), &dest.join("archive"))?;
    Ok(())
}

pub fn restore(root: &Path, src: &Path) -> Result<()> {
    let src_db = src.join("vault.db");
    if !src_db.exists() {
        return Err(io_err("backup has no vault.db"));
    }
    ensure_dir(root)?;
    checkpoint_and_close(root)?;
    fs::copy(&src_db, root.join("vault.db"))?;
    let key = src.join("vault.key");
    if key.exists() {
        fs::copy(&key, root.join("vault.key"))?;
    }
    let archive = root.join("archive");
    if archive.exists() {
        fs::remove_dir_all(&archive)?;
    }
    copy_tree(&src.join("archive"), &archive)?;
    for suffix in ["-wal", "-shm"] {
        let p = PathBuf::from(format!("{}{}", root.join("vault.db").display(), suffix));
        if p.exists() {
            let _ = fs::remove_file(p);
        }
    }
    Ok(())
}

fn checkpoint_and_close(root: &Path) -> Result<()> {
    let conn = Connection::open(root.join("vault.db"))?;
    checkpoint(&conn)?;
    drop(conn);
    Ok(())
}

fn copy_tree(src: &Path, dst: &Path) -> Result<()> {
    if !src.exists() {
        ensure_dir(dst)?;
        return Ok(());
    }
    ensure_dir(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let target = dst.join(entry.file_name());
        if entry.metadata()?.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}


