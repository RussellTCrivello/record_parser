//! Permanent regression tests for historical-schema upgrades.
//!
//! Found by the Stage 3 fixture audit (/tmp/stage3.py harness, shapes
//! reconstructed from the migration code's own guards):
//!   * A (generalized): the upgrade path never created `archive_blocks`,
//!     `processing_errors`, or `storage_statistics`. A v1-shaped database
//!     without `archive_blocks` failed to OPEN at all (004 indexed a
//!     missing table); one without `storage_statistics` opened but
//!     `stats --persist` failed with "no such table".
//!   * B: rows carrying the v3 ADD COLUMN default `class_id = 0` survived
//!     v3+v4 migration as foreign-key orphans (foreign_key_check > 0).
//!
//! Fixes: 004 now creates the full v4 table set IF NOT EXISTS before
//! indexing; migrate_v4 backfills dangling class_id values to an
//! explicit ('unknown', '') sentinel (only when orphans exist).

use rusqlite::Connection;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "datavault-migration-test-{}-{}-{}",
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
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_datavault")
}

fn run(vault: &Path, args: &[&str]) -> (i32, String) {
    let out = Command::new(bin())
        .arg("--vault")
        .arg(vault)
        .args(args)
        .output()
        .expect("run datavault");
    (
        out.status.code().unwrap_or(-1),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

fn open_db(vault: &Path) -> Connection {
    let conn = Connection::open(vault.join("vault.db")).unwrap();
    conn.busy_timeout(std::time::Duration::from_secs(10)).unwrap();
    conn
}

fn write_key(vault: &Path) {
    fs::write(vault.join("vault.key"), [7u8; 32]).unwrap();
}

fn fk_violations(conn: &Connection) -> i64 {
    conn.query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| {
        r.get(0)
    })
    .unwrap()
}

fn table_names(conn: &Connection) -> Vec<String> {
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type='table' \
             AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .unwrap();
    let rows = stmt.query_map([], |r| r.get::<_, String>(0)).unwrap();
    rows.collect::<Result<_, _>>().unwrap()
}

fn table_columns(conn: &Connection, table: &str) -> Vec<String> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})")).unwrap();
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .unwrap();
    rows.collect::<Result<_, _>>().unwrap()
}

fn index_set(conn: &Connection) -> Vec<(String, String)> {
    let mut stmt = conn
        .prepare(
            "SELECT name, tbl_name FROM sqlite_master
             WHERE type='index' AND sql IS NOT NULL ORDER BY name",
        )
        .unwrap();
    let rows = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap();
    rows.collect::<Result<_, _>>().unwrap()
}

fn schema_version(conn: &Connection) -> String {
    conn.query_row("SELECT value FROM meta WHERE key='schema_version'", [], |r| {
        r.get(0)
    })
    .unwrap()
}

/// Reference table/column/index sets from a binary-created fresh vault.
fn fresh_schema(tmp: &TempDir) -> (Vec<String>, Vec<String>, Vec<(String, String)>) {
    let corpus = tmp.path().join("ref-corpus");
    fs::create_dir_all(&corpus).unwrap();
    fs::write(
        corpus.join("a.log"),
        "2024-01-01T00:00:00Z,10.0.0.1,alice,login\n",
    )
    .unwrap();
    let vault = tmp.path().join("ref-vault");
    let (rc, out) = run(&vault, &["scan", corpus.to_str().unwrap(), "-j", "1"]);
    assert_eq!(rc, 0, "fresh reference scan failed: {out}");
    let conn = open_db(&vault);
    (
        table_names(&conn),
        table_columns(&conn, "record_index"),
        index_set(&conn),
    )
}

fn assert_schema_matches_fresh(
    conn: &Connection,
    fresh_tables: &[String],
    fresh_cols: &[String],
    fresh_indexes: &[(String, String)],
) {
    assert_eq!(
        &table_names(conn),
        fresh_tables,
        "upgraded schema must contain exactly the fresh table set"
    );
    assert_eq!(
        &table_columns(conn, "record_index"),
        fresh_cols,
        "upgraded record_index columns must match fresh"
    );
    assert_eq!(
        &index_set(conn),
        fresh_indexes,
        "upgraded index set must match fresh (name, table) pairs"
    );
}

/// Candidate A (fatal form): a v1-shaped database WITHOUT archive_blocks,
/// processing_errors, storage_statistics, or classification_dictionary
/// previously failed to open. It must now upgrade, preserve its data
/// (including packing record_fields), and serve stats --persist + scans.
#[test]
fn v1_shaped_db_upgrades_opens_and_preserves_data() {
    let tmp = TempDir::new("v1");
    let vault = tmp.path().join("vault");
    fs::create_dir_all(&vault).unwrap();
    write_key(&vault);
    let conn = open_db(&vault);
    conn.execute_batch(
        "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
         INSERT INTO meta VALUES ('schema_version','1'), ('custom_key','keepme');
         CREATE TABLE content_objects (id INTEGER PRIMARY KEY, fingerprint BLOB NOT NULL,
           size_bytes INTEGER NOT NULL, compressed_bytes INTEGER NOT NULL DEFAULT 0,
           block_count INTEGER NOT NULL DEFAULT 0, codec INTEGER NOT NULL DEFAULT 0,
           reference_path TEXT NOT NULL, ref_count INTEGER NOT NULL DEFAULT 0,
           verified INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL DEFAULT 0);
         INSERT INTO content_objects VALUES (1, x'aa01', 100, 50, 1, 1, '', 1, 1, 111);
         INSERT INTO content_objects VALUES (2, x'aa02', 200, 60, 1, 1, '', 1, 1, 222);
         CREATE TABLE source_files (id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE,
           fingerprint BLOB NOT NULL, size_bytes INTEGER NOT NULL,
           line_count INTEGER NOT NULL DEFAULT 0, mode INTEGER NOT NULL DEFAULT 0,
           content_id INTEGER REFERENCES content_objects(id), indexed_at INTEGER NOT NULL,
           status INTEGER NOT NULL DEFAULT 0, job_id INTEGER, modified_ns INTEGER NOT NULL DEFAULT 0);
         INSERT INTO source_files VALUES (1,'/data/a.log',x'0101',100,2,0,1,1000,0,1,555);
         INSERT INTO source_files VALUES (2,'/data/b.log',x'0202',200,2,0,2,1000,0,1,666);
         CREATE TABLE field_dictionary (id INTEGER PRIMARY KEY, category INTEGER NOT NULL,
           value_hash BLOB NOT NULL, display TEXT, nonce BLOB, ciphertext BLOB, tag BLOB,
           ref_count INTEGER NOT NULL DEFAULT 0, UNIQUE(category, value_hash));
         INSERT INTO field_dictionary VALUES (1,1,x'b101','alice',NULL,NULL,NULL,3);
         INSERT INTO field_dictionary VALUES (2,2,x'b102','10.0.0.1',NULL,NULL,NULL,4);
         CREATE TABLE record_index (id INTEGER PRIMARY KEY,
           source_id INTEGER NOT NULL REFERENCES source_files(id), line_no INTEGER,
           byte_offset INTEGER NOT NULL, length INTEGER NOT NULL,
           exact_fp BLOB NOT NULL, norm_fp BLOB NOT NULL,
           classification TEXT NOT NULL, tags TEXT NOT NULL,
           confidence INTEGER NOT NULL, status INTEGER NOT NULL DEFAULT 0,
           content_id INTEGER, field_count INTEGER NOT NULL DEFAULT 0,
           delimiter_id INTEGER NOT NULL DEFAULT 0);
         INSERT INTO record_index VALUES (1,1,1,0,50,x'e101',x'f101','delimited','t1',90,0,1,2,1);
         INSERT INTO record_index VALUES (2,1,2,51,50,x'e102',x'f102','delimited','t1',90,0,1,0,1);
         INSERT INTO record_index VALUES (3,2,1,0,60,x'e103',x'f103','web','t2',80,0,2,1,2);
         CREATE TABLE record_fields (record_id INTEGER NOT NULL, ordinal INTEGER NOT NULL,
           dict_id INTEGER NOT NULL, confidence INTEGER NOT NULL, ambiguous INTEGER NOT NULL);
         INSERT INTO record_fields VALUES (1,0,1,95,0),(1,1,2,88,1),(3,0,1,70,0);
         CREATE TABLE duplicate_groups (id INTEGER PRIMARY KEY, kind INTEGER NOT NULL);
         INSERT INTO duplicate_groups VALUES (1,1);
         CREATE TABLE processing_jobs (id INTEGER PRIMARY KEY, kind TEXT NOT NULL, root TEXT,
           mode INTEGER, started_at INTEGER NOT NULL, finished_at INTEGER,
           state INTEGER NOT NULL DEFAULT 0, files_seen INTEGER NOT NULL DEFAULT 0,
           files_done INTEGER NOT NULL DEFAULT 0, records_done INTEGER NOT NULL DEFAULT 0);
         INSERT INTO processing_jobs VALUES (1,'scan','/data',0,900,950,1,2,2,3);",
    )
    .unwrap();
    drop(conn);

    // The upgrade itself: any vault-opening command triggers it.
    let (fresh_tables, fresh_cols, fresh_indexes) = fresh_schema(&tmp);
    let (rc, out) = run(&vault, &["stats"]);
    assert_eq!(rc, 0, "v1-shaped DB must open after upgrade: {out}");

    let conn = open_db(&vault);
    assert_eq!(schema_version(&conn), "5");
    assert_schema_matches_fresh(&conn, &fresh_tables, &fresh_cols, &fresh_indexes);
    assert_eq!(fk_violations(&conn), 0, "no FK orphans after upgrade");
    // Data preserved; legacy structures converted.
    let n: i64 = conn
        .query_row("SELECT COUNT(*) FROM source_files", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 2);
    let n: i64 = conn
        .query_row("SELECT COUNT(*) FROM record_index", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 3);
    let packed: i64 = conn
        .query_row(
            "SELECT length(field_data) FROM record_index WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(packed > 0, "record_fields must be packed into field_data");
    let custom: String = conn
        .query_row("SELECT value FROM meta WHERE key='custom_key'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(custom, "keepme", "unrelated meta must survive migration");
    drop(conn);

    // Candidate A operational proof: persist + scan work on upgraded DB.
    let (rc, out) = run(&vault, &["stats", "--persist"]);
    assert_eq!(rc, 0, "stats --persist must work post-upgrade: {out}");
    let (rc, out) = run(&vault, &["report", "--format", "json", "--persist"]);
    assert_eq!(rc, 0, "report --persist must work post-upgrade: {out}");
    let conn = open_db(&vault);
    let snapshots: i64 = conn
        .query_row("SELECT COUNT(*) FROM report_statistics", [], |r| r.get(0))
        .unwrap();
    assert_eq!(snapshots, 1);
    drop(conn);
    let corpus = tmp.path().join("appscan");
    fs::create_dir_all(&corpus).unwrap();
    fs::write(
        corpus.join("new1.log"),
        "2024-02-01T00:00:00Z,10.0.0.9,carol,login\n",
    )
    .unwrap();
    let (rc, out) = run(
        &vault,
        &["scan", corpus.to_str().unwrap(), "--mode", "archive", "-j", "1"],
    );
    assert_eq!(rc, 0, "archive scan must work on upgraded DB: {out}");

    // Idempotent: reopening changes nothing.
    let (rc, out) = run(&vault, &["stats"]);
    assert_eq!(rc, 0, "reopen must succeed: {out}");
    let conn = open_db(&vault);
    assert_eq!(schema_version(&conn), "5");
    assert_eq!(fk_violations(&conn), 0);
}

/// Candidates A (stats form) + B: a v2-shaped database without
/// storage_statistics must accept `stats --persist`, and its
/// class_id = 0 rows must be backfilled to a valid sentinel (FK-clean).
#[test]
fn v2_orphan_class_ids_backfilled_and_persist_works() {
    let tmp = TempDir::new("v2");
    let vault = tmp.path().join("vault");
    fs::create_dir_all(&vault).unwrap();
    write_key(&vault);
    let conn = open_db(&vault);
    conn.execute_batch(
        "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
         INSERT INTO meta VALUES ('schema_version','2');
         CREATE TABLE content_objects (id INTEGER PRIMARY KEY, fingerprint BLOB NOT NULL,
           size_bytes INTEGER NOT NULL, compressed_bytes INTEGER NOT NULL DEFAULT 0,
           block_count INTEGER NOT NULL DEFAULT 0, codec INTEGER NOT NULL DEFAULT 0,
           reference_path TEXT NOT NULL, ref_count INTEGER NOT NULL DEFAULT 0,
           verified INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL DEFAULT 0);
         INSERT INTO content_objects VALUES (1, x'cc01', 300, 90, 1, 1, '', 1, 1, 333);
         CREATE TABLE archive_blocks (id INTEGER PRIMARY KEY,
           content_id INTEGER NOT NULL REFERENCES content_objects(id), ordinal INTEGER NOT NULL,
           raw_offset INTEGER NOT NULL, raw_len INTEGER NOT NULL, comp_offset INTEGER NOT NULL,
           comp_len INTEGER NOT NULL, checksum BLOB NOT NULL);
         CREATE TABLE source_files (id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE,
           fingerprint BLOB NOT NULL, size_bytes INTEGER NOT NULL,
           line_count INTEGER NOT NULL DEFAULT 0, mode INTEGER NOT NULL DEFAULT 0,
           content_id INTEGER REFERENCES content_objects(id), indexed_at INTEGER NOT NULL,
           status INTEGER NOT NULL DEFAULT 0, job_id INTEGER, modified_ns INTEGER NOT NULL DEFAULT 0);
         INSERT INTO source_files VALUES (1,'/data/c.log',x'0303',300,5,0,1,1000,0,1,777);
         CREATE TABLE classification_dictionary (id INTEGER PRIMARY KEY,
           classification TEXT NOT NULL, tags TEXT NOT NULL, UNIQUE(classification, tags));
         INSERT INTO classification_dictionary VALUES (1,'delimited','t1');
         CREATE TABLE field_dictionary (id INTEGER PRIMARY KEY, category INTEGER NOT NULL,
           value_hash BLOB NOT NULL, display TEXT, nonce BLOB, ciphertext BLOB, tag BLOB,
           ref_count INTEGER NOT NULL DEFAULT 0, UNIQUE(category, value_hash));
         CREATE TABLE record_index (id INTEGER PRIMARY KEY,
           source_id INTEGER NOT NULL REFERENCES source_files(id), line_no INTEGER,
           byte_offset INTEGER NOT NULL, length INTEGER NOT NULL,
           exact_fp BLOB NOT NULL, norm_fp BLOB NOT NULL,
           class_id INTEGER NOT NULL DEFAULT 0, category_mask INTEGER NOT NULL DEFAULT 0,
           field_data BLOB NOT NULL DEFAULT x'', confidence INTEGER NOT NULL,
           status INTEGER NOT NULL DEFAULT 0, content_id INTEGER,
           field_count INTEGER NOT NULL DEFAULT 0, delimiter_id INTEGER NOT NULL DEFAULT 0);
         INSERT INTO record_index VALUES (1,1,1,0,40,x'f201',x'b201',1,3,x'0102',90,0,1,1,1);
         INSERT INTO record_index VALUES (2,1,2,41,40,x'f202',x'b202',0,0,x'',90,0,1,0,1);
         INSERT INTO record_index VALUES (3,1,3,82,40,x'f203',x'b203',0,0,x'',90,0,1,0,1);
         CREATE TABLE processing_jobs (id INTEGER PRIMARY KEY, kind TEXT NOT NULL, root TEXT,
           mode INTEGER, started_at INTEGER NOT NULL, finished_at INTEGER,
           state INTEGER NOT NULL DEFAULT 0, files_seen INTEGER NOT NULL DEFAULT 0,
           files_done INTEGER NOT NULL DEFAULT 0, records_done INTEGER NOT NULL DEFAULT 0);
         INSERT INTO processing_jobs VALUES (1,'scan','/data',0,900,950,1,1,1,3);
         CREATE TABLE processing_errors (id INTEGER PRIMARY KEY, job_id INTEGER, path TEXT,
           line_no INTEGER, error_kind TEXT NOT NULL, created_at INTEGER NOT NULL);",
    )
    .unwrap();
    drop(conn);

    let (rc, out) = run(&vault, &["stats"]);
    assert_eq!(rc, 0, "v2-shaped DB must open: {out}");

    let conn = open_db(&vault);
    assert_eq!(schema_version(&conn), "5");
    assert_eq!(
        fk_violations(&conn),
        0,
        "class_id=0 orphans must be backfilled (candidate B)"
    );
    let orphans: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM record_index
             WHERE class_id NOT IN (SELECT id FROM classification_dictionary)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(orphans, 0);
    let sentinel: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM classification_dictionary
             WHERE classification='unknown' AND tags=''",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(sentinel, 1, "exactly one sentinel row");
    let valid_kept: i64 = conn
        .query_row("SELECT class_id FROM record_index WHERE id = 1", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(valid_kept, 1, "valid class_id must be preserved");
    drop(conn);

    let (rc, out) = run(&vault, &["stats", "--persist"]);
    assert_eq!(
        rc, 0,
        "stats --persist must work (storage_statistics created): {out}"
    );
}
