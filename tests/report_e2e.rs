//! End-to-end coverage for the v2 analytics report.
//!
//! The fixture is deliberately written directly into a real vault after a
//! small scan. That makes the expected counts independent of recognizer
//! heuristics while still exercising the production CLI, schema, and output
//! writers.

use rusqlite::{params, Connection};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "datavault-report-test-{}-{}-{}",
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

fn run(vault: &Path, args: &[&str]) -> Output {
    Command::new(bin())
        .arg("--vault")
        .arg(vault)
        .args(args)
        .output()
        .expect("run datavault")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn assert_success(output: &Output, what: &str) {
    assert!(
        output.status.success(),
        "{what} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn create_vault(tmp: &TempDir) -> PathBuf {
    let corpus = tmp.path().join("corpus");
    fs::create_dir_all(&corpus).unwrap();
    fs::write(corpus.join("seed.log"), "seed\n").unwrap();
    let vault = tmp.path().join("vault");
    let output = run(
        &vault,
        &["scan", corpus.to_str().unwrap(), "-j", "1", "--quiet"],
    );
    assert_success(&output, "initial scan");
    vault
}

fn classification_id(conn: &Connection, classification: &str, tags: &str) -> i64 {
    conn.execute(
        "INSERT OR IGNORE INTO classification_dictionary(classification, tags) VALUES (?1, ?2)",
        params![classification, tags],
    )
    .unwrap();
    conn.query_row(
        "SELECT id FROM classification_dictionary WHERE classification = ?1 AND tags = ?2",
        params![classification, tags],
        |r| r.get(0),
    )
    .unwrap()
}

#[allow(clippy::too_many_arguments)]
fn insert_record(
    conn: &Connection,
    source_id: i64,
    line: i64,
    exact: u8,
    normalized: u8,
    class_id: i64,
    category_mask: i64,
    confidence: i64,
    status: i64,
) {
    conn.execute(
        "INSERT INTO record_index
         (source_id, line_no, byte_offset, length, exact_fp, norm_fp, class_id,
          category_mask, field_data, confidence, status, content_id)
         VALUES (?1, ?2, ?3, 10, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL)",
        params![
            source_id,
            line,
            (line - 1) * 10,
            vec![exact],
            vec![normalized],
            class_id,
            category_mask,
            Vec::<u8>::new(),
            confidence,
            status,
        ],
    )
    .unwrap();
}

fn controlled_vault(tmp: &TempDir) -> PathBuf {
    let vault = create_vault(tmp);
    let conn = Connection::open(vault.join("vault.db")).unwrap();
    conn.execute_batch(
        "DELETE FROM record_index;
         DELETE FROM processing_errors;
         DELETE FROM source_files;
         INSERT INTO source_files
           (id, path, fingerprint, size_bytes, line_count, mode, content_id, indexed_at, status, job_id)
         VALUES
           (1, '/data/a.log', x'01', 100, 5, 0, NULL, 1704067200, 0, NULL),
           (2, '/data/empty.log', x'02', 0, 0, 0, NULL, 1704153600, 2, NULL);
         INSERT INTO processing_errors(job_id, path, line_no, error_kind, created_at) VALUES
           (NULL, '/data/a.log', 4, 'decode_error', 1704067300),
           (NULL, '/data/a.log', 5, 'decode_error', 1704067301),
           (NULL, '/data/other.log', 1, 'io_error', 1704067400);",
    )
    .unwrap();

    let web = classification_id(&conn, "REPORT_URL_EMAIL", "STRUCTURED");
    let unknown = classification_id(
        &conn,
        "UNKNOWN_FORMAT",
        "UNKNOWN_FORMAT|PARTIALLY_RECOGNIZED|AMBIGUOUS_BOUNDARIES",
    );
    let invalid = classification_id(&conn, "INVALID_OVERSIZED", "INVALID");
    let url_email_mask = (1i64 << 1) | (1i64 << 5);
    insert_record(&conn, 1, 1, 1, 1, web, url_email_mask, 950, 0);
    insert_record(&conn, 1, 2, 1, 1, web, url_email_mask, 900, 0);
    insert_record(&conn, 1, 3, 2, 2, unknown, 1, 100, 0);
    // Bit 18 is outside the current recognizer. It must remain visible as
    // `unmapped`, rather than disappearing from the category accounting.
    insert_record(&conn, 1, 4, 3, 3, invalid, 1i64 << 18, 0, 1);
    insert_record(&conn, 1, 5, 4, 4, web, url_email_mask, 1001, 0);
    drop(conn);
    vault
}

#[test]
fn report_counts_formats_and_persistence_match_controlled_fixture() {
    let tmp = TempDir::new("controlled");
    let vault = controlled_vault(&tmp);

    let output = run(&vault, &["report", "--format", "json", "--persist"]);
    assert_success(&output, "JSON report");
    let json = stdout(&output);
    for expected in [
        "\"report_version\":1",
        "\"sources\":2",
        "\"records\":5",
        "\"valid_records\":4",
        "\"invalid_records\":1",
        "\"unique_records\":4",
        "\"malformed_records\":1",
        "\"unknown_format_records\":1",
        "\"partially_recognized_records\":1",
        "\"ambiguous_boundary_records\":1",
        "\"low_confidence_records\":2",
        "\"needs_review_records\":2",
        "\"classification\":\"REPORT_URL_EMAIL\"",
        "\"exact_groups\":1",
        "\"exact_duplicate_records\":2",
        "\"normalized_excess_records\":1",
        "\"day\":\"2024-01-01\"",
        "\"day\":\"2024-01-02\"",
        "\"average_confidence\":null",
    ] {
        assert!(json.contains(expected), "missing {expected} in {json}");
    }

    let conn = Connection::open(vault.join("vault.db")).unwrap();
    let snapshots: i64 = conn
        .query_row("SELECT COUNT(*) FROM report_statistics", [], |r| r.get(0))
        .unwrap();
    assert_eq!(snapshots, 1);
    let payload: String = conn
        .query_row("SELECT payload FROM report_statistics ORDER BY id DESC LIMIT 1", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert!(payload.contains("\"records\":5"));
    assert!(payload.contains("\"report_version\":1"));
    drop(conn);

    let csv_path = tmp.path().join("report.csv");
    let output = run(
        &vault,
        &[
            "report",
            "--format",
            "csv",
            "--output",
            csv_path.to_str().unwrap(),
        ],
    );
    assert_success(&output, "CSV report");
    let mut reader = csv::Reader::from_path(&csv_path).unwrap();
    assert_eq!(
        reader.headers().unwrap().iter().collect::<Vec<_>>(),
        vec!["section", "key", "metric", "value"]
    );
    let rows = reader
        .records()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert!(rows.iter().any(|row| {
        &row[0] == "classification"
            && &row[1] == "REPORT_URL_EMAIL"
            && &row[2] == "records"
            && &row[3] == "3"
    }));
    assert!(rows.iter().any(|row| {
        &row[0] == "source"
            && &row[1] == "/data/empty.log"
            && &row[2] == "average_confidence"
            && &row[3] == "null"
    }));
    assert!(rows.iter().any(|row| {
        &row[0] == "category" && &row[1] == "unmapped" && &row[2] == "records" && &row[3] == "1"
    }));

    let output = run(&vault, &["report", "--format", "markdown"]);
    assert_success(&output, "Markdown report");
    let markdown = stdout(&output);
    assert!(markdown.contains("# DataVault analytics report"));
    assert!(markdown.contains("## Time series (UTC source indexing day)"));
    assert!(markdown.contains("REPORT_URL_EMAIL"));

    let output = run(&vault, &["report"]);
    assert_success(&output, "text report");
    let text = stdout(&output);
    assert!(text.contains("DataVault analytics report"));
    assert!(text.contains("Deduplication"));
    assert!(text.contains("/data/empty.log"));

    // An output path must never be able to replace the live vault database.
    let db_path = vault.join("vault.db");
    let output = run(&vault, &["report", "--output", db_path.to_str().unwrap()]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("refusing to overwrite vault file"));
    let conn = Connection::open(&db_path).unwrap();
    let integrity: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(integrity, "ok");
    drop(conn);
}

#[test]
fn report_handles_an_empty_vault_without_division_or_null_failures() {
    let tmp = TempDir::new("empty");
    let vault = create_vault(&tmp);
    let conn = Connection::open(vault.join("vault.db")).unwrap();
    conn.execute_batch("DELETE FROM record_index; DELETE FROM source_files;").unwrap();
    drop(conn);

    let output = run(&vault, &["report", "--format", "json"]);
    assert_success(&output, "empty JSON report");
    let json = stdout(&output);
    assert!(json.contains("\"sources\":0"));
    assert!(json.contains("\"records\":0"));
    assert!(json.contains("\"classifications\":[]"));
    assert!(json.contains("\"sources\":[]"));
    assert!(json.contains("\"time_series\":[]"));
    assert!(json.contains("\"band\":\"0-499\",\"records\":0"));
}
