use std::collections::BTreeMap;
use std::fmt::Write as FmtWrite;
use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::Connection;

use crate::db::Vault;
use crate::recognize::Cat;
use crate::util::{ensure_dir, io_err, json_escape, now, Result};

/// Command-line controls for the analytics report. The canonical persisted
/// representation is always JSON, regardless of the display/export format.
#[derive(Clone, Debug)]
pub struct ReportOptions {
    pub format: String,
    pub output: Option<String>,
    pub persist: bool,
}

#[derive(Debug)]
pub struct ReportOutcome {
    pub output: Option<PathBuf>,
    pub bytes: usize,
    pub persisted_id: Option<i64>,
}

#[derive(Clone, Debug)]
pub struct Summary {
    pub sources: i64,
    pub records: i64,
    pub valid_records: i64,
    pub invalid_records: i64,
    /// Distinct normalized record fingerprints.
    pub unique_records: i64,
    pub unique_exact_records: i64,
    pub processing_errors: i64,
    pub processing_error_paths: i64,
    pub sources_with_error_status: i64,
    pub first_indexed_at: Option<i64>,
    pub last_indexed_at: Option<i64>,
}

impl Summary {
    fn to_json(&self) -> String {
        format!(
            "{{\"sources\":{},\"records\":{},\"valid_records\":{},\"invalid_records\":{},\"unique_records\":{},\"unique_exact_records\":{},\"processing_errors\":{},\"processing_error_paths\":{},\"sources_with_error_status\":{},\"first_indexed_at\":{},\"last_indexed_at\":{}}}",
            self.sources,
            self.records,
            self.valid_records,
            self.invalid_records,
            self.unique_records,
            self.unique_exact_records,
            self.processing_errors,
            self.processing_error_paths,
            self.sources_with_error_status,
            opt_i64(self.first_indexed_at),
            opt_i64(self.last_indexed_at)
        )
    }
}

#[derive(Clone, Debug)]
pub struct Quality {
    /// Status-invalid rows plus rows whose classification or tags explicitly
    /// say INVALID. This is deliberately separate from partial/unknown rows.
    pub malformed_records: i64,
    pub unknown_format_records: i64,
    pub partially_recognized_records: i64,
    pub partial_record_records: i64,
    pub ambiguous_boundary_records: i64,
    pub low_confidence_records: i64,
    /// Union of malformed, unknown/partial, ambiguous, and low-confidence
    /// rows. It is a review queue, not a claim that every row is corrupt.
    pub needs_review_records: i64,
}

impl Quality {
    fn to_json(&self) -> String {
        format!(
            "{{\"malformed_records\":{},\"unknown_format_records\":{},\"partially_recognized_records\":{},\"partial_record_records\":{},\"ambiguous_boundary_records\":{},\"low_confidence_records\":{},\"needs_review_records\":{}}}",
            self.malformed_records,
            self.unknown_format_records,
            self.partially_recognized_records,
            self.partial_record_records,
            self.ambiguous_boundary_records,
            self.low_confidence_records,
            self.needs_review_records
        )
    }
}

#[derive(Clone, Debug)]
pub struct ClassificationRow {
    pub classification: String,
    pub records: i64,
    pub valid_records: i64,
    pub invalid_records: i64,
    /// Distinct normalized fingerprints within this classification.
    pub unique_records: i64,
    pub average_confidence: f64,
}

impl ClassificationRow {
    fn to_json(&self) -> String {
        format!(
            "{{\"classification\":{},\"records\":{},\"valid_records\":{},\"invalid_records\":{},\"unique_records\":{},\"average_confidence\":{}}}",
            js(&self.classification),
            self.records,
            self.valid_records,
            self.invalid_records,
            self.unique_records,
            num(self.average_confidence)
        )
    }
}

#[derive(Clone, Debug)]
pub struct CategoryRow {
    pub category: String,
    pub records: i64,
    pub valid_records: i64,
    pub invalid_records: i64,
    pub average_confidence: f64,
}

impl CategoryRow {
    fn to_json(&self) -> String {
        format!(
            "{{\"category\":{},\"records\":{},\"valid_records\":{},\"invalid_records\":{},\"average_confidence\":{}}}",
            js(&self.category),
            self.records,
            self.valid_records,
            self.invalid_records,
            num(self.average_confidence)
        )
    }
}

#[derive(Clone, Debug)]
pub struct ConfidenceBandRow {
    pub band: String,
    pub records: i64,
    pub valid_records: i64,
    pub invalid_records: i64,
    pub percent: f64,
}

impl ConfidenceBandRow {
    fn to_json(&self) -> String {
        format!(
            "{{\"band\":{},\"records\":{},\"valid_records\":{},\"invalid_records\":{},\"percent\":{}}}",
            js(&self.band),
            self.records,
            self.valid_records,
            self.invalid_records,
            num(self.percent)
        )
    }
}

#[derive(Clone, Debug)]
pub struct DuplicateReport {
    pub file_groups: i64,
    pub file_duplicate_records: i64,
    pub file_excess_records: i64,
    pub exact_groups: i64,
    pub exact_duplicate_records: i64,
    pub exact_excess_records: i64,
    pub normalized_groups: i64,
    pub normalized_duplicate_records: i64,
    pub normalized_excess_records: i64,
}

impl DuplicateReport {
    fn to_json(&self) -> String {
        format!(
            "{{\"file_groups\":{},\"file_duplicate_records\":{},\"file_excess_records\":{},\"exact_groups\":{},\"exact_duplicate_records\":{},\"exact_excess_records\":{},\"normalized_groups\":{},\"normalized_duplicate_records\":{},\"normalized_excess_records\":{}}}",
            self.file_groups,
            self.file_duplicate_records,
            self.file_excess_records,
            self.exact_groups,
            self.exact_duplicate_records,
            self.exact_excess_records,
            self.normalized_groups,
            self.normalized_duplicate_records,
            self.normalized_excess_records
        )
    }
}

#[derive(Clone, Debug)]
pub struct SourceRow {
    pub source_id: i64,
    pub path: String,
    pub indexed_at: i64,
    /// UTC calendar day derived from source_files.indexed_at.
    pub indexed_day: String,
    pub source_status: i64,
    pub records: i64,
    pub valid_records: i64,
    pub invalid_records: i64,
    pub unique_records: i64,
    pub duplicate_records: i64,
    pub average_confidence: Option<f64>,
}

impl SourceRow {
    fn to_json(&self) -> String {
        format!(
            "{{\"source_id\":{},\"path\":{},\"indexed_at\":{},\"indexed_day\":{},\"source_status\":{},\"records\":{},\"valid_records\":{},\"invalid_records\":{},\"unique_records\":{},\"duplicate_records\":{},\"average_confidence\":{}}}",
            self.source_id,
            js(&self.path),
            self.indexed_at,
            js(&self.indexed_day),
            self.source_status,
            self.records,
            self.valid_records,
            self.invalid_records,
            self.unique_records,
            self.duplicate_records,
            opt_num(self.average_confidence)
        )
    }
}

#[derive(Clone, Debug)]
pub struct DayRow {
    /// UTC calendar day derived from source_files.indexed_at, or `unknown`.
    pub day: String,
    pub sources: i64,
    pub records: i64,
    pub valid_records: i64,
    pub invalid_records: i64,
    pub unique_records: i64,
    pub duplicate_records: i64,
    pub average_confidence: Option<f64>,
}

impl DayRow {
    fn to_json(&self) -> String {
        format!(
            "{{\"day\":{},\"sources\":{},\"records\":{},\"valid_records\":{},\"invalid_records\":{},\"unique_records\":{},\"duplicate_records\":{},\"average_confidence\":{}}}",
            js(&self.day),
            self.sources,
            self.records,
            self.valid_records,
            self.invalid_records,
            self.unique_records,
            self.duplicate_records,
            opt_num(self.average_confidence)
        )
    }
}

#[derive(Clone, Debug)]
pub struct TagRow {
    pub tag: String,
    pub records: i64,
    pub valid_records: i64,
    pub invalid_records: i64,
}

impl TagRow {
    fn to_json(&self) -> String {
        format!(
            "{{\"tag\":{},\"records\":{},\"valid_records\":{},\"invalid_records\":{}}}",
            js(&self.tag), self.records, self.valid_records, self.invalid_records
        )
    }
}

#[derive(Clone, Debug)]
pub struct ErrorKindRow {
    pub kind: String,
    pub errors: i64,
    pub paths: i64,
    pub first_at: i64,
    pub last_at: i64,
}

impl ErrorKindRow {
    fn to_json(&self) -> String {
        format!(
            "{{\"kind\":{},\"errors\":{},\"paths\":{},\"first_at\":{},\"last_at\":{}}}",
            js(&self.kind), self.errors, self.paths, self.first_at, self.last_at
        )
    }
}

#[derive(Clone, Debug)]
pub struct Report {
    pub captured_at: i64,
    pub summary: Summary,
    pub quality: Quality,
    pub classifications: Vec<ClassificationRow>,
    pub categories: Vec<CategoryRow>,
    pub confidence_bands: Vec<ConfidenceBandRow>,
    pub duplicates: DuplicateReport,
    pub sources: Vec<SourceRow>,
    pub time_series: Vec<DayRow>,
    pub tags: Vec<TagRow>,
    pub errors: Vec<ErrorKindRow>,
}

fn js(value: &str) -> String {
    format!("\"{}\"", json_escape(value))
}

fn num(value: f64) -> String {
    if value.is_finite() {
        format!("{:.2}", value)
    } else {
        "0.00".to_string()
    }
}

fn opt_num(value: Option<f64>) -> String {
    value.map(num).unwrap_or_else(|| "null".to_string())
}

fn opt_i64(value: Option<i64>) -> String {
    value.map(|v| v.to_string()).unwrap_or_else(|| "null".to_string())
}

fn scalar(conn: &Connection, sql: &str) -> Result<i64> {
    Ok(conn.query_row(sql, [], |r| r.get(0))?)
}

fn summary(conn: &Connection) -> Result<Summary> {
    Ok(conn.query_row(
        "SELECT
           (SELECT COUNT(*) FROM source_files),
           (SELECT COUNT(*) FROM record_index),
           (SELECT COALESCE(SUM(CASE WHEN status = 0 THEN 1 ELSE 0 END), 0) FROM record_index),
           (SELECT COALESCE(SUM(CASE WHEN status != 0 THEN 1 ELSE 0 END), 0) FROM record_index),
           (SELECT COUNT(DISTINCT norm_fp) FROM record_index),
           (SELECT COUNT(DISTINCT exact_fp) FROM record_index),
           (SELECT COUNT(*) FROM processing_errors),
           (SELECT COUNT(DISTINCT path) FROM processing_errors),
           (SELECT COUNT(*) FROM source_files WHERE status != 0),
           (SELECT MIN(indexed_at) FROM source_files),
           (SELECT MAX(indexed_at) FROM source_files)",
        [],
        |r| {
            Ok(Summary {
                sources: r.get(0)?,
                records: r.get(1)?,
                valid_records: r.get(2)?,
                invalid_records: r.get(3)?,
                unique_records: r.get(4)?,
                unique_exact_records: r.get(5)?,
                processing_errors: r.get(6)?,
                processing_error_paths: r.get(7)?,
                sources_with_error_status: r.get(8)?,
                first_indexed_at: r.get(9)?,
                last_indexed_at: r.get(10)?,
            })
        },
    )?)
}

fn quality(conn: &Connection) -> Result<Quality> {
    Ok(conn.query_row(
        "SELECT
           COALESCE(SUM(CASE WHEN r.status != 0
                OR cd.classification LIKE '%INVALID%'
                OR cd.tags LIKE '%INVALID%' THEN 1 ELSE 0 END), 0),
           COALESCE(SUM(CASE WHEN cd.classification = 'UNKNOWN_FORMAT'
                OR cd.tags LIKE '%UNKNOWN_FORMAT%' THEN 1 ELSE 0 END), 0),
           COALESCE(SUM(CASE WHEN cd.tags LIKE '%PARTIALLY_RECOGNIZED%' THEN 1 ELSE 0 END), 0),
           COALESCE(SUM(CASE WHEN cd.tags LIKE '%PARTIAL_RECORD%' THEN 1 ELSE 0 END), 0),
           COALESCE(SUM(CASE WHEN cd.tags LIKE '%AMBIGUOUS_BOUNDARIES%' THEN 1 ELSE 0 END), 0),
           COALESCE(SUM(CASE WHEN r.confidence < 500 THEN 1 ELSE 0 END), 0),
           COALESCE(SUM(CASE WHEN r.status != 0
                OR cd.classification LIKE '%INVALID%'
                OR cd.tags LIKE '%INVALID%'
                OR cd.classification = 'UNKNOWN_FORMAT'
                OR cd.tags LIKE '%UNKNOWN_FORMAT%'
                OR cd.tags LIKE '%PARTIALLY_RECOGNIZED%'
                OR cd.tags LIKE '%PARTIAL_RECORD%'
                OR cd.tags LIKE '%AMBIGUOUS_BOUNDARIES%'
                OR r.confidence < 500 THEN 1 ELSE 0 END), 0)
         FROM record_index r
         LEFT JOIN classification_dictionary cd ON cd.id = r.class_id",
        [],
        |r| {
            Ok(Quality {
                malformed_records: r.get(0)?,
                unknown_format_records: r.get(1)?,
                partially_recognized_records: r.get(2)?,
                partial_record_records: r.get(3)?,
                ambiguous_boundary_records: r.get(4)?,
                low_confidence_records: r.get(5)?,
                needs_review_records: r.get(6)?,
            })
        },
    )?)
}

fn classifications(conn: &Connection) -> Result<Vec<ClassificationRow>> {
    let mut stmt = conn.prepare(
        "SELECT COALESCE(cd.classification, 'UNKNOWN_FORMAT') AS classification,
                COUNT(r.id),
                COALESCE(SUM(CASE WHEN r.status = 0 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN r.status != 0 THEN 1 ELSE 0 END), 0),
                COUNT(DISTINCT r.norm_fp),
                AVG(r.confidence)
         FROM record_index r
         LEFT JOIN classification_dictionary cd ON cd.id = r.class_id
         GROUP BY COALESCE(cd.classification, 'UNKNOWN_FORMAT')
         ORDER BY COUNT(r.id) DESC, classification",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(ClassificationRow {
                classification: r.get(0)?,
                records: r.get(1)?,
                valid_records: r.get(2)?,
                invalid_records: r.get(3)?,
                unique_records: r.get(4)?,
                average_confidence: r.get(5)?,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}

#[derive(Clone, Copy, Default)]
struct CountAccum {
    records: i64,
    valid: i64,
    invalid: i64,
    confidence_sum: i64,
}

impl CountAccum {
    fn add(&mut self, other: CountAccum) {
        self.records += other.records;
        self.valid += other.valid;
        self.invalid += other.invalid;
        self.confidence_sum += other.confidence_sum;
    }

    fn average(&self) -> f64 {
        if self.records == 0 {
            0.0
        } else {
            self.confidence_sum as f64 / self.records as f64
        }
    }
}

fn categories(conn: &Connection) -> Result<Vec<CategoryRow>> {
    let mut stmt = conn.prepare(
        "SELECT r.category_mask, COUNT(r.id),
                COALESCE(SUM(CASE WHEN r.status = 0 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN r.status != 0 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(r.confidence), 0)
         FROM record_index r
         GROUP BY r.category_mask",
    )?;
    let masks = stmt
        .query_map([], |r| {
            let mask = r.get::<_, i64>(0)?;
            let accum = CountAccum {
                records: r.get(1)?,
                valid: r.get(2)?,
                invalid: r.get(3)?,
                confidence_sum: r.get(4)?,
            };
            Ok((mask, accum))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;

    // Category counts overlap: one record can carry several field categories.
    // Expand the bitmask in Rust rather than issuing one full-table scan per
    // category. Bits outside the current recognizer are retained as `unmapped`.
    let mut by_name: BTreeMap<String, CountAccum> = BTreeMap::new();
    let known_mask = (1i64 << 18) - 1;
    for (mask, accum) in masks {
        for code in 0..=17 {
            if mask & (1i64 << code) != 0 {
                by_name
                    .entry(Cat::from_code(code).as_str().to_string())
                    .or_default()
                    .add(accum);
            }
        }
        if mask & !known_mask != 0 {
            by_name.entry("unmapped".to_string()).or_default().add(accum);
        }
    }
    let mut rows: Vec<CategoryRow> = by_name
        .into_iter()
        .map(|(category, accum)| CategoryRow {
            category,
            records: accum.records,
            valid_records: accum.valid,
            invalid_records: accum.invalid,
            average_confidence: accum.average(),
        })
        .collect();
    rows.sort_by(|a, b| {
        b.records
            .cmp(&a.records)
            .then_with(|| a.category.cmp(&b.category))
    });
    Ok(rows)
}

fn confidence_band_index(confidence: i64) -> usize {
    if confidence < 500 {
        0
    } else if confidence < 800 {
        1
    } else if confidence < 950 {
        2
    } else if confidence <= 1000 {
        3
    } else {
        4
    }
}

fn confidence_bands(conn: &Connection, total_records: i64) -> Result<Vec<ConfidenceBandRow>> {
    let names = ["0-499", "500-799", "800-949", "950-1000", ">1000"];
    let mut accum = [CountAccum::default(); 5];
    let mut stmt = conn.prepare(
        "SELECT r.confidence, COUNT(r.id),
                COALESCE(SUM(CASE WHEN r.status = 0 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN r.status != 0 THEN 1 ELSE 0 END), 0)
         FROM record_index r
         GROUP BY r.confidence",
    )?;
    let values = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                CountAccum {
                    records: r.get(1)?,
                    valid: r.get(2)?,
                    invalid: r.get(3)?,
                    confidence_sum: 0,
                },
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    for (confidence, value) in values {
        let index = confidence_band_index(confidence);
        accum[index].add(value);
    }
    Ok(names
        .iter()
        .enumerate()
        .map(|(index, name)| ConfidenceBandRow {
            band: (*name).to_string(),
            records: accum[index].records,
            valid_records: accum[index].valid,
            invalid_records: accum[index].invalid,
            percent: if total_records == 0 {
                0.0
            } else {
                accum[index].records as f64 * 100.0 / total_records as f64
            },
        })
        .collect())
}

#[derive(Clone, Copy)]
struct FingerprintStats {
    total: i64,
    distinct: i64,
    groups: i64,
    duplicate_records: i64,
}

fn fingerprint_stats(conn: &Connection, table: &str, column: &str) -> Result<FingerprintStats> {
    // Both identifiers are private constants at the call sites; they are not
    // user-controlled SQL fragments.
    let total = scalar(conn, &format!("SELECT COUNT(*) FROM {table}"))?;
    let distinct = scalar(
        conn,
        &format!("SELECT COUNT(DISTINCT {column}) FROM {table}"),
    )?;
    let (groups, duplicate_records) = conn.query_row(
        &format!(
            "SELECT COUNT(*), COALESCE(SUM(n), 0) FROM (
               SELECT COUNT(*) AS n FROM {table}
               GROUP BY {column} HAVING COUNT(*) > 1
             )"
        ),
        [],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
    )?;
    Ok(FingerprintStats {
        total,
        distinct,
        groups,
        duplicate_records,
    })
}

fn duplicates(conn: &Connection) -> Result<DuplicateReport> {
    let files = fingerprint_stats(conn, "source_files", "fingerprint")?;
    let exact = fingerprint_stats(conn, "record_index", "exact_fp")?;
    let normalized = fingerprint_stats(conn, "record_index", "norm_fp")?;
    Ok(DuplicateReport {
        file_groups: files.groups,
        file_duplicate_records: files.duplicate_records,
        file_excess_records: files.total - files.distinct,
        exact_groups: exact.groups,
        exact_duplicate_records: exact.duplicate_records,
        exact_excess_records: exact.total - exact.distinct,
        normalized_groups: normalized.groups,
        normalized_duplicate_records: normalized.duplicate_records,
        normalized_excess_records: normalized.total - normalized.distinct,
    })
}

fn sources(conn: &Connection) -> Result<Vec<SourceRow>> {
    let mut stmt = conn.prepare(
        "WITH duplicate_norm AS (
           SELECT norm_fp FROM record_index GROUP BY norm_fp HAVING COUNT(*) > 1
         )
         SELECT s.id, s.path, s.indexed_at,
                COALESCE(strftime('%Y-%m-%d', s.indexed_at, 'unixepoch'), 'unknown'),
                s.status, COUNT(r.id),
                COALESCE(SUM(CASE WHEN r.status = 0 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN r.status != 0 THEN 1 ELSE 0 END), 0),
                COUNT(DISTINCT r.norm_fp),
                COALESCE(SUM(CASE WHEN r.norm_fp IN (SELECT norm_fp FROM duplicate_norm)
                                  THEN 1 ELSE 0 END), 0),
                AVG(r.confidence)
         FROM source_files s
         LEFT JOIN record_index r ON r.source_id = s.id
         GROUP BY s.id
         ORDER BY s.path, s.id",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(SourceRow {
                source_id: r.get(0)?,
                path: r.get(1)?,
                indexed_at: r.get(2)?,
                indexed_day: r.get(3)?,
                source_status: r.get(4)?,
                records: r.get(5)?,
                valid_records: r.get(6)?,
                invalid_records: r.get(7)?,
                unique_records: r.get(8)?,
                duplicate_records: r.get(9)?,
                average_confidence: r.get(10)?,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn time_series(conn: &Connection) -> Result<Vec<DayRow>> {
    let mut stmt = conn.prepare(
        "WITH duplicate_norm AS (
           SELECT norm_fp FROM record_index GROUP BY norm_fp HAVING COUNT(*) > 1
         ), indexed AS (
           SELECT s.id,
                  COALESCE(strftime('%Y-%m-%d', s.indexed_at, 'unixepoch'), 'unknown') AS day
           FROM source_files s
         )
         SELECT i.day, COUNT(DISTINCT i.id), COUNT(r.id),
                COALESCE(SUM(CASE WHEN r.status = 0 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN r.status != 0 THEN 1 ELSE 0 END), 0),
                COUNT(DISTINCT r.norm_fp),
                COALESCE(SUM(CASE WHEN r.norm_fp IN (SELECT norm_fp FROM duplicate_norm)
                                  THEN 1 ELSE 0 END), 0),
                AVG(r.confidence)
         FROM indexed i
         LEFT JOIN record_index r ON r.source_id = i.id
         GROUP BY i.day
         ORDER BY i.day",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(DayRow {
                day: r.get(0)?,
                sources: r.get(1)?,
                records: r.get(2)?,
                valid_records: r.get(3)?,
                invalid_records: r.get(4)?,
                unique_records: r.get(5)?,
                duplicate_records: r.get(6)?,
                average_confidence: r.get(7)?,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn tags(conn: &Connection) -> Result<Vec<TagRow>> {
    let mut stmt = conn.prepare(
        "SELECT COALESCE(cd.tags, ''), COUNT(r.id),
                COALESCE(SUM(CASE WHEN r.status = 0 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN r.status != 0 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(r.confidence), 0)
         FROM record_index r
         LEFT JOIN classification_dictionary cd ON cd.id = r.class_id
         GROUP BY COALESCE(cd.tags, '')",
    )?;
    let grouped = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                CountAccum {
                    records: r.get(1)?,
                    valid: r.get(2)?,
                    invalid: r.get(3)?,
                    confidence_sum: r.get(4)?,
                },
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut by_name: BTreeMap<String, CountAccum> = BTreeMap::new();
    for (tags, accum) in grouped {
        // A malformed legacy dictionary row could repeat a tag. Count the
        // record once per tag rather than silently inflating the total.
        let mut seen = std::collections::HashSet::new();
        for tag in tags.split('|').map(str::trim).filter(|t| !t.is_empty()) {
            if seen.insert(tag.to_string()) {
                by_name.entry(tag.to_string()).or_default().add(accum);
            }
        }
    }
    let mut rows: Vec<TagRow> = by_name
        .into_iter()
        .map(|(tag, accum)| TagRow {
            tag,
            records: accum.records,
            valid_records: accum.valid,
            invalid_records: accum.invalid,
        })
        .collect();
    rows.sort_by(|a, b| b.records.cmp(&a.records).then_with(|| a.tag.cmp(&b.tag)));
    Ok(rows)
}

fn errors(conn: &Connection) -> Result<Vec<ErrorKindRow>> {
    let mut stmt = conn.prepare(
        "SELECT error_kind, COUNT(*), COUNT(DISTINCT path),
                MIN(created_at), MAX(created_at)
         FROM processing_errors
         GROUP BY error_kind
         ORDER BY COUNT(*) DESC, error_kind",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(ErrorKindRow {
                kind: r.get(0)?,
                errors: r.get(1)?,
                paths: r.get(2)?,
                first_at: r.get(3)?,
                last_at: r.get(4)?,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Compute all sections from one SQLite read snapshot. A concurrent scan can
/// therefore not make the summary and detail sections describe different
/// moments in time.
pub fn compute(vault: &Vault) -> Result<Report> {
    let tx = vault.conn.unchecked_transaction()?;
    let conn: &Connection = &tx;
    let summary = summary(conn)?;
    let report = Report {
        captured_at: now(),
        summary: summary.clone(),
        quality: quality(conn)?,
        classifications: classifications(conn)?,
        categories: categories(conn)?,
        confidence_bands: confidence_bands(conn, summary.records)?,
        duplicates: duplicates(conn)?,
        sources: sources(conn)?,
        time_series: time_series(conn)?,
        tags: tags(conn)?,
        errors: errors(conn)?,
    };
    drop(tx);
    Ok(report)
}

impl Report {
    pub fn to_json(&self) -> String {
        let classifications = self
            .classifications
            .iter()
            .map(ClassificationRow::to_json)
            .collect::<Vec<_>>()
            .join(",");
        let categories = self
            .categories
            .iter()
            .map(CategoryRow::to_json)
            .collect::<Vec<_>>()
            .join(",");
        let confidence_bands = self
            .confidence_bands
            .iter()
            .map(ConfidenceBandRow::to_json)
            .collect::<Vec<_>>()
            .join(",");
        let sources = self
            .sources
            .iter()
            .map(SourceRow::to_json)
            .collect::<Vec<_>>()
            .join(",");
        let time_series = self
            .time_series
            .iter()
            .map(DayRow::to_json)
            .collect::<Vec<_>>()
            .join(",");
        let tags = self
            .tags
            .iter()
            .map(TagRow::to_json)
            .collect::<Vec<_>>()
            .join(",");
        let errors = self
            .errors
            .iter()
            .map(ErrorKindRow::to_json)
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"report_version\":1,\"captured_at\":{},\"summary\":{},\"quality\":{},\"classifications\":[{}],\"categories\":[{}],\"confidence_bands\":[{}],\"duplicates\":{},\"sources\":[{}],\"time_series\":[{}],\"tags\":[{}],\"errors\":[{}]}}",
            self.captured_at,
            self.summary.to_json(),
            self.quality.to_json(),
            classifications,
            categories,
            confidence_bands,
            self.duplicates.to_json(),
            sources,
            time_series,
            tags,
            errors
        )
    }

    pub fn render(&self, format: &str) -> Result<String> {
        match format {
            "text" => Ok(self.to_text()),
            "json" => Ok(format!("{}\n", self.to_json())),
            "markdown" => Ok(self.to_markdown()),
            "csv" => self.to_csv(),
            other => Err(io_err(&format!("unknown report format '{other}'"))),
        }
    }

    fn to_text(&self) -> String {
        let mut out = String::new();
        writeln!(out, "DataVault analytics report").unwrap();
        writeln!(out, "captured_at={} report_version=1", self.captured_at).unwrap();
        writeln!(out).unwrap();
        writeln!(out, "Summary").unwrap();
        writeln!(out, "  sources: {}", self.summary.sources).unwrap();
        writeln!(out, "  records: {}", self.summary.records).unwrap();
        writeln!(out, "  status valid / invalid: {} / {}", self.summary.valid_records, self.summary.invalid_records).unwrap();
        writeln!(out, "  unique records (normalized / exact): {} / {}", self.summary.unique_records, self.summary.unique_exact_records).unwrap();
        writeln!(out, "  processing errors / paths: {} / {}", self.summary.processing_errors, self.summary.processing_error_paths).unwrap();
        writeln!(out, "  sources with error status: {}", self.summary.sources_with_error_status).unwrap();
        writeln!(out, "  indexed range: {} .. {}", opt_i64(self.summary.first_indexed_at), opt_i64(self.summary.last_indexed_at)).unwrap();
        writeln!(out).unwrap();
        writeln!(out, "Quality (independent flags; see COMMAND_REFERENCE.md)").unwrap();
        writeln!(out, "  malformed records: {}", self.quality.malformed_records).unwrap();
        writeln!(out, "  unknown format / partially recognized / partial: {} / {} / {}", self.quality.unknown_format_records, self.quality.partially_recognized_records, self.quality.partial_record_records).unwrap();
        writeln!(out, "  ambiguous boundaries / low confidence (<500): {} / {}", self.quality.ambiguous_boundary_records, self.quality.low_confidence_records).unwrap();
        writeln!(out, "  needs review (union): {}", self.quality.needs_review_records).unwrap();
        writeln!(out).unwrap();
        writeln!(out, "Classifications").unwrap();
        if self.classifications.is_empty() {
            writeln!(out, "  (none)").unwrap();
        }
        for row in &self.classifications {
            writeln!(out, "  {} | records={} valid={} invalid={} unique={} avg_confidence={:.2}", row.classification, row.records, row.valid_records, row.invalid_records, row.unique_records, row.average_confidence).unwrap();
        }
        writeln!(out).unwrap();
        writeln!(out, "Field categories (overlapping; one record may appear in several)").unwrap();
        if self.categories.is_empty() {
            writeln!(out, "  (none)").unwrap();
        }
        for row in &self.categories {
            writeln!(out, "  {} | records={} valid={} invalid={} avg_confidence={:.2}", row.category, row.records, row.valid_records, row.invalid_records, row.average_confidence).unwrap();
        }
        writeln!(out).unwrap();
        writeln!(out, "Confidence bands (0-1000 scale; >1000 is defensive)").unwrap();
        for row in &self.confidence_bands {
            writeln!(out, "  {} | records={} valid={} invalid={} percent={:.2}", row.band, row.records, row.valid_records, row.invalid_records, row.percent).unwrap();
        }
        writeln!(out).unwrap();
        writeln!(out, "Deduplication").unwrap();
        writeln!(out, "  file groups / duplicate rows / excess: {} / {} / {}", self.duplicates.file_groups, self.duplicates.file_duplicate_records, self.duplicates.file_excess_records).unwrap();
        writeln!(out, "  exact groups / duplicate rows / excess: {} / {} / {}", self.duplicates.exact_groups, self.duplicates.exact_duplicate_records, self.duplicates.exact_excess_records).unwrap();
        writeln!(out, "  normalized groups / duplicate rows / excess: {} / {} / {}", self.duplicates.normalized_groups, self.duplicates.normalized_duplicate_records, self.duplicates.normalized_excess_records).unwrap();
        writeln!(out).unwrap();
        writeln!(out, "Sources").unwrap();
        if self.sources.is_empty() {
            writeln!(out, "  (none)").unwrap();
        }
        for row in &self.sources {
            writeln!(out, "  #{} {} | day={} status={} records={} valid={} invalid={} unique={} duplicate={} avg_confidence={}", row.source_id, row.path, row.indexed_day, row.source_status, row.records, row.valid_records, row.invalid_records, row.unique_records, row.duplicate_records, opt_num(row.average_confidence)).unwrap();
        }
        writeln!(out).unwrap();
        writeln!(out, "Time series (UTC source indexing day)").unwrap();
        if self.time_series.is_empty() {
            writeln!(out, "  (none)").unwrap();
        }
        for row in &self.time_series {
            writeln!(out, "  {} | sources={} records={} valid={} invalid={} unique={} duplicate={} avg_confidence={}", row.day, row.sources, row.records, row.valid_records, row.invalid_records, row.unique_records, row.duplicate_records, opt_num(row.average_confidence)).unwrap();
        }
        writeln!(out).unwrap();
        writeln!(out, "Structural tags (overlapping)").unwrap();
        if self.tags.is_empty() {
            writeln!(out, "  (none)").unwrap();
        }
        for row in &self.tags {
            writeln!(out, "  {} | records={} valid={} invalid={}", row.tag, row.records, row.valid_records, row.invalid_records).unwrap();
        }
        writeln!(out).unwrap();
        writeln!(out, "Processing errors by kind").unwrap();
        if self.errors.is_empty() {
            writeln!(out, "  (none)").unwrap();
        }
        for row in &self.errors {
            writeln!(out, "  {} | errors={} paths={} first_at={} last_at={}", row.kind, row.errors, row.paths, row.first_at, row.last_at).unwrap();
        }
        out
    }

    fn to_markdown(&self) -> String {
        let mut out = String::new();
        writeln!(out, "# DataVault analytics report").unwrap();
        writeln!(out).unwrap();
        writeln!(out, "Captured at Unix time `{}`; report version `1`.", self.captured_at).unwrap();
        writeln!(out).unwrap();
        writeln!(out, "## Summary").unwrap();
        writeln!(out).unwrap();
        writeln!(out, "| Metric | Value |").unwrap();
        writeln!(out, "|---|---:|").unwrap();
        for (name, value) in [
            ("sources", self.summary.sources.to_string()),
            ("records", self.summary.records.to_string()),
            ("status valid records", self.summary.valid_records.to_string()),
            ("status invalid records", self.summary.invalid_records.to_string()),
            ("unique records (normalized)", self.summary.unique_records.to_string()),
            ("unique records (exact)", self.summary.unique_exact_records.to_string()),
            ("processing errors", self.summary.processing_errors.to_string()),
            ("processing error paths", self.summary.processing_error_paths.to_string()),
            ("sources with error status", self.summary.sources_with_error_status.to_string()),
            ("first indexed at", opt_i64(self.summary.first_indexed_at)),
            ("last indexed at", opt_i64(self.summary.last_indexed_at)),
        ] {
            writeln!(out, "| {} | {} |", name, value).unwrap();
        }
        writeln!(out).unwrap();
        writeln!(out, "## Quality").unwrap();
        writeln!(out).unwrap();
        writeln!(out, "Flags are independent; `needs review` is their documented union, not a corruption assertion.").unwrap();
        writeln!(out).unwrap();
        writeln!(out, "| Metric | Records |").unwrap();
        writeln!(out, "|---|---:|").unwrap();
        for (name, value) in [
            ("malformed", self.quality.malformed_records),
            ("unknown format", self.quality.unknown_format_records),
            ("partially recognized", self.quality.partially_recognized_records),
            ("partial record", self.quality.partial_record_records),
            ("ambiguous boundaries", self.quality.ambiguous_boundary_records),
            ("low confidence (<500)", self.quality.low_confidence_records),
            ("needs review (union)", self.quality.needs_review_records),
        ] {
            writeln!(out, "| {} | {} |", name, value).unwrap();
        }
        writeln!(out).unwrap();
        writeln!(out, "## Classifications").unwrap();
        writeln!(out).unwrap();
        writeln!(out, "| Classification | Records | Valid | Invalid | Unique (normalized) | Avg confidence |").unwrap();
        writeln!(out, "|---|---:|---:|---:|---:|---:|").unwrap();
        for row in &self.classifications {
            writeln!(out, "| {} | {} | {} | {} | {} | {:.2} |", md(&row.classification), row.records, row.valid_records, row.invalid_records, row.unique_records, row.average_confidence).unwrap();
        }
        if self.classifications.is_empty() {
            writeln!(out, "| _None_ | 0 | 0 | 0 | 0 | 0.00 |").unwrap();
        }
        writeln!(out).unwrap();
        writeln!(out, "## Field categories (overlapping)").unwrap();
        writeln!(out).unwrap();
        writeln!(out, "| Category | Records | Valid | Invalid | Avg confidence |").unwrap();
        writeln!(out, "|---|---:|---:|---:|---:|").unwrap();
        for row in &self.categories {
            writeln!(out, "| {} | {} | {} | {} | {:.2} |", md(&row.category), row.records, row.valid_records, row.invalid_records, row.average_confidence).unwrap();
        }
        if self.categories.is_empty() {
            writeln!(out, "| _None_ | 0 | 0 | 0 | 0.00 |").unwrap();
        }
        writeln!(out).unwrap();
        writeln!(out, "## Confidence bands").unwrap();
        writeln!(out).unwrap();
        writeln!(out, "| Band | Records | Valid | Invalid | Percent |").unwrap();
        writeln!(out, "|---|---:|---:|---:|---:|").unwrap();
        for row in &self.confidence_bands {
            writeln!(out, "| {} | {} | {} | {} | {:.2}% |", md(&row.band), row.records, row.valid_records, row.invalid_records, row.percent).unwrap();
        }
        writeln!(out).unwrap();
        writeln!(out, "## Deduplication").unwrap();
        writeln!(out).unwrap();
        writeln!(out, "| Fingerprint | Groups | Rows in groups | Excess rows |").unwrap();
        writeln!(out, "|---|---:|---:|---:|").unwrap();
        writeln!(out, "| file | {} | {} | {} |", self.duplicates.file_groups, self.duplicates.file_duplicate_records, self.duplicates.file_excess_records).unwrap();
        writeln!(out, "| exact record | {} | {} | {} |", self.duplicates.exact_groups, self.duplicates.exact_duplicate_records, self.duplicates.exact_excess_records).unwrap();
        writeln!(out, "| normalized record | {} | {} | {} |", self.duplicates.normalized_groups, self.duplicates.normalized_duplicate_records, self.duplicates.normalized_excess_records).unwrap();
        writeln!(out).unwrap();
        writeln!(out, "## Sources").unwrap();
        writeln!(out).unwrap();
        writeln!(out, "| ID | Path | Indexed day | Status | Records | Valid | Invalid | Unique | Duplicate | Avg confidence |").unwrap();
        writeln!(out, "|---:|---|---|---:|---:|---:|---:|---:|---:|---:|").unwrap();
        for row in &self.sources {
            writeln!(out, "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |", row.source_id, md(&row.path), md(&row.indexed_day), row.source_status, row.records, row.valid_records, row.invalid_records, row.unique_records, row.duplicate_records, opt_num(row.average_confidence)).unwrap();
        }
        if self.sources.is_empty() {
            writeln!(out, "| _None_ | | | | 0 | 0 | 0 | 0 | 0 | null |").unwrap();
        }
        writeln!(out).unwrap();
        writeln!(out, "## Time series (UTC source indexing day)").unwrap();
        writeln!(out).unwrap();
        writeln!(out, "| Day | Sources | Records | Valid | Invalid | Unique | Duplicate | Avg confidence |").unwrap();
        writeln!(out, "|---|---:|---:|---:|---:|---:|---:|---:|").unwrap();
        for row in &self.time_series {
            writeln!(out, "| {} | {} | {} | {} | {} | {} | {} | {} |", md(&row.day), row.sources, row.records, row.valid_records, row.invalid_records, row.unique_records, row.duplicate_records, opt_num(row.average_confidence)).unwrap();
        }
        if self.time_series.is_empty() {
            writeln!(out, "| _None_ | 0 | 0 | 0 | 0 | 0 | 0 | null |").unwrap();
        }
        writeln!(out).unwrap();
        writeln!(out, "## Structural tags (overlapping)").unwrap();
        writeln!(out).unwrap();
        writeln!(out, "| Tag | Records | Valid | Invalid |").unwrap();
        writeln!(out, "|---|---:|---:|---:|").unwrap();
        for row in &self.tags {
            writeln!(out, "| {} | {} | {} | {} |", md(&row.tag), row.records, row.valid_records, row.invalid_records).unwrap();
        }
        if self.tags.is_empty() {
            writeln!(out, "| _None_ | 0 | 0 | 0 |").unwrap();
        }
        writeln!(out).unwrap();
        writeln!(out, "## Processing errors by kind").unwrap();
        writeln!(out).unwrap();
        writeln!(out, "| Kind | Errors | Paths | First at | Last at |").unwrap();
        writeln!(out, "|---|---:|---:|---:|---:|").unwrap();
        for row in &self.errors {
            writeln!(out, "| {} | {} | {} | {} | {} |", md(&row.kind), row.errors, row.paths, row.first_at, row.last_at).unwrap();
        }
        if self.errors.is_empty() {
            writeln!(out, "| _None_ | 0 | 0 | 0 | 0 |").unwrap();
        }
        out
    }

    fn csv_rows(&self) -> Vec<[String; 4]> {
        let mut rows: Vec<[String; 4]> = Vec::new();
        macro_rules! metric {
            ($section:expr, $key:expr, $name:expr, $value:expr) => {
                rows.push([
                    $section.to_string(),
                    $key.to_string(),
                    $name.to_string(),
                    $value.to_string(),
                ]);
            };
        }
        for (name, value) in [
            ("sources", self.summary.sources),
            ("records", self.summary.records),
            ("valid_records", self.summary.valid_records),
            ("invalid_records", self.summary.invalid_records),
            ("unique_records", self.summary.unique_records),
            ("unique_exact_records", self.summary.unique_exact_records),
            ("processing_errors", self.summary.processing_errors),
            ("processing_error_paths", self.summary.processing_error_paths),
            ("sources_with_error_status", self.summary.sources_with_error_status),
        ] {
            metric!("summary", "vault", name, value);
        }
        metric!("summary", "vault", "first_indexed_at", opt_i64(self.summary.first_indexed_at));
        metric!("summary", "vault", "last_indexed_at", opt_i64(self.summary.last_indexed_at));
        for (name, value) in [
            ("malformed_records", self.quality.malformed_records),
            ("unknown_format_records", self.quality.unknown_format_records),
            ("partially_recognized_records", self.quality.partially_recognized_records),
            ("partial_record_records", self.quality.partial_record_records),
            ("ambiguous_boundary_records", self.quality.ambiguous_boundary_records),
            ("low_confidence_records", self.quality.low_confidence_records),
            ("needs_review_records", self.quality.needs_review_records),
        ] {
            metric!("quality", "vault", name, value);
        }
        for row in &self.classifications {
            for (name, value) in [
                ("records", row.records.to_string()),
                ("valid_records", row.valid_records.to_string()),
                ("invalid_records", row.invalid_records.to_string()),
                ("unique_records", row.unique_records.to_string()),
                ("average_confidence", num(row.average_confidence)),
            ] {
                metric!("classification", row.classification, name, value);
            }
        }
        for row in &self.categories {
            for (name, value) in [
                ("records", row.records.to_string()),
                ("valid_records", row.valid_records.to_string()),
                ("invalid_records", row.invalid_records.to_string()),
                ("average_confidence", num(row.average_confidence)),
            ] {
                metric!("category", row.category, name, value);
            }
        }
        for row in &self.confidence_bands {
            for (name, value) in [
                ("records", row.records.to_string()),
                ("valid_records", row.valid_records.to_string()),
                ("invalid_records", row.invalid_records.to_string()),
                ("percent", num(row.percent)),
            ] {
                metric!("confidence_band", row.band, name, value);
            }
        }
        for (name, value) in [
            ("file_groups", self.duplicates.file_groups),
            ("file_duplicate_records", self.duplicates.file_duplicate_records),
            ("file_excess_records", self.duplicates.file_excess_records),
            ("exact_groups", self.duplicates.exact_groups),
            ("exact_duplicate_records", self.duplicates.exact_duplicate_records),
            ("exact_excess_records", self.duplicates.exact_excess_records),
            ("normalized_groups", self.duplicates.normalized_groups),
            ("normalized_duplicate_records", self.duplicates.normalized_duplicate_records),
            ("normalized_excess_records", self.duplicates.normalized_excess_records),
        ] {
            metric!("duplicates", "vault", name, value);
        }
        for row in &self.sources {
            metric!("source", row.path, "source_id", row.source_id);
            metric!("source", row.path, "indexed_at", row.indexed_at);
            metric!("source", row.path, "indexed_day", row.indexed_day);
            metric!("source", row.path, "source_status", row.source_status);
            for (name, value) in [
                ("records", row.records.to_string()),
                ("valid_records", row.valid_records.to_string()),
                ("invalid_records", row.invalid_records.to_string()),
                ("unique_records", row.unique_records.to_string()),
                ("duplicate_records", row.duplicate_records.to_string()),
                ("average_confidence", opt_num(row.average_confidence)),
            ] {
                metric!("source", row.path, name, value);
            }
        }
        for row in &self.time_series {
            for (name, value) in [
                ("sources", row.sources.to_string()),
                ("records", row.records.to_string()),
                ("valid_records", row.valid_records.to_string()),
                ("invalid_records", row.invalid_records.to_string()),
                ("unique_records", row.unique_records.to_string()),
                ("duplicate_records", row.duplicate_records.to_string()),
                ("average_confidence", opt_num(row.average_confidence)),
            ] {
                metric!("time_series", row.day, name, value);
            }
        }
        for row in &self.tags {
            for (name, value) in [
                ("records", row.records.to_string()),
                ("valid_records", row.valid_records.to_string()),
                ("invalid_records", row.invalid_records.to_string()),
            ] {
                metric!("tag", row.tag, name, value);
            }
        }
        for row in &self.errors {
            metric!("error", row.kind, "errors", row.errors);
            metric!("error", row.kind, "paths", row.paths);
            metric!("error", row.kind, "first_at", row.first_at);
            metric!("error", row.kind, "last_at", row.last_at);
        }
        rows
    }

    fn to_csv(&self) -> Result<String> {
        let mut writer = csv::WriterBuilder::new().from_writer(Vec::new());
        writer.write_record(["section", "key", "metric", "value"])?;
        for row in self.csv_rows() {
            writer.write_record(row)?;
        }
        writer.flush()?;
        let bytes = writer.into_inner().map_err(|e| io_err(&e.to_string()))?;
        Ok(String::from_utf8(bytes)?)
    }
}

/// Store the canonical JSON snapshot. The payload is intentionally independent
/// of the requested display format, so later consumers do not need to parse
/// Markdown or the tidy CSV representation.
pub fn persist(vault: &Vault, report: &Report) -> Result<i64> {
    vault.conn.execute(
        "INSERT INTO report_statistics(captured_at, payload) VALUES (?1, ?2)",
        rusqlite::params![report.captured_at, report.to_json()],
    )?;
    Ok(vault.conn.last_insert_rowid())
}

fn normalized_path(path: &Path) -> Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    Ok(fs::canonicalize(&absolute).unwrap_or(absolute))
}

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

fn ensure_output_safe(vault: &Vault, output: &Path) -> Result<()> {
    let output = normalized_path(output)?;
    let db = vault.db_path();
    let protected = [
        db.clone(),
        sidecar(&db, "-wal"),
        sidecar(&db, "-shm"),
        vault.root.join("vault.key"),
    ];
    for path in protected {
        if normalized_path(&path)? == output {
            return Err(io_err(&format!(
                "refusing to overwrite vault file {}",
                path.display()
            )));
        }
    }
    Ok(())
}

pub fn run(vault: &Vault, options: &ReportOptions) -> Result<ReportOutcome> {
    let report = compute(vault)?;
    let rendered = report.render(&options.format)?;
    let output = match options.output.as_deref() {
        None | Some("-") => {
            print!("{rendered}");
            None
        }
        Some(path) => {
            let path = PathBuf::from(path);
            ensure_output_safe(vault, &path)?;
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    ensure_dir(parent)?;
                }
            }
            fs::write(&path, rendered.as_bytes())?;
            Some(path)
        }
    };
    let persisted_id = if options.persist {
        Some(persist(vault, &report)?)
    } else {
        None
    };
    Ok(ReportOutcome {
        output,
        bytes: rendered.len(),
        persisted_id,
    })
}

fn md(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('\n', "<br>")
        .replace('\r', "<br>")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confidence_bands_cover_the_entire_integer_domain() {
        assert_eq!(confidence_band_index(i64::MIN), 0);
        assert_eq!(confidence_band_index(499), 0);
        assert_eq!(confidence_band_index(500), 1);
        assert_eq!(confidence_band_index(799), 1);
        assert_eq!(confidence_band_index(800), 2);
        assert_eq!(confidence_band_index(949), 2);
        assert_eq!(confidence_band_index(950), 3);
        assert_eq!(confidence_band_index(1000), 3);
        assert_eq!(confidence_band_index(1001), 4);
        assert_eq!(confidence_band_index(i64::MAX), 4);
    }

    #[test]
    fn markdown_escaping_preserves_table_structure() {
        assert_eq!(md("a|b\\c\nd"), "a\\|b\\\\c<br>d");
    }

    #[test]
    fn json_escaping_is_used_for_dynamic_labels() {
        assert_eq!(js("a\"b\\c\n"), "\"a\\\"b\\\\c\\n\"");
    }
}
