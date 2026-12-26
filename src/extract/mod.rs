//! Structured extraction: turn semi-structured credential lines into the
//! standardized, auditable record schema.
//!
//! `datavault extract` is independent of the vault: it reads the input paths
//! directly, one line per input line, and never writes anything but its
//! artifacts.  The pipeline follows the specification stage by stage, and each
//! stage lives in its own module with its own tests:
//!
//! | # | stage | module |
//! |---|---|---|
//! | 1 | input acquisition (files, directories, sorted, streamed) | `mod.rs` |
//! | 2 | record boundary (one line, CR/LF tolerant, byte-capped, UTF-8 loss disclosed) | `mod.rs` |
//! | 3 | noise harmonisation (line numbers, timestamps, bullets, wrappers, trailing debris) | `sanitize.rs` |
//! | 4 | format identification (labelled, delimited, whitespace) | `layout.rs` |
//! | 5 | URL identification and decomposition | `url.rs` |
//! | 6 | identifier classification (email XOR phone XOR username) | `tokens.rs` |
//! | 7 | password boundary detection (lossless) | `layout.rs` |
//! | 8 | registrable domain / hostname separation | `psl.rs`, `url.rs` |
//! | 9 | field-level validation | `layout.rs` |
//! | 10 | normalization of eligible fields only | `url.rs`, `tokens.rs` |
//! | 11 | duplicate analysis (five levels, never merges) | `emit.rs` |
//! | 12 | classification and review assignment | `layout.rs` |
//! | 13 | structured output generation | `emit.rs` |
//! | 14 | integrity verification (read-back) | `emit.rs` |
//! | 15 | processing summary and audit reporting | `mod.rs` |
//!
//! Two invariants drive every decision: **values are never invented** (a
//! missing field stays `null`, a domain that cannot be determined stays `null`)
//! and **ambiguous data is preserved and flagged**, never guessed away.  The
//! original line travels with every record, so nothing that was read is lost
//! even when the record needs review.
//!
//! A line that carries no credential at all is not a record: it is counted and
//! written to the rejects artifact with its reason and its exact text, so the
//! main artifact contains only records that really are one of the six
//! structures.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use crate::util::{io_err, Result};

mod emit;
mod layout;
mod psl;
mod sanitize;
#[cfg(test)]
mod tests;
mod tokens;
mod url;

// The stage modules are re-exported from one place: `main.rs` sees a flat API
// (`extract::run_extract`, `extract::public_suffix_list`) and the tests can
// exercise any stage directly.
#[allow(unused_imports)]
pub use emit::{
    json_escape, record_json, reject_json, verify_artifact, verify_rejects, DuplicateFindings, DuplicateIndex,
    JsonlWriter,
};
#[allow(unused_imports)]
pub use layout::{parse_record, ParsedRecord};
#[allow(unused_imports)]
pub use psl::{public_suffix_list, punycode_encode, to_ascii_host, valid_hostname, Psl, PSL_TEXT};
#[allow(unused_imports)]
pub use tokens::{classify_phone, classify_token, is_email, is_username, TokenKind};
#[allow(unused_imports)]
pub use url::{looks_like_url, parse_url, UrlParts};


// --------------------------------------------------------------- schema

/// Every JSON key, in output order.  The first 25 are the specified schema;
/// `source_file` and `raw_record` are the documented provenance extension.
pub const SCHEMA_FIELDS: [&str; 27] = [
    "record_id",
    "record_type",
    "source_format",
    "source_line",
    "url_original",
    "url_normalized",
    "hostname",
    "domain",
    "subdomain",
    "scheme",
    "port",
    "path",
    "query",
    "fragment",
    "identifier_type",
    "email",
    "username",
    "phone_original",
    "phone_normalized",
    "password",
    "classification_status",
    "validation_status",
    "review_required",
    "validation_notes",
    "duplicate_of",
    "source_file",
    "raw_record",
];

/// The seven record types of the specification.
pub const RECORD_TYPES: [&str; 7] = [
    "URL_EMAIL_PASSWORD",
    "EMAIL_PASSWORD",
    "URL_PHONE_PASSWORD",
    "PHONE_PASSWORD",
    "URL_USERNAME_PASSWORD",
    "USERNAME_PASSWORD",
    "UNCLASSIFIED",
];

/// The four identifier types.
pub const IDENTIFIER_TYPES: [&str; 4] = ["EMAIL", "PHONE", "USERNAME", "UNCLASSIFIED"];

/// Processing statuses.
pub const STATUSES: [&str; 5] = [
    "VALID",
    "VALID_WITH_WARNINGS",
    "INVALID",
    "NEEDS_REVIEW",
    "UNCLASSIFIED",
];

/// Default cap on one record's length; longer lines are stored truncated and
/// flagged, never dropped.
pub const DEFAULT_MAX_LINE_BYTES: usize = 64 * 1024;

/// Upper bound on entries kept per duplicate index.  Duplicate analysis must
/// not let a huge corpus grow memory without bound; when an index is full the
/// run reports `duplicate_index_full` and stops adding to it.
const DEDUPE_CAPACITY: usize = 4_000_000;

// ------------------------------------------------------------- options

/// Options for [`run_extract`]; mirrors the `datavault extract` flags.
#[derive(Clone, Debug)]
pub struct ExtractOptions {
    /// The records artifact.
    pub output: PathBuf,
    /// Stop after this many stored records (`0` = no limit).
    pub record_limit: usize,
    /// Keep only records that need no review.
    pub valid_only: bool,
    /// Run the five-level duplicate analysis.
    pub duplicate_scan: bool,
    /// Where lines that are not records are written, with their reason.  The
    /// main artifact holds only records; this file is how everything else stays
    /// recoverable instead of silently vanishing.
    pub rejects_output: Option<PathBuf>,
    /// Also write non-records into the main artifact (the complete, unfiltered
    /// stream), instead of separating them.
    pub keep_unclassified: bool,
    /// Byte cap for a single input line.
    pub max_line_bytes: usize,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        ExtractOptions {
            output: PathBuf::from("records.jsonl"),
            record_limit: 1_000_000,
            valid_only: false,
            duplicate_scan: true,
            rejects_output: None,
            keep_unclassified: false,
            max_line_bytes: DEFAULT_MAX_LINE_BYTES,
        }
    }
}

/// What one run produced.  Counts and reasons only -- never a value.
#[derive(Clone, Debug, Default)]
pub struct Outcome {
    pub files: usize,
    pub lines: usize,
    pub records: usize,
    pub blank: usize,
    pub non_utf8: usize,
    pub filtered: usize,
    /// The run stopped because `record_limit` was reached, not because the
    /// input ended: that must never look like a complete extraction.
    pub limit_reached: bool,
    pub truncated: usize,
    pub duplicates: usize,
    pub bytes: u64,
    pub dedupe_saturated: bool,
    pub verification: &'static str,
    /// Lines that were not records, and why (fixed vocabulary).
    pub rejected: usize,
    pub rejects_by_reason: BTreeMap<&'static str, usize>,
    pub rejects_bytes: u64,
    pub rejects_verification: &'static str,
    pub by_type: BTreeMap<&'static str, usize>,
    pub by_status: BTreeMap<&'static str, usize>,
    pub notes: BTreeMap<&'static str, usize>,
}


/// Recursively collect regular files, sorted for determinism.
fn collect_files(root: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let metadata = match fs::metadata(root) {
        Ok(metadata) => metadata,
        Err(_) => return Ok(()),
    };
    if metadata.is_file() {
        out.push(root.to_path_buf());
        return Ok(());
    }
    if !metadata.is_dir() {
        return Ok(());
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(root)?
        .flatten()
        .map(|entry| entry.path())
        .collect();
    entries.sort();
    for entry in entries {
        collect_files(&entry, out)?;
    }
    Ok(())
}

/// Run the extraction: read every input line, classify it, write the artifact.
pub fn run_extract(paths: &[PathBuf], options: &ExtractOptions) -> Result<Outcome> {
    if paths.is_empty() {
        return Err(io_err("no input paths given"));
    }
    let psl = public_suffix_list();
    let mut files = Vec::new();
    for path in paths {
        if !path.exists() {
            return Err(io_err(&format!("input path does not exist: {}", path.display())));
        }
        collect_files(path, &mut files)?;
    }

    let mut outcome = Outcome::default();
    let mut index = if options.duplicate_scan { Some(DuplicateIndex::default()) } else { None };
    // Identity for the duplicate index: every record that reaches a verdict,
    // whether or not it survives `--valid-only`.
    let mut sequence: u64 = 0;
    let mut writer = JsonlWriter::create(&options.output)?;
    // Lines that are not records go to their own artifact: preserved, counted,
    // and out of the way of the records that are.
    let mut rejects = match (&options.rejects_output, options.keep_unclassified) {
        (Some(path), false) => Some(JsonlWriter::create(path)?),
        _ => None,
    };
    let limit = if options.record_limit == 0 {
        usize::MAX
    } else {
        options.record_limit
    };
    let mut buffer: Vec<u8> = Vec::with_capacity(4096);

    'files: for file in &files {
        let handle = match File::open(file) {
            Ok(handle) => handle,
            Err(_) => continue,
        };
        outcome.files += 1;
        let display = file.to_string_lossy().into_owned();
        let mut reader = BufReader::with_capacity(256 * 1024, handle);
        let mut line_number = 0u64;
        loop {
            buffer.clear();
            let read = reader.read_until(b'\n', &mut buffer)?;
            if read == 0 {
                break;
            }
            line_number += 1;
            outcome.lines += 1;
            let mut truncated = false;
            if buffer.len() > options.max_line_bytes {
                buffer.truncate(options.max_line_bytes);
                truncated = true;
            }
            // JSON has to be valid UTF-8, so bytes that are not are replaced --
            // and counted, never quietly.
            let lossy = std::str::from_utf8(&buffer).is_err();
            let line = String::from_utf8_lossy(&buffer).into_owned();
            let line = line.trim_end_matches(['\n', '\r']);
            if line.trim().is_empty() {
                // Blank lines are not records; they are counted so nothing
                // disappears without a trace.
                outcome.blank += 1;
                continue;
            }
            let mut record = parse_record(line, &psl);
            if lossy {
                record.notes.push("non_utf8_replaced");
                record.notes.sort_unstable();
                record.notes.dedup();
                outcome.non_utf8 += 1;
            }
            if truncated {
                record.notes.push("line_truncated");
                record.notes.sort_unstable();
                record.notes.dedup();
                outcome.truncated += 1;
            }
            // Disposition: a line that is not one of the six structures is not
            // a record.  It is counted by reason and written to the rejects
            // artifact with its exact text -- never dropped, never dressed up.
            if !options.keep_unclassified {
                if let Some(reason) = record.reject_reason() {
                    outcome.rejected += 1;
                    *outcome.rejects_by_reason.entry(reason).or_insert(0) += 1;
                    if let Some(ref mut out) = rejects {
                        let json = reject_json(outcome.rejected as u64, &display, line_number, reason, line);
                        out.write_line(&json)?;
                    }
                    continue;
                }
            }
            // Duplicate analysis runs on every record that carries a verdict,
            // including the ones `--valid-only` will filter out: a record that
            // is dropped still tells the corpus what it contained.
            sequence += 1;
            let mut duplicated = false;
            let mut duplicate_of: Option<u64> = None;
            if let Some(ref mut index) = index {
                let findings = index.record(sequence, line, &record, &display);
                duplicate_of = findings.exact_of;
                if !findings.notes.is_empty() {
                    duplicated = true;
                    record.notes.extend(findings.notes);
                    record.notes.sort_unstable();
                    record.notes.dedup();
                    // A record that shares its name shape with a different
                    // account may need a human; everything else the duplicate
                    // scan reports is advisory only.
                    if record.notes.contains(&"related_identifier_for_review")
                        && record.classification_status == "VALID"
                    {
                        record.classification_status = "NEEDS_REVIEW";
                    }
                }
            }
            // `--valid-only` keeps the records that need no human review:
            // syntactic validity is not the same as "nothing to look at".
            if options.valid_only && record.review_required() {
                outcome.filtered += 1;
                continue;
            }
            outcome.records += 1;
            if duplicated {
                outcome.duplicates += 1;
            }
            let record_id = outcome.records as u64;
            let json = record_json(record_id, line_number, &display, line, &record, duplicate_of);
            writer.write_line(&json)?;
            *outcome.by_type.entry(record.record_type).or_insert(0) += 1;
            *outcome.by_status.entry(record.classification_status).or_insert(0) += 1;
            for note in &record.notes {
                *outcome.notes.entry(note).or_insert(0) += 1;
            }
            if outcome.records >= limit {
                outcome.limit_reached = true;
                break 'files;
            }
        }
    }

    // A limit that stopped the run must not be mistaken for the end of input.
    if outcome.limit_reached {
        println!(
            "extract: stopped at the record limit of {} records; the input was not exhausted",
            options.record_limit
        );
    }
    outcome.dedupe_saturated = index.map(|index| index.saturated).unwrap_or(false);
    outcome.bytes = writer.finish()?;
    outcome.verification = verify_artifact(&options.output, outcome.records)?;
    if let (Some(out), Some(path)) = (rejects, options.rejects_output.as_ref()) {
        outcome.rejects_bytes = out.finish()?;
        outcome.rejects_verification = if outcome.rejected == 0 { "empty" } else { verify_rejects(path, outcome.rejected)? };
    } else {
        outcome.rejects_verification = "none";
    }
    Ok(outcome)
}

/// Print the run summary: counts only, never a value.
pub fn print_summary(outcome: &Outcome, psl: &Psl) {
    println!(
        "extract: files={} lines={} blank={} non_utf8={} records={} rejected={} filtered={} bytes={} verified={}",
        outcome.files,
        outcome.lines,
        outcome.blank,
        outcome.non_utf8,
        outcome.records,
        outcome.rejected,
        outcome.filtered,
        outcome.bytes,
        outcome.verification
    );
    if !outcome.rejects_by_reason.is_empty() {
        println!(
            "rejects: {} bytes={} verified={}",
            format_counts(&outcome.rejects_by_reason),
            outcome.rejects_bytes,
            outcome.rejects_verification
        );
    }
    println!(
        "public_suffix: rules={} snapshot={}",
        psl.rule_count,
        psl.version.split_whitespace().next().unwrap_or("unknown")
    );
    println!("types: {}", format_full_counts(&outcome.by_type, &RECORD_TYPES));
    println!("status: {}", format_full_counts(&outcome.by_status, &STATUSES));
    println!(
        "duplicates: records_flagged={}{}",
        outcome.duplicates,
        if outcome.dedupe_saturated { " (index saturated)" } else { "" }
    );
    if !outcome.notes.is_empty() {
        println!("notes: {}", format_counts(&outcome.notes));
    }
    if outcome.truncated > 0 {
        println!("truncated: {}", outcome.truncated);
    }
}

/// Every known key, including the ones that did not occur (an audit needs the
/// zeros as much as the counts).
fn format_full_counts(counts: &BTreeMap<&'static str, usize>, universe: &[&'static str]) -> String {
    universe
        .iter()
        .map(|key| format!("{}={}", key, counts.get(key).copied().unwrap_or(0)))
        .collect::<Vec<String>>()
        .join(" ")
}

fn format_counts(counts: &BTreeMap<&'static str, usize>) -> String {
    if counts.is_empty() {
        return "-".to_string();
    }
    counts
        .iter()
        .map(|(key, value)| format!("{}={}", key, value))
        .collect::<Vec<String>>()
        .join(" ")
}

