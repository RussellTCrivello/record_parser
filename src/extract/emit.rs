//! Stages 12–14 — output: the JSON schema, the duplicate index, the atomic
//! writer and the read-back integrity check.
//!
//! The artifact is only "done" once it has been read back and every line
//! counted, keyed and typed; a summary that says `verified=ok` is a statement
//! about bytes on disk, not about intent.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use crate::util::{io_err, Result};

use super::layout::ParsedRecord;
use super::tokens::TokenKind;
use super::{DEDUPE_CAPACITY, IDENTIFIER_TYPES, SCHEMA_FIELDS};

// ------------------------------------------------------------- json

/// Append a JSON string literal.
pub fn json_escape(out: &mut String, value: &str) {
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_str_field(out: &mut String, key: &str, value: Option<&str>) {
    out.push_str(",\"");
    out.push_str(key);
    out.push_str("\":");
    match value {
        Some(text) => json_escape(out, text),
        None => out.push_str("null"),
    }
}

/// Serialise one record as a single JSON object (no trailing newline).
pub fn record_json(
    record_id: u64,
    source_line: u64,
    source_file: &str,
    raw: &str,
    record: &ParsedRecord,
    duplicate_of: Option<u64>,
) -> String {
    let mut out = String::with_capacity(1024);
    out.push_str("{\"record_id\":");
    out.push_str(&record_id.to_string());
    push_str_field(&mut out, "record_type", Some(record.record_type));
    push_str_field(&mut out, "source_format", Some(record.source_format));
    out.push_str(",\"source_line\":");
    out.push_str(&source_line.to_string());

    let url = record.url.as_ref();
    push_str_field(&mut out, "url_original", url.map(|u| u.original.as_str()));
    push_str_field(&mut out, "url_normalized", url.map(|u| u.normalized.as_str()));
    push_str_field(&mut out, "hostname", url.and_then(|u| u.hostname.as_deref()));
    push_str_field(&mut out, "domain", url.and_then(|u| u.domain.as_deref()));
    push_str_field(&mut out, "subdomain", url.and_then(|u| u.subdomain.as_deref()));
    push_str_field(&mut out, "scheme", url.and_then(|u| u.scheme.as_deref()));
    out.push_str(",\"port\":");
    match url.and_then(|u| u.port) {
        Some(port) => out.push_str(&port.to_string()),
        None => out.push_str("null"),
    }
    push_str_field(&mut out, "path", url.and_then(|u| u.path.as_deref()));
    push_str_field(&mut out, "query", url.and_then(|u| u.query.as_deref()));
    push_str_field(&mut out, "fragment", url.and_then(|u| u.fragment.as_deref()));

    push_str_field(&mut out, "identifier_type", Some(record.identifier_type()));
    let (email, username, phone) = match record.identifier {
        Some((TokenKind::Email, ref value)) => (Some(value.as_str()), None, None),
        Some((TokenKind::Username, ref value)) => (None, Some(value.as_str()), None),
        Some((TokenKind::Phone, ref value)) => (None, None, Some(value.as_str())),
        _ => (None, None, None),
    };
    push_str_field(&mut out, "email", email);
    push_str_field(&mut out, "username", username);
    push_str_field(&mut out, "phone_original", phone);
    push_str_field(&mut out, "phone_normalized", record.phone_normalized.as_deref());
    push_str_field(&mut out, "password", record.password.as_deref());
    push_str_field(&mut out, "classification_status", Some(record.classification_status));
    push_str_field(&mut out, "validation_status", Some(record.validation_status));
    out.push_str(",\"review_required\":");
    out.push_str(if record.review_required() { "true" } else { "false" });
    out.push_str(",\"validation_notes\":[");
    for (index, note) in record.notes.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        json_escape(&mut out, note);
    }
    out.push(']');
    match duplicate_of {
        Some(previous) => {
            out.push_str(",\"duplicate_of\":");
            out.push_str(&previous.to_string());
        }
        None => push_str_field(&mut out, "duplicate_of", None),
    }
    push_str_field(&mut out, "source_file", Some(source_file));
    push_str_field(&mut out, "raw_record", Some(raw));
    out.push('}');
    out
}

/// One line of the rejects artifact: what it was, where it came from, why it is
/// not a record, and the text itself.
pub fn reject_json(reject_id: u64, source_file: &str, source_line: u64, reason: &str, raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 192);
    out.push_str("{\"reject_id\":");
    out.push_str(&reject_id.to_string());
    out.push_str(",\"source_file\":");
    json_escape(&mut out, source_file);
    out.push_str(",\"source_line\":");
    out.push_str(&source_line.to_string());
    out.push_str(",\"reason\":");
    json_escape(&mut out, reason);
    out.push_str(",\"raw_record\":");
    json_escape(&mut out, raw);
    out.push('}');
    out
}

/// Count the rejects artifact: one object per line, every line a reason.
pub fn verify_rejects(path: &Path, expected: usize) -> Result<&'static str> {
    let file = File::open(path).map_err(|error| io_err(&error.to_string()))?;
    let reader = BufReader::new(file);
    let mut lines = 0usize;
    for line in reader.lines() {
        let line = line?;
        lines += 1;
        if !line.starts_with("{\"reject_id\":") || !line.contains("\"reason\":") || !line.ends_with('}') {
            return Err(io_err(&format!("rejects line {} is malformed", lines)));
        }
    }
    if lines != expected {
        return Err(io_err(&format!(
            "rejects artifact holds {} lines but {} were rejected",
            lines, expected
        )));
    }
    Ok("ok")
}

// --------------------------------------------------------- duplicate scan

/// Streaming duplicate analysis.  Fingerprints only (8 bytes per entry), so a
/// multi-million-record dump stays bounded; nothing is ever merged or dropped.
#[derive(Default)]
pub struct DuplicateIndex {
    exact: HashMap<u64, u64>,
    accounts: HashMap<u64, u64>,
    identifier_domains: HashMap<u64, u64>,
    domain_identifiers: HashMap<u64, u64>,
    /// Level 5: the account key each *name shape* was first seen under, so
    /// `j.doe`, `jdoe` and `jdoe@example.com` surface together without ever
    /// being merged.
    related: HashMap<u64, (u64, u64)>,
    pub saturated: bool,
}

/// Which duplicate levels a record triggered.
#[derive(Default, Debug)]
pub struct DuplicateFindings {
    pub notes: Vec<&'static str>,
    pub exact_of: Option<u64>,
}

/// The name shape of an identifier: an email's local part or a username, with
/// separators and case dropped, so that `J.Doe`, `j_doe` and
/// `jdoe@example.com` share one key.  Telephone numbers have no name shape and
/// are never related.  The key is only ever compared, never stored.
fn related_key(kind: &str, value: &str) -> Option<u64> {
    let source = match kind {
        "EMAIL" => value.split('@').next().unwrap_or(value),
        "USERNAME" => value,
        _ => return None,
    };
    let canonical: String = source
        .chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect();
    if canonical.len() < 3 {
        return None;
    }
    Some(fingerprint(&["related", &canonical]))
}

fn fingerprint(parts: &[&str]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for part in parts {
        part.hash(&mut hasher);
        0xFFu8.hash(&mut hasher);
    }
    hasher.finish()
}

impl DuplicateIndex {
    pub fn record(
        &mut self,
        record_id: u64,
        raw: &str,
        record: &ParsedRecord,
        source_file: &str,
    ) -> DuplicateFindings {
        let mut findings = DuplicateFindings::default();
        if let Some(previous) = self.exact.get(&fingerprint(&[source_file, raw])) {
            findings.notes.push("duplicate_exact");
            findings.exact_of = Some(*previous);
        } else if !self.saturated {
            if self.exact.len() < DEDUPE_CAPACITY {
                self.exact.insert(fingerprint(&[source_file, raw]), record_id);
            } else {
                self.saturated = true;
            }
        }
        let identifier = match record.identifier {
            Some((kind, ref value)) => {
                let normalised = match kind {
                    TokenKind::Email | TokenKind::Username => value.to_lowercase(),
                    TokenKind::Phone => value.chars().filter(|c| c.is_ascii_digit()).collect(),
                    _ => value.to_lowercase(),
                };
                Some((record.identifier_type(), normalised))
            }
            None => None,
        };
        let domain = record.url.as_ref().and_then(|url| url.domain.clone());
        if let Some((kind, ref value)) = identifier {
            let account = fingerprint(&[kind, value]);
            if let Some(previous) = self.accounts.get(&account) {
                if *previous != record_id {
                    findings.notes.push("duplicate_same_account");
                }
            } else if self.accounts.len() < DEDUPE_CAPACITY {
                self.accounts.insert(account, record_id);
            }
            if let Some(related) = related_key(kind, value) {
                match self.related.get(&related) {
                    Some((previous_account, previous_id))
                        if *previous_id != record_id && *previous_account != account =>
                    {
                        findings.notes.push("related_identifier_for_review")
                    }
                    None => {
                        if self.related.len() < DEDUPE_CAPACITY {
                            self.related.insert(related, (account, record_id));
                        }
                    }
                    _ => {}
                }
            }
            let ident = fingerprint(&[value]);
            if let Some(ref domain) = domain {
                let dom = fingerprint(&[domain]);
                match self.identifier_domains.get(&ident) {
                    Some(previous) if *previous != dom => {
                        findings.notes.push("identifier_seen_on_other_domain")
                    }
                    None => {
                        if self.identifier_domains.len() < DEDUPE_CAPACITY {
                            self.identifier_domains.insert(ident, dom);
                        }
                    }
                    _ => {}
                }
                match self.domain_identifiers.get(&dom) {
                    Some(previous) if *previous != ident => {
                        findings.notes.push("domain_seen_with_other_identifier")
                    }
                    None => {
                        if self.domain_identifiers.len() < DEDUPE_CAPACITY {
                            self.domain_identifiers.insert(dom, ident);
                        }
                    }
                    _ => {}
                }
            }
        }
        findings.notes.sort_unstable();
        findings.notes.dedup();
        findings
    }
}

// --------------------------------------------------------------- output

/// The JSONL artifact, staged beside the destination and renamed when complete.
pub struct JsonlWriter {
    staging: PathBuf,
    dest: PathBuf,
    out: Option<BufWriter<File>>,
    bytes: u64,
    finished: bool,
}

impl JsonlWriter {
    pub fn create(dest: &Path) -> Result<JsonlWriter> {
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let name = dest
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "records.jsonl".to_string());
        let staging = dest.with_file_name(format!(".{}.{}.tmp", name, std::process::id()));
        let file = File::create(&staging)?;
        Ok(JsonlWriter {
            staging,
            dest: dest.to_path_buf(),
            out: Some(BufWriter::with_capacity(1 << 20, file)),
            bytes: 0,
            finished: false,
        })
    }

    pub fn write_line(&mut self, line: &str) -> Result<()> {
        let out = match self.out {
            Some(ref mut out) => out,
            None => return Err(io_err("output already closed")),
        };
        out.write_all(line.as_bytes())?;
        out.write_all(b"\n")?;
        self.bytes += line.len() as u64 + 1;
        Ok(())
    }

    pub fn finish(mut self) -> Result<u64> {
        if let Some(mut out) = self.out.take() {
            out.flush()?;
            let file = out.into_inner().map_err(|error| io_err(&error.to_string()))?;
            file.sync_all()?;
        }
        fs::rename(&self.staging, &self.dest)?;
        if let Some(parent) = self.dest.parent() {
            if !parent.as_os_str().is_empty() {
                if let Ok(dir) = File::open(parent) {
                    let _ = dir.sync_all();
                }
            }
        }
        self.finished = true;
        Ok(self.bytes)
    }
}

impl Drop for JsonlWriter {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        self.out.take();
        let _ = fs::remove_file(&self.staging);
    }
}

/// Read the finished artifact back and check it is intact and complete.
pub fn verify_artifact(path: &Path, expected_records: usize) -> Result<&'static str> {
    let file = File::open(path)?;
    let reader = BufReader::with_capacity(1 << 20, file);
    let mut lines = 0usize;
    let mut expected_id = 1u64;
    for line in reader.lines() {
        let line = line?;
        lines += 1;
        if lines == 1 {
            // The schema is part of the contract: check it on the first record.
            for field in SCHEMA_FIELDS {
                if !line.contains(&format!("\"{}\":", field)) {
                    return Err(io_err(&format!("artifact is missing schema field {}", field)));
                }
            }
            match line.split("\"identifier_type\":\"").nth(1).and_then(|rest| rest.split('"').next()) {
                Some(kind) if IDENTIFIER_TYPES.contains(&kind) => {}
                other => {
                    return Err(io_err(&format!(
                        "artifact carries an unknown identifier_type: {:?}",
                        other
                    )))
                }
            }
        }
        if !line.starts_with("{\"record_id\":") || !line.ends_with('}') {
            return Err(io_err(&format!("artifact line {} is malformed", lines)));
        }
        let rest = &line["{\"record_id\":".len()..];
        let end = rest.find(',').unwrap_or(rest.len());
        let id: u64 = rest[..end]
            .parse()
            .map_err(|_| io_err(&format!("artifact line {} has a bad id", lines)))?;
        if id != expected_id {
            return Err(io_err(&format!(
                "artifact line {} carries id {} instead of {}",
                lines, id, expected_id
            )));
        }
        expected_id += 1;
    }
    if lines != expected_records {
        return Err(io_err(&format!(
            "artifact holds {} records, summary counted {}",
            lines, expected_records
        )));
    }
    Ok("ok")
}

