//! Organizer: turn recognized vault records into a Frappe "Datavault" import.
//!
//! The vault is only ever read (through [`search::query_records`], the same
//! reader `datavault search`/`export` use).  The result is a *new* SQLite file
//! containing three tables:
//!
//! * `frappe_import` -- one row per credential, with Frappe's column names;
//! * `import_skipped` -- records that could not become a row, with a reason;
//! * `organize_summary` -- counts, so the run can be audited afterwards.
//!
//! Two invariants matter for the Frappe side:
//!
//! 1. A produced row always has a password and at least one login identifier
//!    (email address, username, or phone).  Anything else is a skip row.
//! 2. A multi-value field explodes into one row per value; no cell ever holds a
//!    joined list.  `max_expansions` caps the rows a single record may produce,
//!    and the capped rows are reported in the summary.
//!
//! A third invariant protects the import from the vault's own placeholders: a
//! value the vault did not retain (`[REDACTED]`, from `--no-store-secrets` or
//! legacy hash-only rows) is never written as a credential.  A withheld
//! password makes the record a `password_not_stored` skip; withheld
//! non-password values are dropped and counted.
//!
//! Values are never printed.  Everything the command reports is a count or a
//! reason, so organizing a credential corpus does not leak it to a terminal or
//! to a CI log.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection};

use crate::db::Vault;
use crate::recognize::Cat;
use crate::search::{self, Filters};
use crate::util::{io_err, Result};

// ------------------------------------------------------------------ fields

/// The eight value columns, in `frappe_import` column order.
pub const IMPORT_FIELDS: [&str; 8] = [
    "url_name",
    "domain_name",
    "email_address",
    "username",
    "phone",
    "password",
    "ipv4_or_ipv6",
    "unknown",
];

const URL_NAME: usize = 0;
const DOMAIN_NAME: usize = 1;
const EMAIL_ADDRESS: usize = 2;
const USERNAME: usize = 3;
const PHONE: usize = 4;
const PASSWORD: usize = 5;
const IPV4_OR_IPV6: usize = 6;
const UNKNOWN: usize = 7;

/// Frappe trims every field except the password and caps values at 140 chars
/// (`normalize_value` / `lookup_value_key` in `datavault/datavault_config.py`).
const MAX_FIELD_CHARS: usize = 140;

/// The vault's placeholder for a value it did not retain (`search::query_records`
/// substitutes it for sensitive values scanned with `--no-store-secrets`, and
/// for legacy hash-only rows).  It is never a credential: importing the literal
/// string would create entries whose password is "[REDACTED]".
const REDACTED: &str = "[REDACTED]";

/// Values that are the same whatever their letter case; everything else,
/// including passwords, must match exactly (`CASE_INSENSITIVE_VALUES`).
const CASE_INSENSITIVE: [usize; 3] = [DOMAIN_NAME, EMAIL_ADDRESS, IPV4_OR_IPV6];

/// One output row's value cells, in [`IMPORT_FIELDS`] order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FrappeValues {
    pub url_name: String,
    pub domain_name: String,
    pub email_address: String,
    pub username: String,
    pub phone: String,
    pub password: String,
    pub ipv4_or_ipv6: String,
    pub unknown: String,
}

impl FrappeValues {
    fn slot_mut(&mut self, index: usize) -> &mut String {
        match index {
            URL_NAME => &mut self.url_name,
            DOMAIN_NAME => &mut self.domain_name,
            EMAIL_ADDRESS => &mut self.email_address,
            USERNAME => &mut self.username,
            PHONE => &mut self.phone,
            PASSWORD => &mut self.password,
            IPV4_OR_IPV6 => &mut self.ipv4_or_ipv6,
            _ => &mut self.unknown,
        }
    }

    /// Every cell, in [`IMPORT_FIELDS`] order; used by the contract tests to
    /// prove the organizer never joins values into one cell.
    #[cfg(test)]
    pub fn cells(&self) -> [&str; 8] {
        [
            &self.url_name,
            &self.domain_name,
            &self.email_address,
            &self.username,
            &self.phone,
            &self.password,
            &self.ipv4_or_ipv6,
            &self.unknown,
        ]
    }
}

/// Recognized category -> `frappe_import` column.
///
/// Only a recognized password becomes a password: password *hashes*, tokens,
/// API keys and other sensitive categories are never usable as a credential,
/// so they fall under `unknown` (and only with `--extra-as-unknown`).
pub fn field_for_category(cat: Cat, extra_as_unknown: bool) -> Option<usize> {
    match cat {
        Cat::Url => Some(URL_NAME),
        Cat::Domain => Some(DOMAIN_NAME),
        Cat::Email => Some(EMAIL_ADDRESS),
        Cat::Username => Some(USERNAME),
        Cat::Phone => Some(PHONE),
        Cat::Password => Some(PASSWORD),
        Cat::Ipv4 | Cat::Ipv6 => Some(IPV4_OR_IPV6),
        Cat::Unknown => Some(UNKNOWN),
        _ if extra_as_unknown => Some(UNKNOWN),
        _ => None,
    }
}

// ------------------------------------------------------------- type table

/// One Frappe combination type: a name plus the fields it requires.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeDef {
    pub name: String,
    pub fields: Vec<&'static str>,
}

/// The 24 explicitly listed types, in Frappe's order.  The remaining 32 are
/// generated below exactly as `datavault/datavault_config.py` generates them,
/// so names, field tuples, and order match the Frappe side.
const BASE_TYPES: [(&str, &[&str]); 24] = [
    ("USERNAME_PASSWORD", &["username", "password"]),
    ("EMAIL_PASSWORD", &["email_address", "password"]),
    ("PHONE_PASSWORD", &["phone", "password"]),
    ("URL_EMAIL_PASSWORD", &["url_name", "email_address", "password"]),
    ("URL_USERNAME_PASSWORD", &["url_name", "username", "password"]),
    ("URL_PHONE_PASSWORD", &["url_name", "phone", "password"]),
    ("DOMAIN_EMAIL_PASSWORD", &["domain_name", "email_address", "password"]),
    ("DOMAIN_USERNAME_PASSWORD", &["domain_name", "username", "password"]),
    ("DOMAIN_PHONE_PASSWORD", &["domain_name", "phone", "password"]),
    ("EMAIL_PASSWORD_IP", &["email_address", "password", "ipv4_or_ipv6"]),
    ("USERNAME_PASSWORD_IP", &["username", "password", "ipv4_or_ipv6"]),
    ("PHONE_PASSWORD_IP", &["phone", "password", "ipv4_or_ipv6"]),
    (
        "URL_DOMAIN_EMAIL_PASSWORD",
        &["url_name", "domain_name", "email_address", "password"],
    ),
    (
        "URL_DOMAIN_USERNAME_PASSWORD",
        &["url_name", "domain_name", "username", "password"],
    ),
    (
        "URL_DOMAIN_PHONE_PASSWORD",
        &["url_name", "domain_name", "phone", "password"],
    ),
    (
        "URL_EMAIL_PASSWORD_IP",
        &["url_name", "email_address", "password", "ipv4_or_ipv6"],
    ),
    (
        "URL_USERNAME_PASSWORD_IP",
        &["url_name", "username", "password", "ipv4_or_ipv6"],
    ),
    (
        "URL_PHONE_PASSWORD_IP",
        &["url_name", "phone", "password", "ipv4_or_ipv6"],
    ),
    (
        "DOMAIN_EMAIL_PASSWORD_IP",
        &["domain_name", "email_address", "password", "ipv4_or_ipv6"],
    ),
    (
        "DOMAIN_USERNAME_PASSWORD_IP",
        &["domain_name", "username", "password", "ipv4_or_ipv6"],
    ),
    (
        "DOMAIN_PHONE_PASSWORD_IP",
        &["domain_name", "phone", "password", "ipv4_or_ipv6"],
    ),
    (
        "URL_DOMAIN_EMAIL_PASSWORD_IP",
        &["url_name", "domain_name", "email_address", "password", "ipv4_or_ipv6"],
    ),
    (
        "URL_DOMAIN_USERNAME_PASSWORD_IP",
        &["url_name", "domain_name", "username", "password", "ipv4_or_ipv6"],
    ),
    (
        "URL_DOMAIN_PHONE_PASSWORD_IP",
        &["url_name", "domain_name", "phone", "password", "ipv4_or_ipv6"],
    ),
];

const IDENTITY_OPTIONS: [(&str, &str); 3] =
    [("EMAIL", "email_address"), ("USERNAME", "username"), ("PHONE", "phone")];
const CONTEXT_OPTIONS: [(&str, &str); 2] = [("URL", "url_name"), ("DOMAIN", "domain_name")];

/// The 56 combination types, in Frappe's order.
///
/// Mirrors `datavault/datavault_config.py`: the 24 explicit entries first, then
/// every non-empty identity combination with optional URL/domain and optional
/// IP, appended without reordering or replacing the explicit names.
pub fn type_table() -> Vec<TypeDef> {
    let mut out: Vec<TypeDef> = BASE_TYPES
        .iter()
        .map(|(name, fields)| TypeDef {
            name: (*name).to_string(),
            fields: fields.to_vec(),
        })
        .collect();
    for identity_mask in 1u32..(1 << IDENTITY_OPTIONS.len()) {
        let identities: Vec<(&str, &str)> = IDENTITY_OPTIONS
            .iter()
            .enumerate()
            .filter(|(bit, _)| identity_mask & (1u32 << *bit) != 0)
            .map(|(_, option)| *option)
            .collect();
        for context_mask in 0..(1u32 << CONTEXT_OPTIONS.len()) {
            let contexts: Vec<(&str, &str)> = CONTEXT_OPTIONS
                .iter()
                .enumerate()
                .filter(|(bit, _)| context_mask & (1u32 << *bit) != 0)
                .map(|(_, option)| *option)
                .collect();
            for has_ip in [false, true] {
                let mut tokens: Vec<&str> = contexts.iter().map(|(token, _)| *token).collect();
                tokens.extend(identities.iter().map(|(token, _)| *token));
                tokens.push("PASSWORD");
                let mut fields: Vec<&'static str> =
                    contexts.iter().map(|(_, field)| *field).collect();
                fields.extend(identities.iter().map(|(_, field)| *field));
                fields.push("password");
                if has_ip {
                    tokens.push("IP");
                    fields.push("ipv4_or_ipv6");
                }
                let name = tokens.join("_");
                if !out.iter().any(|existing| existing.name == name) {
                    out.push(TypeDef { name, fields });
                }
            }
        }
    }
    out
}

/// Canonical (upper-case) type name for a user-supplied `--type` value.
pub fn canonical_type(input: &str) -> Option<String> {
    let trimmed = input.trim();
    type_table()
        .into_iter()
        .find(|t| t.name.eq_ignore_ascii_case(trimmed))
        .map(|t| t.name)
}

/// The combination type matching exactly these populated fields, if any.
///
/// `unknown` is not part of any type (`OPTIONAL_FIELDS` on the Frappe side), so
/// callers must exclude it.  When the populated fields do not form one of the
/// 56 combinations the type stays unknown and the caller leaves the column
/// empty, letting Frappe infer the type from the values.
pub fn type_for_fields(present: &[usize]) -> Option<String> {
    let mut wanted: Vec<&str> = present
        .iter()
        .filter(|index| **index != UNKNOWN)
        .map(|index| IMPORT_FIELDS[*index])
        .collect();
    wanted.sort_unstable();
    wanted.dedup();
    type_table()
        .into_iter()
        .find(|t| {
            let mut fields = t.fields.clone();
            fields.sort_unstable();
            fields == wanted
        })
        .map(|t| t.name)
}

// -------------------------------------------------------------- normalize

/// Why a single value was rejected.  Rejection never carries the value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValueReject {
    /// Longer than 140 characters.
    TooLong,
    /// Contains a NUL (unrepresentable in PostgreSQL/Frappe).
    Unstorable,
    /// `ipv4_or_ipv6` that does not parse as an address.
    InvalidIp,
    /// The vault did not retain this value (`--no-store-secrets`, legacy
    /// hash-only rows), so the placeholder cannot be imported as a value.
    Redacted,
}

impl ValueReject {
    pub fn as_str(self) -> &'static str {
        match self {
            ValueReject::TooLong => "value_too_long",
            ValueReject::Unstorable => "value_unstorable",
            ValueReject::InvalidIp => "value_invalid_ip",
            ValueReject::Redacted => "value_redacted",
        }
    }
}

/// Validate one value the way the Frappe importer will.
///
/// Non-password fields are trimmed; the password keeps its whitespace exactly.
/// A value that is blank after trimming is "absent" and yields an empty string.
pub fn normalize_value(field: usize, raw: &str) -> std::result::Result<String, ValueReject> {
    let value = if field == PASSWORD { raw.to_string() } else { raw.trim().to_string() };
    if value.trim().is_empty() {
        return Ok(String::new());
    }
    if value.contains('\0') {
        return Err(ValueReject::Unstorable);
    }
    if value.chars().count() > MAX_FIELD_CHARS {
        return Err(ValueReject::TooLong);
    }
    if field == IPV4_OR_IPV6 && value.parse::<std::net::IpAddr>().is_err() {
        return Err(ValueReject::InvalidIp);
    }
    Ok(value)
}

/// Key deciding whether two values of one field are the same value.
fn lookup_key(field: usize, value: &str) -> String {
    if CASE_INSENSITIVE.contains(&field) {
        value.to_lowercase()
    } else {
        value.to_string()
    }
}

// ------------------------------------------------------------------ plan

/// Why a whole record could not become a row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkipReason {
    /// No recognized password.
    MissingPassword,
    /// No email address, username, or phone to log in with.
    MissingIdentifier,
    /// The vault holds a password for this record but did not retain it
    /// (`--no-store-secrets`); the placeholder must not be imported.
    PasswordNotStored,
}

impl SkipReason {
    pub fn as_str(self) -> &'static str {
        match self {
            SkipReason::MissingPassword => "missing_password",
            SkipReason::MissingIdentifier => "missing_identifier",
            SkipReason::PasswordNotStored => "password_not_stored",
        }
    }
}

/// Knobs that change the plan for every record.
#[derive(Clone, Copy, Debug)]
pub struct PlanOptions<'a> {
    /// Force one type instead of deriving it per record.  Values the type does
    /// not allow are pruned (Frappe's `validate_combination(clear_irrelevant=True)`)
    /// so a forced type can never produce a row the importer would reject.
    pub explicit_type: Option<&'a str>,
    /// Maximum rows one record may produce.
    pub max_expansions: usize,
    /// Also put non-credential categories into `unknown`.
    pub extra_as_unknown: bool,
}

impl Default for PlanOptions<'_> {
    fn default() -> Self {
        PlanOptions { explicit_type: None, max_expansions: DEFAULT_MAX_EXPANSIONS, extra_as_unknown: false }
    }
}

/// Default rows per record: enough for a handful of values in every field,
/// small enough that a pathological record cannot explode the artifact.
pub const DEFAULT_MAX_EXPANSIONS: usize = 32;

/// One row the record contributes to `frappe_import`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrganizeRow {
    pub type_name: String,
    pub values: FrappeValues,
}

/// The plan for a single record.
#[derive(Clone, Debug, Default)]
pub struct RecordPlan {
    pub rows: Vec<OrganizeRow>,
    pub skip: Option<SkipReason>,
    /// Rows the record would have produced without a cap.
    pub planned_rows: usize,
    /// Rows dropped by `max_expansions`.
    pub capped_rows: usize,
    /// Values dropped because the forced type does not include their field.
    pub pruned_values: usize,
    /// Per-reason count of values dropped during normalization.
    pub rejects: BTreeMap<&'static str, usize>,
}

impl RecordPlan {
    fn skipped(
        reason: SkipReason,
        rejects: BTreeMap<&'static str, usize>,
        pruned_values: usize,
    ) -> RecordPlan {
        RecordPlan {
            rows: Vec::new(),
            skip: Some(reason),
            planned_rows: 0,
            capped_rows: 0,
            pruned_values,
            rejects,
        }
    }
}

/// Plan one record: map, normalize, dedupe, check the contract, explode, cap.
pub fn plan_record(fields: &[(String, String)], options: &PlanOptions<'_>) -> RecordPlan {
    let mut buckets: [Vec<String>; 8] = Default::default();
    let mut seen: [HashSet<String>; 8] = Default::default();
    let mut rejects: BTreeMap<&'static str, usize> = BTreeMap::new();

    let mut withheld_password = false;
    for (category, raw) in fields {
        // `match` rather than `let ... else`: the crate still builds with the
        // documented 1.63 toolchain floor.
        let cat = match Cat::parse(category) {
            Some(cat) => cat,
            None => continue,
        };
        let field = match field_for_category(cat, options.extra_as_unknown) {
            Some(field) => field,
            None => continue,
        };
        match normalize_value(field, raw) {
            Ok(value) if value.is_empty() => {}
            Ok(value) if value == REDACTED => {
                // A value the vault did not retain.  As a password it makes the
                // record unimportable; as anything else it is simply dropped.
                if field == PASSWORD {
                    withheld_password = true;
                } else {
                    *rejects.entry(ValueReject::Redacted.as_str()).or_insert(0) += 1;
                }
            }
            Ok(value) => {
                if seen[field].insert(lookup_key(field, &value)) {
                    buckets[field].push(value);
                }
            }
            Err(reject) => *rejects.entry(reject.as_str()).or_insert(0) += 1,
        }
    }

    // A forced type only permits its own fields (plus the optional `unknown`
    // column), exactly like Frappe's clear_irrelevant validation.
    let mut pruned_values = 0usize;
    if let Some(forced) = options.explicit_type {
        if let Some(def) = type_table().into_iter().find(|t| t.name == forced) {
            for index in 0..IMPORT_FIELDS.len() {
                if index == UNKNOWN || def.fields.contains(&IMPORT_FIELDS[index]) {
                    continue;
                }
                if !buckets[index].is_empty() {
                    pruned_values += buckets[index].len();
                    buckets[index].clear();
                    seen[index].clear();
                }
            }
        }
    }

    if buckets[PASSWORD].is_empty() {
        let reason = if withheld_password {
            SkipReason::PasswordNotStored
        } else {
            SkipReason::MissingPassword
        };
        return RecordPlan::skipped(reason, rejects, pruned_values);
    }
    let has_identifier = !buckets[EMAIL_ADDRESS].is_empty()
        || !buckets[USERNAME].is_empty()
        || !buckets[PHONE].is_empty();
    if !has_identifier {
        return RecordPlan::skipped(SkipReason::MissingIdentifier, rejects, pruned_values);
    }

    let present: Vec<usize> = (0..IMPORT_FIELDS.len()).filter(|i| !buckets[*i].is_empty()).collect();
    let type_name = match options.explicit_type {
        Some(name) => name.to_string(),
        None => type_for_fields(&present).unwrap_or_default(),
    };

    // Mixed-radix cartesian product, one bucket per field.  An absent field is
    // a single empty choice so it does not change the row count.
    let mut radix = [1usize; 8];
    let mut planned_rows: usize = 1;
    for (index, bucket) in buckets.iter().enumerate() {
        radix[index] = bucket.len().max(1);
        planned_rows = planned_rows.saturating_mul(radix[index]);
    }
    let keep = planned_rows.min(options.max_expansions.max(1));
    let mut rows = Vec::with_capacity(keep);
    for n in 0..keep {
        let mut cursor = n;
        let mut values = FrappeValues::default();
        for (index, bucket) in buckets.iter().enumerate() {
            let choice = cursor % radix[index];
            cursor /= radix[index];
            if let Some(value) = bucket.get(choice) {
                *values.slot_mut(index) = value.clone();
            }
        }
        rows.push(OrganizeRow { type_name: type_name.clone(), values });
    }

    RecordPlan {
        rows,
        skip: None,
        planned_rows,
        capped_rows: planned_rows.saturating_sub(keep),
        pruned_values,
        rejects,
    }
}

// ---------------------------------------------------------------- artifact

/// One finished `frappe_import` row, with its provenance.
///
/// Test-only: the command streams rows through [`StagedArtifact`] instead of
/// building the whole artifact in memory.
#[cfg(test)]
#[derive(Clone, Debug)]
pub struct ArtifactRow {
    pub source_record_id: i64,
    pub source_path: String,
    pub source_line: i64,
    pub type_name: String,
    pub values: FrappeValues,
}

/// Everything a non-streaming artifact file contains.
///
/// Test-only: the command streams through [`StagedArtifact`].
#[cfg(test)]
#[derive(Clone, Debug, Default)]
pub struct Artifact {
    pub rows: Vec<ArtifactRow>,
    /// `(source_record_id, reason)` pairs for records that produced no row.
    pub skipped: Vec<(i64, &'static str)>,
    pub summary: Vec<(String, String)>,
}

/// Where an output row came from in the vault.
#[derive(Clone, Copy, Debug)]
pub struct SourceRef<'a> {
    pub record_id: i64,
    pub path: &'a str,
    pub line: i64,
}

/// `frappe_import`, exactly as the Frappe importer expects it.
const SCHEMA_SQL: &str = "
CREATE TABLE frappe_import (
    row_id           INTEGER PRIMARY KEY,
    source_record_id INTEGER NOT NULL,
    source_path      TEXT    NOT NULL,
    source_line      INTEGER NOT NULL,
    entry_id         TEXT    NOT NULL DEFAULT '',
    naming_series    TEXT    NOT NULL DEFAULT '',
    type             TEXT    NOT NULL DEFAULT '',
    url_name         TEXT    NOT NULL DEFAULT '',
    domain_name      TEXT    NOT NULL DEFAULT '',
    email_address    TEXT    NOT NULL DEFAULT '',
    username         TEXT    NOT NULL DEFAULT '',
    phone            TEXT    NOT NULL DEFAULT '',
    password         TEXT    NOT NULL DEFAULT '',
    ipv4_or_ipv6     TEXT    NOT NULL DEFAULT '',
    unknown          TEXT    NOT NULL DEFAULT ''
);
CREATE TABLE import_skipped (
    skip_id          INTEGER PRIMARY KEY,
    source_record_id INTEGER NOT NULL,
    reason           TEXT    NOT NULL
);
CREATE TABLE organize_summary (
    key              TEXT PRIMARY KEY,
    value            TEXT NOT NULL
);
";

const INSERT_ROW_SQL: &str = "
INSERT INTO frappe_import
    (source_record_id, source_path, source_line, entry_id, naming_series, type,
     url_name, domain_name, email_address, username, phone, password,
     ipv4_or_ipv6, unknown)
VALUES (?1, ?2, ?3, '', '', ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
";

const INSERT_SKIP_SQL: &str =
    "INSERT INTO import_skipped (source_record_id, reason) VALUES (?1, ?2)";

const INSERT_SUMMARY_SQL: &str = "INSERT INTO organize_summary (key, value) VALUES (?1, ?2)";

const INDEX_SQL: &str =
    "CREATE INDEX idx_frappe_import_source ON frappe_import(source_record_id, source_path, source_line);";

/// Rows held in memory before a batched insert transaction.  Large corpora
/// stream through this buffer, so peak memory stays flat instead of growing
/// with the row count.
const WRITE_BATCH: usize = 10_000;

/// A rename that fails transiently (antivirus, indexer, SMB hiccup) is retried.
const RENAME_ATTEMPTS: usize = 8;
const RENAME_RETRY_DELAY: Duration = Duration::from_millis(150);

/// Staging path next to the target, so the final `rename` stays on one
/// filesystem (a cross-device rename would not be atomic).
fn staging_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "datavault-organize".to_string());
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    path.with_file_name(format!(".{}.{}.{}.tmp", name, std::process::id(), nanos))
}

/// The artifact holds plaintext passwords, so it is readable by its owner only.
#[cfg(unix)]
fn restrict_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

fn remove_quietly(path: &Path) {
    let _ = fs::remove_file(path);
    for suffix in ["-journal", "-wal", "-shm"] {
        let _ = fs::remove_file(PathBuf::from(format!("{}{}", path.display(), suffix)));
    }
}

fn transient_io(error: &std::io::Error) -> bool {
    matches!(error.raw_os_error(), Some(5) | Some(32))
        || error.kind() == std::io::ErrorKind::PermissionDenied
}

/// Remove staging files left behind by an interrupted run for this output.
///
/// Only siblings of the destination that match this command's staging pattern
/// are touched; one writer per `--output` path is assumed, exactly like an
/// export (a concurrent run would collide anyway).
fn sweep_stale_staging(path: &Path) {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return;
    };
    let parent = if parent.as_os_str().is_empty() { Path::new(".") } else { parent };
    let prefix = format!(".{}.", name.to_string_lossy());
    let Ok(entries) = fs::read_dir(parent) else { return };
    for entry in entries.flatten() {
        let file_name = entry.file_name().to_string_lossy().into_owned();
        if file_name.starts_with(&prefix) && file_name.ends_with(".tmp") {
            remove_quietly(&entry.path());
        }
    }
}

/// Move a finished staging file onto the destination, retrying transient
/// failures.  A destination locked by another program keeps the finished file
/// (nothing written is lost) and the error names it.
fn commit_staging(staging: &Path, dest: &Path) -> Result<()> {
    let mut last: Option<std::io::Error> = None;
    for attempt in 0..RENAME_ATTEMPTS {
        match fs::rename(staging, dest) {
            Ok(()) => return Ok(()),
            Err(error) => {
                if transient_io(&error) && attempt + 1 < RENAME_ATTEMPTS {
                    last = Some(error);
                    std::thread::sleep(RENAME_RETRY_DELAY);
                    continue;
                }
                let mut message = format!("cannot replace '{}': {}", dest.display(), error);
                if matches!(error.raw_os_error(), Some(5) | Some(32)) {
                    message.push_str(
                        " — access denied: the output is locked by another program; close it, \
                         or choose a different --output path (the completed artifact was kept at '",
                    );
                    message.push_str(&staging.display().to_string());
                    message.push_str("')");
                    // Keep the finished file rather than destroying the export.
                    return Err(io_err(&message));
                }
                return Err(error.into());
            }
        }
    }
    Err(match last {
        Some(error) => error.into(),
        None => io_err("cannot replace the output file"),
    })
}

struct PendingRow {
    source_record_id: i64,
    source_path: String,
    source_line: i64,
    type_name: String,
    values: FrappeValues,
}

/// A staging file that becomes the artifact only when it is finished.
///
/// Rows are buffered ([`WRITE_BATCH`]) and inserted in transactions, so a vault
/// of any size is organized with flat memory.  Dropping the writer without
/// [`finish`](StagedArtifact::finish) rolls back and deletes the staging file,
/// which is why a failed run cannot damage an existing artifact.
pub struct StagedArtifact {
    conn: Option<Connection>,
    staging: PathBuf,
    dest: PathBuf,
    rows: Vec<PendingRow>,
    skips: Vec<(i64, &'static str)>,
    finished: bool,
}

impl StagedArtifact {
    /// Create the staging database (schema only; no rows yet).
    pub fn create(dest: &Path) -> Result<StagedArtifact> {
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let staging = staging_path(dest);
        remove_quietly(&staging);
        let conn = Connection::open(&staging)?;
        // DELETE journal mode (not WAL) so the artifact is a single file with
        // no sidecars; FULL sync so the bytes are on disk before the rename.
        conn.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;")?;
        conn.execute_batch(SCHEMA_SQL)?;
        Ok(StagedArtifact {
            conn: Some(conn),
            staging,
            dest: dest.to_path_buf(),
            rows: Vec::with_capacity(WRITE_BATCH.min(1024)),
            skips: Vec::new(),
            finished: false,
        })
    }

    /// Append one `frappe_import` row.
    pub fn push_row(&mut self, source: SourceRef<'_>, row: &OrganizeRow) -> Result<()> {
        self.rows.push(PendingRow {
            source_record_id: source.record_id,
            source_path: source.path.to_string(),
            source_line: source.line,
            type_name: row.type_name.clone(),
            values: row.values.clone(),
        });
        if self.rows.len() >= WRITE_BATCH {
            self.flush_rows()?;
        }
        Ok(())
    }

    /// Record a record that produced no row.
    pub fn push_skip(&mut self, record_id: i64, reason: &'static str) -> Result<()> {
        self.skips.push((record_id, reason));
        if self.skips.len() >= WRITE_BATCH {
            self.flush_skips()?;
        }
        Ok(())
    }

    fn connection(&self) -> Result<&Connection> {
        match self.conn {
            Some(ref conn) => Ok(conn),
            None => Err(io_err("artifact staging file is already closed")),
        }
    }

    fn flush_rows(&mut self) -> Result<()> {
        if self.rows.is_empty() {
            return Ok(());
        }
        let conn = self.connection()?;
        let tx = conn.unchecked_transaction()?;
        {
            // `prepare_cached` reuses the parsed statement across batches.
            let mut insert = tx.prepare_cached(INSERT_ROW_SQL)?;
            for row in &self.rows {
                let v = &row.values;
                insert.execute(params![
                    row.source_record_id,
                    row.source_path,
                    row.source_line,
                    row.type_name,
                    v.url_name,
                    v.domain_name,
                    v.email_address,
                    v.username,
                    v.phone,
                    v.password,
                    v.ipv4_or_ipv6,
                    v.unknown,
                ])?;
            }
        }
        tx.commit()?;
        self.rows.clear();
        Ok(())
    }

    fn flush_skips(&mut self) -> Result<()> {
        if self.skips.is_empty() {
            return Ok(());
        }
        let conn = self.connection()?;
        let tx = conn.unchecked_transaction()?;
        {
            let mut insert = tx.prepare_cached(INSERT_SKIP_SQL)?;
            for (record_id, reason) in &self.skips {
                insert.execute(params![record_id, reason])?;
            }
        }
        tx.commit()?;
        self.skips.clear();
        Ok(())
    }

    /// Flush everything, write the summary and the index, then atomically
    /// replace the destination.  Returns the artifact's size in bytes.
    pub fn finish(mut self, summary: &[(String, String)]) -> Result<u64> {
        self.flush_rows()?;
        self.flush_skips()?;
        {
            let conn = self.connection()?;
            let tx = conn.unchecked_transaction()?;
            {
                let mut insert = tx.prepare_cached(INSERT_SUMMARY_SQL)?;
                for (key, value) in summary {
                    insert.execute(params![key, value])?;
                }
                // Built after the inserts: one index build beats N incremental ones.
                tx.execute_batch(INDEX_SQL)?;
            }
            tx.commit()?;
        }
        // Close before renaming: Windows cannot rename an open file, and the
        // rollback journal must be gone for the artifact to be a single file.
        if let Some(conn) = self.conn.take() {
            drop(conn);
        }
        restrict_permissions(&self.staging)?;
        // Flush the finished file before it becomes the visible output.
        fs::File::open(&self.staging)?.sync_all()?;
        commit_staging(&self.staging, &self.dest)?;
        self.finished = true;
        // Best effort: make the directory entry itself durable, drop staging
        // files from earlier interrupted runs, and report the final size.
        let parent = match self.dest.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        if let Ok(dir) = fs::File::open(&parent) {
            let _ = dir.sync_all();
        }
        sweep_stale_staging(&self.dest);
        Ok(fs::metadata(&self.dest).map(|m| m.len()).unwrap_or(0))
    }
}

impl Drop for StagedArtifact {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        // Rollback (dropping the connection) before removing the file.
        if let Some(conn) = self.conn.take() {
            drop(conn);
        }
        remove_quietly(&self.staging);
    }
}

/// Write a complete artifact, replacing `path` only once it is finished.
///
/// Thin wrapper over [`StagedArtifact`] for callers that already hold all rows;
/// the command streams record by record instead.  Test-only because the
/// command never needs the all-at-once form.
#[cfg(test)]
pub fn write_artifact(path: &Path, artifact: &Artifact) -> Result<u64> {
    let mut writer = StagedArtifact::create(path)?;
    for row in &artifact.rows {
        writer.push_row(
            SourceRef {
                record_id: row.source_record_id,
                path: &row.source_path,
                line: row.source_line,
            },
            &OrganizeRow { type_name: row.type_name.clone(), values: row.values.clone() },
        )?;
    }
    for (record_id, reason) in &artifact.skipped {
        writer.push_skip(*record_id, reason)?;
    }
    writer.finish(&artifact.summary)
}

// ------------------------------------------------------------------- run

/// Options for [`run_organize`]; mirrors the `datavault organize` flags.
#[derive(Clone, Debug)]
pub struct OrganizeOptions {
    pub output: PathBuf,
    pub type_name: Option<String>,
    pub classification: Option<String>,
    pub path: Option<String>,
    pub status: Option<String>,
    pub record_limit: usize,
    pub max_expansions: usize,
    pub extra_as_unknown: bool,
    pub dry_run: bool,
}

impl Default for OrganizeOptions {
    fn default() -> Self {
        OrganizeOptions {
            output: PathBuf::from("frappe_import.sqlite"),
            type_name: None,
            classification: None,
            path: None,
            status: None,
            record_limit: 1_000_000,
            max_expansions: DEFAULT_MAX_EXPANSIONS,
            extra_as_unknown: false,
            dry_run: false,
        }
    }
}

/// What one organizer run did.  Counts and reasons only -- no values.
#[derive(Clone, Debug, Default)]
pub struct Outcome {
    pub records_read: usize,
    pub records_organized: usize,
    pub records_skipped: usize,
    pub rows: usize,
    pub planned_rows: usize,
    pub capped_rows: usize,
    pub records_capped: usize,
    pub pruned_values: usize,
    pub record_limit_reached: bool,
    pub rejects: BTreeMap<&'static str, usize>,
    pub skip_reasons: BTreeMap<&'static str, usize>,
    pub dry_run: bool,
    pub bytes: u64,
}

fn summary_rows(outcome: &Outcome, options: &OrganizeOptions) -> Vec<(String, String)> {
    let mut summary: Vec<(String, String)> = vec![
        ("format".to_string(), "frappe_import/1".to_string()),
        ("dry_run".to_string(), u8::from(outcome.dry_run).to_string()),
        ("records_read".to_string(), outcome.records_read.to_string()),
        ("records_organized".to_string(), outcome.records_organized.to_string()),
        ("records_skipped".to_string(), outcome.records_skipped.to_string()),
        ("rows_written".to_string(), outcome.rows.to_string()),
        ("rows_planned".to_string(), outcome.planned_rows.to_string()),
        ("rows_capped".to_string(), outcome.capped_rows.to_string()),
        ("records_capped".to_string(), outcome.records_capped.to_string()),
        ("values_pruned".to_string(), outcome.pruned_values.to_string()),
        ("record_limit_reached".to_string(), u8::from(outcome.record_limit_reached).to_string()),
        ("max_expansions".to_string(), options.max_expansions.to_string()),
        ("type".to_string(), options.type_name.clone().unwrap_or_default()),
        ("extra_as_unknown".to_string(), u8::from(options.extra_as_unknown).to_string()),
    ];
    for reason in [
        SkipReason::MissingPassword,
        SkipReason::MissingIdentifier,
        SkipReason::PasswordNotStored,
    ] {
        let n = outcome.skip_reasons.get(reason.as_str()).copied().unwrap_or(0);
        summary.push((format!("skipped_{}", reason.as_str()), n.to_string()));
    }
    for reject in [
        ValueReject::TooLong,
        ValueReject::Unstorable,
        ValueReject::InvalidIp,
        ValueReject::Redacted,
    ] {
        let n = outcome.rejects.get(reject.as_str()).copied().unwrap_or(0);
        summary.push((format!("rejected_{}", reject.as_str()), n.to_string()));
    }
    summary
}

/// Organize the vault's recognized records into a Frappe import file.
///
/// Rows are streamed into the staging database as each record is planned, so
/// peak memory does not grow with the number of records or rows.  With
/// `dry_run` only the counts are computed and nothing is created.
pub fn run_organize(vault: &Vault, options: &OrganizeOptions) -> Result<Outcome> {
    if options.max_expansions == 0 {
        return Err(io_err("max_expansions must be at least 1"));
    }
    if let Some(ref forced) = options.type_name {
        if canonical_type(forced).is_none() {
            return Err(io_err("unknown combination type"));
        }
    }
    if !options.dry_run && same_file(&options.output, &vault.db_path()) {
        return Err(io_err("refusing to replace the vault database with the organizer output"));
    }

    let filters = Filters {
        category: None,
        path: options.path.clone(),
        classification: options.classification.clone(),
        status: options.status.clone(),
        duplicate: false,
        limit: options.record_limit.max(1),
        offset: 0,
        sort: "id".to_string(),
    };
    let records = search::query_records(&vault.conn, &vault.key, &filters)?;

    let plan_options = PlanOptions {
        explicit_type: options.type_name.as_deref(),
        max_expansions: options.max_expansions,
        extra_as_unknown: options.extra_as_unknown,
    };
    let mut outcome = Outcome {
        records_read: records.len(),
        record_limit_reached: records.len() >= options.record_limit.max(1),
        dry_run: options.dry_run,
        ..Outcome::default()
    };
    // Created before the first record so a failure anywhere (including a
    // read-only or missing output directory) aborts without touching an
    // existing artifact.
    let mut writer = if options.dry_run {
        None
    } else {
        Some(StagedArtifact::create(&options.output)?)
    };

    for record in &records {
        let plan = plan_record(&record.fields, &plan_options);
        outcome.pruned_values += plan.pruned_values;
        for (reason, n) in &plan.rejects {
            *outcome.rejects.entry(*reason).or_insert(0) += *n;
        }
        if let Some(reason) = plan.skip {
            outcome.records_skipped += 1;
            *outcome.skip_reasons.entry(reason.as_str()).or_insert(0) += 1;
            if let Some(ref mut writer) = writer {
                writer.push_skip(record.id, reason.as_str())?;
            }
            continue;
        }
        if plan.rows.is_empty() {
            // Unreachable for a record with a password and an identifier, but
            // never emit a row-free "organized" record.
            continue;
        }
        outcome.records_organized += 1;
        outcome.rows += plan.rows.len();
        outcome.planned_rows += plan.planned_rows;
        outcome.capped_rows += plan.capped_rows;
        if plan.capped_rows > 0 {
            outcome.records_capped += 1;
        }
        if let Some(ref mut writer) = writer {
            let source = SourceRef {
                record_id: record.id,
                path: &record.path,
                line: record.line_no,
            };
            for row in &plan.rows {
                writer.push_row(source, row)?;
            }
        }
    }

    if let Some(writer) = writer {
        let summary = summary_rows(&outcome, options);
        outcome.bytes = writer.finish(&summary)?;
    }
    Ok(outcome)
}

/// Whether two paths name the same file (both existing).
fn same_file(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

/// Print the run summary: counts and reasons only, never a value or a path.
pub fn print_summary(outcome: &Outcome) {
    println!(
        "organize: records_read={} organized={} skipped={} rows={} planned_rows={} capped_rows={} capped_records={}{}",
        outcome.records_read,
        outcome.records_organized,
        outcome.records_skipped,
        outcome.rows,
        outcome.planned_rows,
        outcome.capped_rows,
        outcome.records_capped,
        if outcome.dry_run { " (dry run: nothing written)" } else { "" }
    );
    if outcome.record_limit_reached {
        println!("record limit reached: only the first {} record(s) were organized", outcome.records_read);
    }
    if !outcome.skip_reasons.is_empty() {
        println!("skip reasons: {}", format_counts(&outcome.skip_reasons));
    }
    if outcome.skip_reasons.get(SkipReason::PasswordNotStored.as_str()).copied().unwrap_or(0) > 0 {
        println!(
            "hint: those records have no retained password (vault scanned with \
             --no-store-secrets, or legacy hash-only rows); rescan the files with \
             `scan --force` without --no-store-secrets to organize them"
        );
    }
    if outcome.pruned_values > 0 {
        println!(
            "pruned values: {} (not part of the forced --type)",
            outcome.pruned_values
        );
    }
    if !outcome.rejects.is_empty() {
        println!("rejected values: {}", format_counts(&outcome.rejects));
    }
}

fn format_counts(counts: &BTreeMap<&'static str, usize>) -> String {
    counts
        .iter()
        .map(|(reason, n)| format!("{}={}", reason, n))
        .collect::<Vec<_>>()
        .join(" ")
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(c, v)| (c.to_string(), v.to_string())).collect()
    }

    /// Every type name and field tuple in `datavault/datavault_config.py`
    /// (`TYPE_FIELDS`, app commit 2026-12), in file order.  The Rust table must
    /// match this exactly -- names, fields, and order.
    const FRAPPE_TYPE_FIELDS: [&str; 56] = [
        "USERNAME_PASSWORD=username,password",
        "EMAIL_PASSWORD=email_address,password",
        "PHONE_PASSWORD=phone,password",
        "URL_EMAIL_PASSWORD=url_name,email_address,password",
        "URL_USERNAME_PASSWORD=url_name,username,password",
        "URL_PHONE_PASSWORD=url_name,phone,password",
        "DOMAIN_EMAIL_PASSWORD=domain_name,email_address,password",
        "DOMAIN_USERNAME_PASSWORD=domain_name,username,password",
        "DOMAIN_PHONE_PASSWORD=domain_name,phone,password",
        "EMAIL_PASSWORD_IP=email_address,password,ipv4_or_ipv6",
        "USERNAME_PASSWORD_IP=username,password,ipv4_or_ipv6",
        "PHONE_PASSWORD_IP=phone,password,ipv4_or_ipv6",
        "URL_DOMAIN_EMAIL_PASSWORD=url_name,domain_name,email_address,password",
        "URL_DOMAIN_USERNAME_PASSWORD=url_name,domain_name,username,password",
        "URL_DOMAIN_PHONE_PASSWORD=url_name,domain_name,phone,password",
        "URL_EMAIL_PASSWORD_IP=url_name,email_address,password,ipv4_or_ipv6",
        "URL_USERNAME_PASSWORD_IP=url_name,username,password,ipv4_or_ipv6",
        "URL_PHONE_PASSWORD_IP=url_name,phone,password,ipv4_or_ipv6",
        "DOMAIN_EMAIL_PASSWORD_IP=domain_name,email_address,password,ipv4_or_ipv6",
        "DOMAIN_USERNAME_PASSWORD_IP=domain_name,username,password,ipv4_or_ipv6",
        "DOMAIN_PHONE_PASSWORD_IP=domain_name,phone,password,ipv4_or_ipv6",
        "URL_DOMAIN_EMAIL_PASSWORD_IP=url_name,domain_name,email_address,password,ipv4_or_ipv6",
        "URL_DOMAIN_USERNAME_PASSWORD_IP=url_name,domain_name,username,password,ipv4_or_ipv6",
        "URL_DOMAIN_PHONE_PASSWORD_IP=url_name,domain_name,phone,password,ipv4_or_ipv6",
        "EMAIL_USERNAME_PASSWORD=email_address,username,password",
        "EMAIL_USERNAME_PASSWORD_IP=email_address,username,password,ipv4_or_ipv6",
        "URL_EMAIL_USERNAME_PASSWORD=url_name,email_address,username,password",
        "URL_EMAIL_USERNAME_PASSWORD_IP=url_name,email_address,username,password,ipv4_or_ipv6",
        "DOMAIN_EMAIL_USERNAME_PASSWORD=domain_name,email_address,username,password",
        "DOMAIN_EMAIL_USERNAME_PASSWORD_IP=domain_name,email_address,username,password,ipv4_or_ipv6",
        "URL_DOMAIN_EMAIL_USERNAME_PASSWORD=url_name,domain_name,email_address,username,password",
        "URL_DOMAIN_EMAIL_USERNAME_PASSWORD_IP=url_name,domain_name,email_address,username,password,ipv4_or_ipv6",
        "EMAIL_PHONE_PASSWORD=email_address,phone,password",
        "EMAIL_PHONE_PASSWORD_IP=email_address,phone,password,ipv4_or_ipv6",
        "URL_EMAIL_PHONE_PASSWORD=url_name,email_address,phone,password",
        "URL_EMAIL_PHONE_PASSWORD_IP=url_name,email_address,phone,password,ipv4_or_ipv6",
        "DOMAIN_EMAIL_PHONE_PASSWORD=domain_name,email_address,phone,password",
        "DOMAIN_EMAIL_PHONE_PASSWORD_IP=domain_name,email_address,phone,password,ipv4_or_ipv6",
        "URL_DOMAIN_EMAIL_PHONE_PASSWORD=url_name,domain_name,email_address,phone,password",
        "URL_DOMAIN_EMAIL_PHONE_PASSWORD_IP=url_name,domain_name,email_address,phone,password,ipv4_or_ipv6",
        "USERNAME_PHONE_PASSWORD=username,phone,password",
        "USERNAME_PHONE_PASSWORD_IP=username,phone,password,ipv4_or_ipv6",
        "URL_USERNAME_PHONE_PASSWORD=url_name,username,phone,password",
        "URL_USERNAME_PHONE_PASSWORD_IP=url_name,username,phone,password,ipv4_or_ipv6",
        "DOMAIN_USERNAME_PHONE_PASSWORD=domain_name,username,phone,password",
        "DOMAIN_USERNAME_PHONE_PASSWORD_IP=domain_name,username,phone,password,ipv4_or_ipv6",
        "URL_DOMAIN_USERNAME_PHONE_PASSWORD=url_name,domain_name,username,phone,password",
        "URL_DOMAIN_USERNAME_PHONE_PASSWORD_IP=url_name,domain_name,username,phone,password,ipv4_or_ipv6",
        "EMAIL_USERNAME_PHONE_PASSWORD=email_address,username,phone,password",
        "EMAIL_USERNAME_PHONE_PASSWORD_IP=email_address,username,phone,password,ipv4_or_ipv6",
        "URL_EMAIL_USERNAME_PHONE_PASSWORD=url_name,email_address,username,phone,password",
        "URL_EMAIL_USERNAME_PHONE_PASSWORD_IP=url_name,email_address,username,phone,password,ipv4_or_ipv6",
        "DOMAIN_EMAIL_USERNAME_PHONE_PASSWORD=domain_name,email_address,username,phone,password",
        "DOMAIN_EMAIL_USERNAME_PHONE_PASSWORD_IP=domain_name,email_address,username,phone,password,ipv4_or_ipv6",
        "URL_DOMAIN_EMAIL_USERNAME_PHONE_PASSWORD=url_name,domain_name,email_address,username,phone,password",
        "URL_DOMAIN_EMAIL_USERNAME_PHONE_PASSWORD_IP=url_name,domain_name,email_address,username,phone,password,ipv4_or_ipv6",
    ];

    #[test]
    fn type_table_matches_frappe_config() {
        let table = type_table();
        assert_eq!(table.len(), FRAPPE_TYPE_FIELDS.len(), "type count must match Frappe");
        for (index, expected) in FRAPPE_TYPE_FIELDS.iter().enumerate() {
            let (name, fields) = expected.split_once('=').unwrap();
            assert_eq!(table[index].name, name, "type name/order mismatch at {index}");
            assert_eq!(
                table[index].fields.join(","),
                fields,
                "field tuple mismatch for {name}"
            );
        }
    }

    #[test]
    fn type_table_invariants() {
        let table = type_table();
        assert_eq!(table.len(), 56);
        let mut names: Vec<&str> = table.iter().map(|t| t.name.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 56, "type names must be unique");
        for t in &table {
            assert!(t.fields.contains(&"password"), "{} must require a password", t.name);
            let identities = t
                .fields
                .iter()
                .filter(|f| ["email_address", "username", "phone"].contains(f))
                .count();
            assert!(identities >= 1, "{} must require a login identifier", t.name);
            assert!(!t.fields.contains(&"unknown"), "unknown is not part of any type");
        }
        assert_eq!(canonical_type("email_password").as_deref(), Some("EMAIL_PASSWORD"));
        assert!(canonical_type("NOT_A_TYPE").is_none());
    }

    #[test]
    fn normalize_matches_frappe_rules() {
        // Non-password values are trimmed; passwords keep whitespace.
        assert_eq!(normalize_value(EMAIL_ADDRESS, "  a@b.example  ").unwrap(), "a@b.example");
        assert_eq!(normalize_value(PASSWORD, "  spaced pass  ").unwrap(), "  spaced pass  ");
        // Blank values are absent, even for a password.
        assert_eq!(normalize_value(PASSWORD, "   ").unwrap(), "");
        // NUL and over-long values are rejected without echoing the value.
        assert_eq!(normalize_value(USERNAME, "a\0b"), Err(ValueReject::Unstorable));
        let long = "x".repeat(141);
        assert_eq!(normalize_value(USERNAME, &long), Err(ValueReject::TooLong));
        assert!(normalize_value(USERNAME, &"x".repeat(140)).is_ok());
        // Frappe counts characters, not bytes: 140 multibyte characters fit.
        let wide = "é".repeat(140);
        assert_eq!(wide.len(), 280);
        assert!(normalize_value(USERNAME, &wide).is_ok());
        assert_eq!(normalize_value(USERNAME, &"é".repeat(141)), Err(ValueReject::TooLong));
        // IPs must parse.
        assert_eq!(normalize_value(IPV4_OR_IPV6, "10.0.0.1").unwrap(), "10.0.0.1");
        assert_eq!(normalize_value(IPV4_OR_IPV6, "::1").unwrap(), "::1");
        assert_eq!(normalize_value(IPV4_OR_IPV6, "10.0.0.256"), Err(ValueReject::InvalidIp));
    }

    #[test]
    fn plan_explodes_multi_value_fields_without_joining() {
        let record = fields(&[
            ("domain", "example.com"),
            ("email", "alice@example.com"),
            ("email", "bob@example.com"),
            ("password", "s3cret"),
        ]);
        let plan = plan_record(&record, &PlanOptions::default());
        assert_eq!(plan.skip, None);
        assert_eq!(plan.rows.len(), 2, "two emails must produce two rows");
        assert_eq!(plan.planned_rows, 2);
        assert_eq!(plan.capped_rows, 0);
        for row in &plan.rows {
            assert_eq!(row.type_name, "DOMAIN_EMAIL_PASSWORD");
            assert_eq!(row.values.password, "s3cret");
            assert_eq!(row.values.domain_name, "example.com");
            assert!(!row.values.cells().iter().any(|cell| cell.contains(" | ")));
        }
        let mut emails: Vec<&str> =
            plan.rows.iter().map(|r| r.values.email_address.as_str()).collect();
        emails.sort_unstable();
        assert_eq!(emails, ["alice@example.com", "bob@example.com"]);
    }

    #[test]
    fn plan_dedupes_with_frappe_case_rules() {
        let record = fields(&[
            ("email", "Alice@Example.com"),
            ("email", "alice@example.com"),
            ("password", "s3cret"),
            ("password", "other"),
        ]);
        let plan = plan_record(&record, &PlanOptions::default());
        assert_eq!(plan.rows.len(), 2, "passwords stay case-sensitive and distinct");
        // Emails differing only in case are one value (Frappe lowercases them for
        // lookup); the first spelling seen is what gets written.
        for row in &plan.rows {
            assert_eq!(row.values.email_address, "Alice@Example.com");
        }
        let mut passwords: Vec<&str> =
            plan.rows.iter().map(|r| r.values.password.as_str()).collect();
        passwords.sort_unstable();
        assert_eq!(passwords, ["other", "s3cret"]);
    }

    #[test]
    fn plan_enforces_password_and_identifier() {
        let no_password = fields(&[("domain", "example.org"), ("email", "a@example.org")]);
        let plan = plan_record(&no_password, &PlanOptions::default());
        assert_eq!(plan.skip, Some(SkipReason::MissingPassword));
        assert!(plan.rows.is_empty());

        let no_identifier = fields(&[("domain", "example.org"), ("password", "s3cret")]);
        let plan = plan_record(&no_identifier, &PlanOptions::default());
        assert_eq!(plan.skip, Some(SkipReason::MissingIdentifier));

        // A blank password is no password at all.
        let blank = fields(&[("email", "a@example.org"), ("password", "   ")]);
        assert_eq!(
            plan_record(&blank, &PlanOptions::default()).skip,
            Some(SkipReason::MissingPassword)
        );
    }

    #[test]
    fn plan_caps_expansions_and_reports_the_remainder() {
        let record = fields(&[
            ("email", "a@example.com"),
            ("email", "b@example.com"),
            ("email", "c@example.com"),
            ("username", "u1"),
            ("username", "u2"),
            ("password", "s3cret"),
            ("ipv4", "10.0.0.1"),
            ("ipv6", "::1"),
        ]);
        let options = PlanOptions { max_expansions: 4, ..PlanOptions::default() };
        let plan = plan_record(&record, &options);
        assert_eq!(plan.planned_rows, 3 * 2 * 1 * 2);
        assert_eq!(plan.rows.len(), 4);
        assert_eq!(plan.capped_rows, 12 - 4);
        assert_eq!(plan.rows[0].type_name, "EMAIL_USERNAME_PASSWORD_IP");
    }

    #[test]
    fn plan_derives_type_or_leaves_it_unknown() {
        // Identity + context combination that only exists in the generated set.
        let generated = fields(&[
            ("url", "https://example.com/login"),
            ("email", "a@example.com"),
            ("username", "alice"),
            ("password", "s3cret"),
        ]);
        assert_eq!(
            plan_record(&generated, &PlanOptions::default()).rows[0].type_name,
            "URL_EMAIL_USERNAME_PASSWORD"
        );

        // `unknown` never contributes to the type.
        let with_unknown = fields(&[
            ("unknown", "something"),
            ("email", "a@example.com"),
            ("password", "s3cret"),
        ]);
        assert_eq!(
            plan_record(&with_unknown, &PlanOptions::default()).rows[0].type_name,
            "EMAIL_PASSWORD"
        );

        // A forced type wins over derivation.
        let forced = PlanOptions { explicit_type: Some("EMAIL_PASSWORD"), ..PlanOptions::default() };
        let plan = plan_record(&with_unknown, &forced);
        assert_eq!(plan.rows[0].type_name, "EMAIL_PASSWORD");
        // `unknown` is optional for every type, so it survives the forced type.
        assert_eq!(plan.rows[0].values.unknown, "something");
        assert_eq!(plan.pruned_values, 0);
    }

    #[test]
    fn forced_type_prunes_fields_it_does_not_allow() {
        let record = fields(&[
            ("domain", "example.com"),
            ("email", "alice@example.com"),
            ("username", "alice"),
            ("password", "s3cret"),
            ("ipv4", "10.0.0.1"),
        ]);
        let options =
            PlanOptions { explicit_type: Some("EMAIL_PASSWORD"), ..PlanOptions::default() };
        let plan = plan_record(&record, &options);
        assert_eq!(plan.skip, None);
        assert_eq!(plan.rows.len(), 1);
        let values = &plan.rows[0].values;
        assert_eq!(values.email_address, "alice@example.com");
        assert_eq!(values.password, "s3cret");
        assert!(values.domain_name.is_empty(), "domain is not part of EMAIL_PASSWORD");
        assert!(values.username.is_empty(), "username is not part of EMAIL_PASSWORD");
        assert!(values.ipv4_or_ipv6.is_empty(), "IP is not part of EMAIL_PASSWORD");
        assert_eq!(plan.pruned_values, 3, "every dropped value is reported");

        // Pruning can invalidate the record: no identifier survives.
        let options =
            PlanOptions { explicit_type: Some("EMAIL_PASSWORD"), ..PlanOptions::default() };
        let username_only = fields(&[
            ("username", "alice"),
            ("password", "s3cret"),
        ]);
        let plan = plan_record(&username_only, &options);
        assert_eq!(plan.skip, Some(SkipReason::MissingIdentifier));
        assert_eq!(plan.pruned_values, 1);
    }

    #[test]
    fn extra_categories_are_unknown_only_on_request() {
        let record = fields(&[
            ("email", "a@example.com"),
            ("password", "s3cret"),
            ("token", "abcdef123456"),
            ("port", "8080"),
        ]);
        let plain = plan_record(&record, &PlanOptions::default());
        assert!(plain.rows[0].values.unknown.is_empty());
        assert_eq!(plain.rows.len(), 1);

        let options = PlanOptions { extra_as_unknown: true, ..PlanOptions::default() };
        let extra = plan_record(&record, &options);
        assert_eq!(extra.rows.len(), 2, "each extra value explodes into its own row");
        let unknowns: Vec<&str> =
            extra.rows.iter().map(|r| r.values.unknown.as_str()).collect();
        assert!(unknowns.contains(&"abcdef123456"));
        assert!(unknowns.contains(&"8080"));
    }

    /// A valid sample value for each Frappe field.
    fn sample_value(field: &str) -> &'static str {
        match field {
            "url_name" => "https://example.test/login",
            "domain_name" => "example.test",
            "email_address" => "user@example.test",
            "username" => "user",
            "phone" => "+31201234567",
            "password" => "pw-for-type",
            "ipv4_or_ipv6" => "192.0.2.7",
            _ => "unused",
        }
    }

    /// The vault's category name that maps to a Frappe field.
    fn category_for(field: &str) -> &'static str {
        match field {
            "url_name" => "url",
            "domain_name" => "domain",
            "email_address" => "email",
            "username" => "username",
            "phone" => "phone",
            "password" => "password",
            "ipv4_or_ipv6" => "ipv4",
            _ => "unknown",
        }
    }

    fn field_index(field: &str) -> usize {
        IMPORT_FIELDS.iter().position(|name| *name == field).unwrap()
    }

    fn cell<'a>(row: &'a OrganizeRow, field: &str) -> &'a str {
        row.values.cells()[field_index(field)]
    }

    /// Every one of the 56 Frappe types is reachable in both directions:
    /// deriving from exactly its fields yields its name, and forcing it on a
    /// record with every field populated keeps precisely its fields.
    #[test]
    fn every_frappe_type_derives_and_prunes() {
        let table = type_table();
        assert_eq!(table.len(), 56);
        let all_fields = [
            "url_name",
            "domain_name",
            "email_address",
            "username",
            "phone",
            "password",
            "ipv4_or_ipv6",
        ];
        for def in &table {
            // Derive: a record with exactly this type's fields.
            let record: Vec<(String, String)> = def
                .fields
                .iter()
                .map(|field| (category_for(field).to_string(), sample_value(field).to_string()))
                .collect();
            let plan = plan_record(&record, &PlanOptions::default());
            assert_eq!(plan.skip, None, "{} must be plannable", def.name);
            assert_eq!(plan.rows.len(), 1, "{} must yield one row", def.name);
            assert_eq!(plan.rows[0].type_name, def.name);
            for field in &all_fields {
                let expected = if def.fields.contains(field) { sample_value(field) } else { "" };
                assert_eq!(cell(&plan.rows[0], field), expected, "{} / {field}", def.name);
            }
            let present: Vec<usize> =
                def.fields.iter().map(|field| field_index(field)).collect();
            assert_eq!(
                type_for_fields(&present).as_deref(),
                Some(def.name.as_str()),
                "derivation must find {}",
                def.name
            );

            // Force: a record with every field, pruned down to this type.
            let full: Vec<(String, String)> = all_fields
                .iter()
                .map(|field| (category_for(field).to_string(), sample_value(field).to_string()))
                .collect();
            let forced = PlanOptions { explicit_type: Some(&def.name), ..PlanOptions::default() };
            let plan = plan_record(&full, &forced);
            assert_eq!(plan.skip, None, "{} must stay importable", def.name);
            assert_eq!(plan.rows.len(), 1);
            assert_eq!(plan.rows[0].type_name, def.name);
            for field in &all_fields {
                let expected = if def.fields.contains(field) { sample_value(field) } else { "" };
                assert_eq!(cell(&plan.rows[0], field), expected, "forced {} / {field}", def.name);
            }
            assert_eq!(
                plan.pruned_values,
                all_fields.len() - def.fields.len(),
                "{} must report every pruned value",
                def.name
            );
        }
    }

    /// A value the vault did not retain is never imported: a withheld password
    /// makes the record a skip, withheld non-password values are dropped.
    #[test]
    fn redacted_values_are_never_imported() {
        let withheld_password = fields(&[
            ("domain", "example.com"),
            ("email", "alice@example.com"),
            ("password", REDACTED),
        ]);
        let plan = plan_record(&withheld_password, &PlanOptions::default());
        assert_eq!(plan.skip, Some(SkipReason::PasswordNotStored));
        assert!(plan.rows.is_empty());
        assert_eq!(plan.rejects.get(ValueReject::Redacted.as_str()).copied(), None);
        assert_eq!(SkipReason::PasswordNotStored.as_str(), "password_not_stored");

        // A withheld identifier is dropped; the record is still importable if
        // another identifier survives.
        let withheld_username = fields(&[
            ("email", "alice@example.com"),
            ("username", REDACTED),
            ("password", "s3cret"),
        ]);
        let plan = plan_record(&withheld_username, &PlanOptions::default());
        assert_eq!(plan.skip, None);
        assert_eq!(plan.rows[0].values.username, "");
        assert_eq!(plan.rows[0].values.email_address, "alice@example.com");
        assert_eq!(plan.rejects.get(ValueReject::Redacted.as_str()).copied(), Some(1));

        // A withheld identifier that was the only one leaves nothing to log in with.
        let only_redacted = fields(&[
            ("username", REDACTED),
            ("password", "s3cret"),
        ]);
        let plan = plan_record(&only_redacted, &PlanOptions::default());
        assert_eq!(plan.skip, Some(SkipReason::MissingIdentifier));
    }

    /// The organizer explodes values; it never joins them.  A source value that
    /// itself contains " | " is preserved verbatim and does not turn a row into
    /// a joined cell.
    #[test]
    fn cells_hold_one_source_value_even_when_it_contains_the_joiner() {
        let record = fields(&[
            ("email", "alice@example.com"),
            ("email", "bob@example.com"),
            ("password", "aa | bb"),
        ]);
        let plan = plan_record(&record, &PlanOptions::default());
        assert_eq!(plan.rows.len(), 2);
        for row in &plan.rows {
            assert_eq!(row.values.password, "aa | bb");
            assert!(
                ["alice@example.com", "bob@example.com"].contains(&row.values.email_address.as_str()),
                "each cell holds exactly one email, never a joined list"
            );
        }
    }

    /// Rows are written in batches: crossing the batch boundary loses nothing
    /// and keeps `row_id` contiguous.
    #[test]
    fn batched_writes_keep_every_row() {
        let dir = std::env::temp_dir().join(format!(
            "datavault-organize-batch-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("batched.sqlite");
        let total = WRITE_BATCH + 5;
        let mut writer = StagedArtifact::create(&target).expect("create staging");
        let row = OrganizeRow {
            type_name: "EMAIL_PASSWORD".to_string(),
            values: FrappeValues {
                email_address: "batch@example.com".to_string(),
                password: "batch-pw".to_string(),
                ..FrappeValues::default()
            },
        };
        for i in 0..total {
            writer
                .push_row(
                    SourceRef { record_id: i as i64 + 1, path: "corpus.log", line: i as i64 + 1 },
                    &row,
                )
                .expect("push row");
        }
        writer
            .push_skip(9_999, SkipReason::MissingPassword.as_str())
            .expect("push skip");
        let mut summary = Vec::new();
        summary.push(("rows_written".to_string(), total.to_string()));
        let bytes = writer.finish(&summary).expect("finish");
        assert!(bytes > 0);

        let conn = Connection::open(&target).unwrap();
        let rows: i64 =
            conn.query_row("SELECT COUNT(*) FROM frappe_import", [], |r| r.get(0)).unwrap();
        let max_id: i64 =
            conn.query_row("SELECT MAX(row_id) FROM frappe_import", [], |r| r.get(0)).unwrap();
        let skips: i64 =
            conn.query_row("SELECT COUNT(*) FROM import_skipped", [], |r| r.get(0)).unwrap();
        assert_eq!(rows, total as i64, "every buffered row must reach the file");
        assert_eq!(max_id, total as i64, "row ids must be contiguous from 1");
        assert_eq!(skips, 1);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A staging file left behind by an interrupted run is cleaned up by the
    /// next successful run for the same output.
    #[test]
    fn stale_staging_files_are_swept() {
        let dir = std::env::temp_dir().join(format!(
            "datavault-organize-sweep-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("out.sqlite");
        let stale = dir.join(".out.sqlite.99999.1234567890.tmp");
        fs::write(&stale, b"crashed run").unwrap();
        let unrelated = dir.join("keep-me.txt");
        fs::write(&unrelated, b"user file").unwrap();

        let mut artifact = Artifact::default();
        artifact.summary.push(("rows_written".to_string(), "0".to_string()));
        write_artifact(&target, &artifact).expect("write");
        assert!(!stale.exists(), "a crashed run's staging file must be swept");
        assert!(unrelated.exists(), "sweeping must not touch unrelated files");
        assert!(target.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn artifacts_replace_only_after_success() {
        let dir = std::env::temp_dir().join(format!(
            "datavault-organize-unit-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("out.sqlite");

        // A first successful run creates the documented schema.
        let mut first = Artifact::default();
        first.summary.push(("rows_written".to_string(), "0".to_string()));
        write_artifact(&target, &first).expect("first write");
        let columns = |path: &Path| -> Vec<String> {
            let conn = Connection::open(path).unwrap();
            let mut statement =
                conn.prepare("SELECT name FROM pragma_table_info('frappe_import') ORDER BY cid")
                    .unwrap();
            let names: Vec<String> = statement
                .query_map([], |r| r.get::<_, String>(0))
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            names
        };
        assert_eq!(
            columns(&target),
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
        let index_count = |path: &Path| -> i64 {
            Connection::open(path)
                .unwrap()
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master
                     WHERE type='index' AND name='idx_frappe_import_source'",
                    [],
                    |r| r.get(0),
                )
                .unwrap()
        };
        assert_eq!(index_count(&target), 1);
        assert_eq!(
            summary_value(&target, "rows_written"),
            "0",
            "the first artifact must be readable"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "the artifact must not be group/world readable");
        }

        // A later run that fails must leave the current artifact untouched.
        let mut second = Artifact::default();
        second.summary.push(("rows_written".to_string(), "999".to_string()));
        let staging_is_blocked = {
            // A read-only directory rejects the staging file, so the write
            // fails before anything can replace the target.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let read_only = fs::Permissions::from_mode(0o500);
                if fs::set_permissions(&dir, read_only).is_ok() {
                    let failed = write_artifact(&target, &second).is_err();
                    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
                    failed
                } else {
                    false
                }
            }
            #[cfg(not(unix))]
            {
                false
            }
        };
        if staging_is_blocked {
            assert_eq!(
                summary_value(&target, "rows_written"),
                "0",
                "a failed run must leave the previous artifact intact"
            );
            let leftovers: Vec<PathBuf> = fs::read_dir(&dir)
                .unwrap()
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.path())
                .filter(|path| {
                    path.file_name()
                        .map(|name| name.to_string_lossy().starts_with(".out.sqlite."))
                        .unwrap_or(false)
                })
                .collect();
            assert!(leftovers.is_empty(), "no staging file may survive a failure");
        }

        // The same run against a writable directory replaces the artifact
        // completely (no merge, no leftover staging file).
        write_artifact(&target, &second).expect("replacement write");
        assert_eq!(summary_value(&target, "rows_written"), "999");
        assert_eq!(index_count(&target), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    fn summary_value(path: &Path, key: &str) -> String {
        Connection::open(path)
            .unwrap()
            .query_row("SELECT value FROM organize_summary WHERE key = ?1", [key], |r| r.get(0))
            .unwrap()
    }
}
