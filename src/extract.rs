//! Structured extraction: turn semi-structured credential lines into the
//! standardized, auditable record schema.
//!
//! `datavault extract` is deliberately independent of the vault: it reads the
//! input paths directly, one line per record, and never writes anything but
//! the JSONL artifact.  The pipeline is the one in the specification:
//!
//! 1. record boundary (one line, CR/LF tolerant, length-capped);
//! 2. structure identification (labelled fields first, then delimiter
//!    selection by structural validity);
//! 3. URL identification and decomposition (scheme, host, port, path, query,
//!    fragment) with the registrable domain taken from the Public Suffix List;
//! 4. identifier classification (email, phone, username) with the
//!    "exactly one primary identifier" rule enforced;
//! 5. password boundary detection that preserves embedded delimiters;
//! 6. validation, duplicate analysis, status assignment, JSONL output and a
//!    read-back integrity check.
//!
//! Two invariants drive every decision here: **values are never invented** (a
//! missing field stays `null`, a domain that cannot be determined stays `null`)
//! and **ambiguous data is preserved and flagged**, never guessed away.  The
//! original line travels with every record in `raw_record`, so nothing that was
//! read is lost even when the record is `NEEDS_REVIEW` or `UNCLASSIFIED`.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use crate::util::{io_err, Result};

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
    pub output: PathBuf,
    pub record_limit: usize,
    pub valid_only: bool,
    pub duplicate_scan: bool,
    pub max_line_bytes: usize,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        ExtractOptions {
            output: PathBuf::from("records.jsonl"),
            record_limit: 1_000_000,
            valid_only: false,
            duplicate_scan: true,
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
    pub by_type: BTreeMap<&'static str, usize>,
    pub by_status: BTreeMap<&'static str, usize>,
    pub notes: BTreeMap<&'static str, usize>,
}

// --------------------------------------------------------- public suffix

/// The vendored Public Suffix List snapshot (A-labels only).
const PSL_TEXT: &str = include_str!("../data/public_suffix_list.dat");

/// A parsed Public Suffix List: sorted rules, upstream syntax (`!exception`,
/// `*.wildcard`, plain rule).
pub struct Psl {
    rules: Vec<&'static str>,
    pub version: String,
    pub rule_count: usize,
}

impl Psl {
    /// Parse the list.  Comment lines carry the provenance recorded at build
    /// time (`tools/build_psl.py`).
    pub fn load(text: &'static str) -> Psl {
        let mut rules = Vec::with_capacity(11_000);
        let mut version = String::new();
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("// Upstream commit: ") {
                version.push_str(rest.trim());
                continue;
            }
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            rules.push(line);
        }
        rules.sort_unstable();
        Psl { rule_count: rules.len(), rules, version }
    }

    /// Number of labels in the public suffix of `host` (already A-labelled,
    /// lowercased).
    ///
    /// This is the algorithm from the list's own specification: an exception
    /// rule wins outright, otherwise the longest matching rule (plain or
    /// wildcard) prevails, and a host that matches nothing has a one-label
    /// public suffix (the `*` default rule).
    pub fn suffix_labels(&self, host: &str) -> usize {
        let labels: Vec<&str> = host.split('.').filter(|label| !label.is_empty()).collect();
        let n = labels.len();
        if n == 0 {
            return 0;
        }
        // 1. Exception rules.
        for start in 0..n {
            let candidate = labels[start..].join(".");
            if self.has(&format!("!{}", candidate)) {
                // The public suffix is the rule minus its leftmost label.
                return (n - start).saturating_sub(1).max(1);
            }
        }
        // 2. Longest plain or wildcard rule; wildcards need one extra label.
        for len in (1..=n).rev() {
            let candidate = labels[n - len..].join(".");
            if self.has(&candidate) {
                return len;
            }
            if len >= 2 {
                let parent = labels[n - len + 1..].join(".");
                if self.has(&format!("*.{}", parent)) {
                    return len;
                }
            }
        }
        // 3. The implicit `*` rule.
        1
    }

    fn has(&self, rule: &str) -> bool {
        self.rules.binary_search(&rule).is_ok()
    }

    /// Whether this label is a public suffix at all (a real top-level domain,
    /// or a private-registry suffix such as `github.io`).
    pub fn is_suffix(&self, label: &str) -> bool {
        self.has(&label.to_ascii_lowercase())
    }
}

/// The vendored list, parsed once per run.
pub fn public_suffix_list() -> Psl {
    Psl::load(PSL_TEXT)
}

// ------------------------------------------------------------ punycode

/// RFC 3492 punycode encoding of one label (no IDNA mapping: the caller
/// lowercases first, as `datavault` documents).
pub fn punycode_encode(label: &str) -> Option<String> {
    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    const INITIAL_BIAS: u32 = 72;
    const INITIAL_N: u32 = 0x80;

    fn adapt(mut delta: u32, points: u32, first: bool) -> u32 {
        delta = if first { delta / DAMP } else { delta / 2 };
        delta += delta / points;
        let mut k = 0;
        while delta > ((BASE - TMIN) * TMAX) / 2 {
            delta /= BASE - TMIN;
            k += BASE;
        }
        k + (((BASE - TMIN + 1) * delta) / (delta + SKEW))
    }

    fn digit(value: u32) -> char {
        if value < 26 {
            char::from(b'a' + value as u8)
        } else {
            char::from(b'0' + (value - 26) as u8)
        }
    }

    let points: Vec<u32> = label.chars().map(u32::from).collect();
    if points.is_empty() {
        return None;
    }
    let mut output: String = points.iter().filter(|p| **p < 0x80).map(|p| *p as u8 as char).collect();
    let basic = output.len() as u32;
    let mut handled = basic;
    if basic > 0 {
        output.push('-');
    }
    let mut n = INITIAL_N;
    let mut delta: u32 = 0;
    let mut bias = INITIAL_BIAS;
    let total = points.len() as u32;
    while handled < total {
        let next = points.iter().filter(|p| **p >= n).min().copied()?;
        delta = delta.checked_add((next - n).checked_mul(handled + 1)?)?;
        n = next;
        for point in &points {
            if *point < n {
                delta = delta.checked_add(1)?;
            } else if *point == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias {
                        TMIN
                    } else if k >= bias + TMAX {
                        TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    output.push(digit(t + (q - t) % (BASE - t)));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                output.push(digit(q));
                bias = adapt(delta, handled + 1, handled == basic);
                delta = 0;
                handled += 1;
            }
        }
        delta = delta.checked_add(1)?;
        n = n.checked_add(1)?;
    }
    Some(output)
}

/// A host in A-label form: lowercase, every non-ASCII label punycode-encoded.
pub fn to_ascii_host(host: &str) -> Option<String> {
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    let mut labels = Vec::new();
    for label in trimmed.split('.') {
        if label.is_empty() {
            return None;
        }
        if label.is_ascii() {
            labels.push(label.to_ascii_lowercase());
        } else {
            let lowered: String = label.chars().flat_map(|c| c.to_lowercase()).collect();
            let encoded = punycode_encode(&lowered)?;
            labels.push(format!("xn--{}", encoded));
        }
    }
    Some(labels.join("."))
}

// ------------------------------------------------------------------ url

/// What a token is, as far as the engine can tell from its shape alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    Url,
    Email,
    Phone,
    Username,
    Other,
}

/// Whether an A-label host is well formed: dot-separated LDH labels, no empty
/// label, bounded lengths.  Underscores are tolerated outside the last two
/// labels (service records such as `_dmarc.example.com` are real hostnames),
/// but never in the registrable part.
pub fn valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.iter().any(|label| label.is_empty()) {
        return false;
    }
    let last_two = labels.len().saturating_sub(2);
    for (index, label) in labels.iter().enumerate() {
        if label.len() > 63 {
            return false;
        }
        let allow_underscore = index < last_two;
        let mut chars = label.chars();
        if !chars.next().map(|c| c.is_ascii_alphanumeric() || (allow_underscore && c == '_')).unwrap_or(false) {
            return false;
        }
        if !chars.all(|c| c.is_ascii_alphanumeric() || c == '-' || (allow_underscore && c == '_')) {
            return false;
        }
        if label.ends_with('-') {
            return false;
        }
    }
    true
}

/// A decomposed URL.  `original` is byte-for-byte what the record contained.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UrlParts {
    pub original: String,
    pub normalized: String,
    pub scheme: Option<String>,
    pub port: Option<u16>,
    pub path: Option<String>,
    pub query: Option<String>,
    pub fragment: Option<String>,
    /// Host as written (lowercased), which is what `hostname` reports; `None`
    /// when the authority carries no usable host.
    pub hostname: Option<String>,
    /// Host in A-label form; the Public Suffix List is matched against this.
    pub host_ascii: Option<String>,
    /// Registrable domain in A-label form, `None` when undeterminable.
    pub domain: Option<String>,
    /// Labels before the registrable domain, `None` when there are none.
    pub subdomain: Option<String>,
    pub is_ip: bool,
    pub idn: bool,
    pub userinfo: bool,
    pub notes: Vec<&'static str>,
}

/// Parse a URL without any network access.  Accepts `scheme://host`,
/// `//host` (protocol-relative) and `host[:port][/path]` (no scheme supplied).
/// Decompose a URL.  This never fails: a URL the engine cannot fully make
/// sense of still yields its original text plus a note saying what was wrong,
/// because dropping it would lose a record and inventing components would
/// fabricate data.
pub fn parse_url(raw: &str, psl: &Psl) -> UrlParts {
    let raw = raw.trim();
    let mut notes: Vec<&'static str> = Vec::new();
    let mut scheme: Option<String> = None;
    let mut port: Option<u16> = None;
    let mut path: Option<String> = None;
    let mut query: Option<String> = None;
    let mut fragment: Option<String> = None;
    let mut hostname: Option<String> = None;
    let mut host_ascii: Option<String> = None;
    let mut domain: Option<String> = None;
    let mut subdomain: Option<String> = None;
    let mut is_ip = false;
    let mut idn = false;
    let mut userinfo = false;
    let mut normalized = String::new();
    let mut structured = false;

    if raw.is_empty() {
        notes.push("invalid_url");
    } else {
        // Scheme (only when the text really starts with one).
        let mut rest = raw;
        let mut scheme_ok = true;
        if let Some(at) = raw.find("://") {
            let candidate = &raw[..at];
            let mut chars = candidate.chars();
            let first_ok = chars.next().map(|c| c.is_ascii_alphabetic()).unwrap_or(false);
            let rest_ok = chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
            if first_ok && rest_ok {
                scheme = Some(candidate.to_ascii_lowercase());
                rest = &raw[at + 3..];
            } else {
                scheme_ok = false;
                notes.push("invalid_url");
            }
        } else if let Some(stripped) = raw.strip_prefix("//") {
            rest = stripped;
        }

        if scheme_ok {
            structured = true;
            let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            let authority = &rest[..auth_end];
            let tail = &rest[auth_end..];

            // Fragment, then query, then path.
            let (before_fragment, fragment_part) = match tail.find('#') {
                Some(at) => (&tail[..at], Some(&tail[at + 1..])),
                None => (tail, None),
            };
            let (path_part, query_part) = match before_fragment.find('?') {
                Some(at) => (&before_fragment[..at], Some(&before_fragment[at + 1..])),
                None => (before_fragment, None),
            };
            fragment = fragment_part.map(|text| text.to_string());
            query = query_part.map(|text| text.to_string());
            path = if path_part.is_empty() { None } else { Some(path_part.to_string()) };

            if authority.is_empty() {
                notes.push("invalid_url");
            } else {
                let host_port = match authority.rfind('@') {
                    Some(at) => {
                        userinfo = true;
                        notes.push("userinfo_present");
                        &authority[at + 1..]
                    }
                    None => authority,
                };
                let (host, port_value, port_note) = split_host_port(host_port);
                if let Some(note) = port_note {
                    notes.push(note);
                }
                port = port_value;

                let trailing_dot = host.ends_with('.');
                if trailing_dot {
                    notes.push("trailing_dot");
                }
                let host_lower = host.to_ascii_lowercase();
                let host_text = host_lower.trim_end_matches('.').to_string();
                let canonical_ip = host_lower
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<std::net::Ipv6Addr>()
                    .ok()
                    .map(|ip| ip.to_string())
                    .or_else(|| host_lower.parse::<std::net::Ipv4Addr>().ok().map(|ip| ip.to_string()));
                match canonical_ip {
                    Some(ip) => {
                        is_ip = true;
                        notes.push("ip_host");
                        hostname = Some(ip.clone());
                        host_ascii = Some(ip);
                    }
                    None => match to_ascii_host(&host_text) {
                        Some(ascii) if valid_hostname(&ascii) => {
                            if ascii != host_text {
                                idn = true;
                                notes.push("idn_host");
                            }
                            // `hostname`, `domain` and `subdomain` follow the
                            // text as written; the A-label form is what the
                            // suffix list is matched against and what
                            // `url_normalized` carries.
                            let written: Vec<&str> = host_text.split('.').filter(|l| !l.is_empty()).collect();
                            let ascii_labels: Vec<&str> = ascii.split('.').filter(|l| !l.is_empty()).collect();
                            let suffix = psl.suffix_labels(&ascii);
                            if ascii_labels.len() > suffix && written.len() == ascii_labels.len() {
                                let keep = suffix + 1;
                                let split = ascii_labels.len() - keep;
                                domain = Some(written[split..].join("."));
                                if split > 0 {
                                    subdomain = Some(written[..split].join("."));
                                }
                            } else {
                                // The host *is* a public suffix (`co.uk`) or has
                                // no registrable part at all (`localhost`).
                                notes.push("unresolved_domain");
                            }
                            hostname = Some(host_text.clone());
                            host_ascii = Some(ascii);
                        }
                        _ => {
                            notes.push("invalid_host");
                        }
                    },
                }
            }

            // Normalised form: scheme and host in canonical case, host in
            // A-labels, nothing else touched -- no scheme invention, no
            // default-port stripping, no trailing-slash insertion.
            if let Some(ref scheme) = scheme {
                normalized.push_str(scheme);
                normalized.push_str("://");
            } else if raw.starts_with("//") {
                normalized.push_str("//");
            }
            match host_ascii.as_deref() {
                Some(ascii) if ascii.contains(':') => {
                    // An IPv6 literal is only unambiguous inside brackets.
                    normalized.push('[');
                    normalized.push_str(ascii);
                    normalized.push(']');
                }
                Some(ascii) => normalized.push_str(ascii),
                // No usable host: keep the authority text so the normalised
                // form still describes the same string.
                None => normalized.push_str(&raw_host_text(raw)),
            }
            if let Some(port) = port {
                normalized.push(':');
                normalized.push_str(&port.to_string());
            }
            if let Some(ref path) = path {
                normalized.push_str(path);
            }
            if let Some(ref query) = query {
                normalized.push('?');
                normalized.push_str(query);
            }
            if let Some(ref fragment) = fragment {
                normalized.push('#');
                normalized.push_str(fragment);
            }
        } else {
            // Not shaped like a URL at all: keep the text, claim nothing.
            notes.push("invalid_url");
        }
    }

    if !structured {
        normalized = raw.to_string();
    }

    UrlParts {
        original: raw.to_string(),
        normalized,
        scheme,
        port,
        path,
        query,
        fragment,
        hostname,
        host_ascii,
        domain,
        subdomain,
        is_ip,
        idn,
        userinfo,
        notes,
    }
}

/// The authority text of `raw`, used only when the host is unusable.
fn raw_host_text(raw: &str) -> String {
    let after_scheme = match raw.find("://") {
        Some(at) => &raw[at + 3..],
        None => raw.strip_prefix("//").unwrap_or(raw),
    };
    let end = after_scheme.find(['/', '?', '#']).unwrap_or(after_scheme.len());
    after_scheme[..end].to_string()
}

/// Split `host:port`, reporting a bad port rather than rejecting the URL.
fn split_host_port(host_port: &str) -> (&str, Option<u16>, Option<&'static str>) {
    if let Some(rest) = host_port.strip_prefix('[') {
        // IPv6 literal.
        let close = match rest.find(']') {
            Some(close) => close,
            None => return (host_port, None, Some("invalid_host")),
        };
        let host = &host_port[..close + 2];
        let after = &rest[close + 1..];
        if after.is_empty() {
            return (host, None, None);
        }
        let port = match after.strip_prefix(':') {
            Some(port) => port,
            None => return (host_port, None, Some("invalid_host")),
        };
        if port.is_empty() {
            return (host, None, None);
        }
        return match port.parse::<u16>() {
            Ok(value) => (host, Some(value), None),
            Err(_) => (host, None, Some("invalid_port")),
        };
    }
    match host_port.rfind(':') {
        Some(at) => {
            let port = &host_port[at + 1..];
            let host = &host_port[..at];
            if port.is_empty() {
                return (host, None, None);
            }
            if !port.bytes().all(|b| b.is_ascii_digit()) {
                // A colon in the host itself (an unbracketed IPv6 literal, or a
                // field boundary that is not a port) means this is not a port.
                return (host_port, None, Some("invalid_port"));
            }
            match port.parse::<u16>() {
                Ok(value) => (host, Some(value), None),
                Err(_) => (host, None, Some("invalid_port")),
            }
        }
        None => (host_port, None, None),
    }
}

/// `true` when the text is a URL or a bare host we are willing to read as one.
///
/// A schemeless `a.b` is only a URL when `b` is a public suffix: otherwise
/// `john.doe` -- a perfectly ordinary username with a period -- would be
/// mistaken for a hostname.  Schemes, `www.`, protocol-relative forms and IP
/// literals are unambiguous and need no lookup.
pub fn looks_like_url(text: &str, psl: &Psl) -> bool {
    let text = text.trim();
    if text.is_empty() || text.contains(char::is_whitespace) {
        return false;
    }
    if text.contains("://") || text.starts_with("//") || text.starts_with("www.") {
        return true;
    }
    if text.contains('@') {
        return false;
    }
    if text.parse::<std::net::Ipv4Addr>().is_ok() || text.parse::<std::net::Ipv6Addr>().is_ok() {
        return true;
    }
    let host_part = text.split(['/', '?', '#']).next().unwrap_or(text);
    let host_only = host_part.split(':').next().unwrap_or(host_part);
    if host_only.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let lowered = host_only.trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = lowered.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    psl.is_suffix(labels[labels.len() - 1])
}

/// Whether the text is a syntactically valid email address.
pub fn is_email(text: &str) -> bool {
    let text = text.trim();
    if text.len() > 320 || text.contains(char::is_whitespace) {
        return false;
    }
    let mut parts = text.rsplitn(2, '@');
    let domain = match parts.next() {
        Some(domain) => domain,
        None => return false,
    };
    let local = match parts.next() {
        Some(local) => local,
        None => return false,
    };
    if local.is_empty() || local.len() > 64 || local.contains('@') {
        return false;
    }
    if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return false;
    }
    let local_ok = local.chars().all(|c| {
        c.is_alphanumeric() || matches!(c, '!' | '#' | '$' | '%' | '&' | '\'' | '*' | '+' | '-' | '/' |
            '=' | '?' | '^' | '_' | '`' | '{' | '|' | '}' | '~' | '.')
    });
    if !local_ok {
        return false;
    }
    if domain.is_empty() {
        return false;
    }
    // Address literal.
    if domain.starts_with('[') && domain.ends_with(']') {
        let inner = &domain[1..domain.len() - 1];
        let inner = inner.strip_prefix("IPv6:").unwrap_or(inner);
        return inner.parse::<std::net::Ipv6Addr>().is_ok() || inner.parse::<std::net::Ipv4Addr>().is_ok();
    }
    match to_ascii_host(domain) {
        Some(ascii) => valid_hostname(&ascii) && ascii.contains('.'),
        None => false,
    }
}

/// Whether the text is a telephone number, in which case also report whether
/// E.164 normalisation is safe (an international `+` prefix).
pub fn classify_phone(text: &str) -> Option<bool> {
    let text = text.trim();
    if text.is_empty() || text.len() > 40 {
        return None;
    }
    if date_like(text) {
        return None;
    }
    let mut digits = 0usize;
    let mut has_plus = false;
    for (index, c) in text.chars().enumerate() {
        match c {
            '+' if index == 0 => has_plus = true,
            '0'..='9' => digits += 1,
            ' ' | '-' | '(' | ')' | '.' | '/' if !has_plus || index > 0 => {}
            _ => return None,
        }
    }
    if has_plus && digits >= 8 && digits <= 15 {
        return Some(true);
    }
    if digits >= 7 && digits <= 15 {
        return Some(false);
    }
    None
}

/// `2026-12-26`, `26.12.2026`, `12/26/2026`, `14:32:07`: digit groups that are a
/// date or a time.  They are credentials-adjacent text, not phone numbers, and
/// mistaking one for a phone would invent an account identifier.
fn date_like(text: &str) -> bool {
    let separator = match text.chars().find(|c| matches!(c, '-' | '/' | '.' | ':')) {
        Some(separator) => separator,
        None => return false,
    };
    if !text.chars().all(|c| c.is_ascii_digit() || c == separator) {
        return false;
    }
    let groups: Vec<usize> = text.split(separator).map(|group| group.len()).collect();
    matches!(
        groups.as_slice(),
        [4, 2, 2] | [2, 2, 4] | [2, 2, 2] | [1, 2, 4] | [2, 1, 4]
    )
}

/// Whether the text can serve as a username: one token, bounded length, not an
/// address and not a phone number.
pub fn is_username(text: &str, psl: &Psl) -> bool {
    let text = text.trim();
    if text.is_empty() || text.chars().count() > 64 {
        return false;
    }
    if text.contains(char::is_whitespace) || text.chars().any(|c| c.is_control()) {
        return false;
    }
    if looks_like_url(text, psl) || is_email(text) || classify_phone(text).is_some() {
        return false;
    }
    // A colon other than the delimiter never belongs to a username, and a
    // string of pure punctuation is a mask, not an account name.
    if text.contains(':') {
        return false;
    }
    text.chars().any(|c| c.is_alphanumeric())
}

/// Classify one field value.
pub fn classify_token(text: &str, psl: &Psl) -> TokenKind {
    let text = text.trim();
    if text.is_empty() {
        return TokenKind::Other;
    }
    if looks_like_url(text, psl) {
        return TokenKind::Url;
    }
    if is_email(text) {
        return TokenKind::Email;
    }
    if classify_phone(text).is_some() {
        return TokenKind::Phone;
    }
    if is_username(text, psl) {
        return TokenKind::Username;
    }
    TokenKind::Other
}

// ------------------------------------------------- record structure parse

/// Semantic field labels, in the order they are recognised in a line.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Label {
    Url,
    Email,
    Username,
    Phone,
    Password,
}

/// Normalised label spellings (lowercase, `_` and `-` removed).
fn label_for_key(key: &str) -> Option<Label> {
    let normalised: String = key
        .chars()
        .filter(|c| *c != '_' && *c != '-' && *c != ' ')
        .flat_map(|c| c.to_lowercase())
        .collect();
    match normalised.as_str() {
        "url" | "urls" | "uri" | "link" | "site" | "website" | "host" | "address" => Some(Label::Url),
        "email" | "eml" | "mail" | "emailaddress" | "mailaddress" => Some(Label::Email),
        "username" | "user" | "login" | "account" | "userid" | "loginname" | "uname" => {
            Some(Label::Username)
        }
        "phone" | "phon" | "tel" | "telephone" | "mobile" | "cell" | "gsm" | "phonenumber" => {
            Some(Label::Phone)
        }
        "password" | "pass" | "pwd" | "passwd" | "passwort" | "secret" => Some(Label::Password),
        _ => None,
    }
}

/// One parsed record, before it is turned into the output schema.
#[derive(Clone, Debug, Default)]
pub struct ParsedRecord {
    pub record_type: &'static str,
    pub source_format: &'static str,
    pub url: Option<UrlParts>,
    pub identifier: Option<(TokenKind, String)>,
    pub phone_normalized: Option<String>,
    pub password: Option<String>,
    pub classification_status: &'static str,
    pub validation_status: &'static str,
    pub notes: Vec<&'static str>,
}

impl ParsedRecord {
    pub fn review_required(&self) -> bool {
        self.classification_status == "NEEDS_REVIEW" || self.classification_status == "UNCLASSIFIED"
    }

    pub fn identifier_type(&self) -> &'static str {
        match self.identifier {
            Some((TokenKind::Email, _)) => "EMAIL",
            Some((TokenKind::Phone, _)) => "PHONE",
            Some((TokenKind::Username, _)) => "USERNAME",
            _ => "UNCLASSIFIED",
        }
    }
}

/// Where a label token starts (`key` followed by `=` or `:`).
struct LabelHit {
    label: Label,
    value_start: usize,
}

/// Parse labelled records such as
/// `URL=https://example.com | EMAIL=user@example.com | PASS=secret`.
fn parse_labelled(line: &str) -> Option<Vec<(Label, String)>> {
    let bytes = line.as_bytes();
    let mut hits: Vec<(usize, LabelHit)> = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        let boundary = index == 0
            || matches!(bytes[index - 1], b' ' | b'\t' | b'|' | b';' | b',' | b':');
        if boundary {
            // Try to read a key at this position.
            let mut end = index;
            while end < bytes.len() && end - index < 24 {
                let c = bytes[end];
                if c.is_ascii_alphabetic() || c == b'_' || c == b'-' {
                    end += 1;
                } else {
                    break;
                }
            }
            if end > index {
                if let Some(label) = label_for_key(&line[index..end]) {
                    let mut after = end;
                    while after < bytes.len() && (bytes[after] == b' ' || bytes[after] == b'\t') {
                        after += 1;
                    }
                    if after < bytes.len() && (bytes[after] == b'=' || bytes[after] == b':') {
                        let mut value_start = after + 1;
                        // A password keeps every byte after the label; the
                        // other values are trimmed.
                        while label != Label::Password
                            && value_start < bytes.len()
                            && (bytes[value_start] == b' ' || bytes[value_start] == b'\t')
                        {
                            value_start += 1;
                        }
                        hits.push((index, LabelHit { label, value_start }));
                        index = value_start;
                        continue;
                    }
                }
            }
        }
        index += 1;
    }
    if hits.len() < 2 {
        return None;
    }
    let mut parts = Vec::with_capacity(hits.len());
    for (position, hit) in hits.iter().map(|(_, hit)| hit).enumerate() {
        let end = if position + 1 < hits.len() { hits[position + 1].0 } else { line.len() };
        let raw = &line[hit.value_start..end];
        let has_next = position + 1 < hits.len();
        let value = if hit.label == Label::Password {
            // The password keeps every byte; only the separator run that
            // introduces the *next* field is removed.  A password that ends the
            // record is preserved exactly, trailing spaces included.
            if has_next {
                raw.trim_end_matches([' ', '\t', '|', ';', ',', ':']).to_string()
            } else {
                raw.to_string()
            }
        } else {
            let cleaned = raw.trim_end_matches([' ', '\t', '|', ';', ',']);
            // Non-password values are trimmed, and a ':' that introduces the
            // next label belongs to the label, not to the value.
            let trimmed = cleaned.trim();
            match trimmed.strip_suffix(':') {
                Some(without) if has_next => without.trim_end().to_string(),
                _ => trimmed.to_string(),
            }
        };
        parts.push((hit.label, value));
    }
    Some(parts)
}

/// The delimiters considered, in priority order (ties are broken by order).
const DELIMITERS: [(&str, &str); 5] = [
    ("|", "delimiter_pipe"),
    (";", "delimiter_semicolon"),
    ("\t", "delimiter_tab"),
    (",", "delimiter_comma"),
    (":", "delimiter_colon"),
];

/// Remove one leading separator from the remainder after a URL, reporting
/// which separator it was so the record can name its own source format.
fn strip_one_separator(text: &str) -> (&'static str, &'static str, &str) {
    let trimmed = text.trim_start_matches([' ', '\t']);
    for (separator, delimiter, format) in [
        ('|', "|", "delimiter_pipe"),
        (';', ";", "delimiter_semicolon"),
        (',', ",", "delimiter_comma"),
        (':', ":", "delimiter_colon"),
    ] {
        if let Some(rest) = trimmed.strip_prefix(separator) {
            return (delimiter, format, rest.trim_start_matches([' ', '\t']));
        }
    }
    (" ", "delimiter_space", trimmed)
}

/// Split a record on `delimiter`, keeping empty fields out of the split.
/// Split on a delimiter, keeping every byte: trimming happens only where the
/// engine is allowed to trim (an identifier), never inside a password.
fn split_on(text: &str, delimiter: &str) -> Vec<String> {
    text.split(delimiter).map(|part| part.to_string()).collect()
}

/// Try to build a record from a list of fields.
///
/// Positional model: an optional leading URL, then exactly one identifier, then
/// the password -- which is the join of everything after the identifier with
/// the original delimiter, so delimiters inside a password survive intact.
/// Strong identifiers (email, phone) may never be absorbed into a password:
/// that would silently pick one of two accounts.
fn assemble(
    parts: &[String],
    delimiter: &str,
    source_format: &'static str,
    psl: &Psl,
) -> Option<ParsedRecord> {
    if parts.len() < 2 {
        return None;
    }
    let mut notes: Vec<&'static str> = Vec::new();
    let mut url: Option<UrlParts> = None;
    let mut index = 0usize;

    if let Some(parsed) = try_url(&parts[0], psl, &mut notes) {
        url = Some(parsed);
        index = 1;
    }
    if index >= parts.len() {
        return None;
    }

    let identifier_raw = parts[index].as_str();
    let identifier_text = identifier_raw.trim();
    if identifier_text != identifier_raw {
        notes.push("identifier_whitespace_trimmed");
    }
    let kind = classify_token(identifier_text, psl);
    if !matches!(kind, TokenKind::Email | TokenKind::Phone | TokenKind::Username) {
        return None;
    }
    if delimiter != " " && identifier_text.contains(char::is_whitespace) && kind != TokenKind::Phone {
        // Only a telephone number may legitimately contain spaces inside a
        // field carved out by a real delimiter; anything else means this
        // delimiter is not the record's structure.
        return None;
    }
    let rest: Vec<&String> = parts[index + 1..].iter().collect();
    if rest.is_empty() {
        // Identifier present, password missing: never invent one.
        return Some(finish(
            url,
            Some((kind, identifier_text.to_string())),
            None,
            source_format,
            notes,
        ));
    }

    let password = rest
        .iter()
        .map(|part| part.as_str())
        .collect::<Vec<&str>>()
        .join(delimiter);
    if delimiter != " "
        && identifier_text.contains(char::is_whitespace)
        && password.contains(char::is_whitespace)
    {
        // A spaced identifier is only credible next to a single-token
        // password; otherwise this is prose that happens to contain colons.
        return None;
    }

    if rest.len() > 1 {
        // The password absorbed at least one delimiter.  It is preserved
        // verbatim, but the boundary cannot be verified from the text alone:
        // `EMAIL:john:pw` is either a password containing a colon or two
        // identifiers plus a password.  Never guess -- flag and keep both.
        notes.push("password_contains_delimiter");
        if rest[..rest.len() - 1]
            .iter()
            .any(|part| classify_token(part, psl) != TokenKind::Other)
        {
            notes.push("multiple_identifiers");
        }
        let mut record = finish(
            url,
            Some((kind, identifier_text.to_string())),
            Some(password),
            source_format,
            notes,
        );
        record.classification_status = "NEEDS_REVIEW";
        if record.validation_status == "VALID" {
            record.validation_status = "VALID_WITH_WARNINGS";
        }
        return Some(record);
    }
    Some(finish(
        url,
        Some((kind, identifier_text.to_string())),
        Some(password),
        source_format,
        notes,
    ))
}

fn try_url(text: &str, psl: &Psl, notes: &mut Vec<&'static str>) -> Option<UrlParts> {
    if !looks_like_url(text, psl) {
        return None;
    }
    let parsed = parse_url(text, psl);
    notes.extend(parsed.notes.iter().copied());
    Some(parsed)
}

/// Build the final record: statuses, record type, phone normalisation.
fn finish(
    url: Option<UrlParts>,
    identifier: Option<(TokenKind, String)>,
    password: Option<String>,
    source_format: &'static str,
    mut notes: Vec<&'static str>,
) -> ParsedRecord {
    let mut phone_normalized = None;
    if let Some((kind, ref value)) = identifier {
        match kind {
            TokenKind::Email if !is_email(value) => notes.push("invalid_email"),
            TokenKind::Phone => match classify_phone(value) {
                Some(true) => {
                    let digits: String = value.chars().filter(|c| c.is_ascii_digit()).collect();
                    phone_normalized = Some(format!("+{}", digits));
                }
                Some(false) => notes.push("phone_without_country_code"),
                None => notes.push("invalid_phone"),
            },
            TokenKind::Username => {}
            _ => {}
        }
    }
    if let Some(ref password) = password {
        if password.is_empty() {
            notes.push("empty_password");
        } else if password.starts_with([' ', '\t']) || password.ends_with([' ', '\t']) {
            // Preserved exactly; flagged so a reader knows the bytes are real.
            notes.push("password_edge_whitespace");
        }
    }
    if identifier.is_none() {
        notes.push("missing_identifier");
    }
    if password.is_none() {
        notes.push("missing_password");
    }

    let record_type = match (&url, &identifier, &password) {
        (Some(_), Some((TokenKind::Email, _)), Some(_)) => "URL_EMAIL_PASSWORD",
        (None, Some((TokenKind::Email, _)), Some(_)) => "EMAIL_PASSWORD",
        (Some(_), Some((TokenKind::Phone, _)), Some(_)) => "URL_PHONE_PASSWORD",
        (None, Some((TokenKind::Phone, _)), Some(_)) => "PHONE_PASSWORD",
        (Some(_), Some((TokenKind::Username, _)), Some(_)) => "URL_USERNAME_PASSWORD",
        (None, Some((TokenKind::Username, _)), Some(_)) => "USERNAME_PASSWORD",
        _ => "UNCLASSIFIED",
    };

    let invalid = notes.iter().any(|note| {
        matches!(*note, "invalid_email" | "invalid_phone" | "invalid_url" | "invalid_host" | "invalid_port" | "empty_password")
    });
    let missing = notes.iter().any(|note| matches!(*note, "missing_identifier" | "missing_password"));
    let ambiguous = notes.iter().any(|note| *note == "multiple_identifiers");

    let validation_status = if invalid || missing {
        "INVALID"
    } else if notes.iter().any(|note| {
        matches!(
            *note,
            "phone_without_country_code"
                | "unresolved_domain"
                | "ip_host"
                | "trailing_dot"
                | "identifier_whitespace_trimmed"
                | "password_edge_whitespace"
                | "duplicate_label"
        )
    }) {
        "VALID_WITH_WARNINGS"
    } else {
        "VALID"
    };
    let classification_status = if ambiguous {
        "NEEDS_REVIEW"
    } else if record_type == "UNCLASSIFIED" {
        "UNCLASSIFIED"
    } else {
        validation_status
    };

    notes.sort_unstable();
    notes.dedup();
    ParsedRecord {
        record_type,
        source_format,
        url,
        identifier,
        phone_normalized,
        password,
        classification_status,
        validation_status,
        notes,
    }
}

/// A URL at the very start of a line, plus the remaining text.
///
/// The end of the URL is found by trying the separators that can follow it and
/// accepting the first prefix that actually parses: a candidate boundary can
/// sit inside the URL (`https://host:8443/...`), so the choice is validated,
/// not assumed.
fn extract_leading_url<'a>(line: &'a str, psl: &Psl) -> Option<(&'a str, &'a str)> {
    let trimmed = line.trim_start();
    if !(trimmed.contains("://") || trimmed.starts_with("www.") || trimmed.starts_with("//")) {
        return None;
    }
    let mut ends: Vec<usize> = trimmed
        .char_indices()
        .filter(|(_, c)| matches!(c, ':' | '|' | ';' | ',' | '\t'))
        .map(|(index, _)| index)
        .collect();
    ends.push(trimmed.len());
    // Longest first: a URL owns everything up to the first real field
    // separator, including its port and the colons in its scheme.  A ':' in
    // the path, query or fragment is the boundary, not part of the URL.
    ends.sort_unstable_by(|a, b| b.cmp(a));
    let mut fallback: Option<(&'a str, &'a str)> = None;
    for end in ends {
        if end < 4 {
            continue;
        }
        let candidate = trimmed[..end].trim_end();
        if !looks_like_url(candidate, psl) {
            continue;
        }
        let parsed = parse_url(candidate, psl);
        if parsed.hostname.is_none() {
            continue;
        }
        let tail_is_clean = [parsed.path.as_deref(), parsed.query.as_deref(), parsed.fragment.as_deref()]
            .iter()
            .flatten()
            .all(|part| !part.contains([':', '|', ';', ',', '\t']));
        if !tail_is_clean {
            continue;
        }
        // `https://user:pass@host/` is a real URL, but so is `https://host/` in
        // `https://host/:user@example.com:pw`.  A candidate that leaves the
        // record a plausible alternative always wins over one that swallows
        // credentials into userinfo, and a bare scheme+token (`https://user`)
        // is only a last resort.
        let host = parsed.hostname.as_deref().unwrap_or("");
        let named_host = parsed.is_ip || host.contains('.') || host.eq_ignore_ascii_case("localhost");
        if !parsed.userinfo && named_host {
            return Some((candidate, &trimmed[end..]));
        }
        if fallback.is_none() {
            fallback = Some((candidate, &trimmed[end..]));
        }
    }
    fallback
}

/// Parse one record line into the standard structure.
pub fn parse_record(line: &str, psl: &Psl) -> ParsedRecord {
    let line = line.trim_end_matches(['\r', '\n']);
    if line.trim().is_empty() {
        let mut record = finish(None, None, None, "empty", vec![]);
        record.classification_status = "UNCLASSIFIED";
        record.validation_status = "UNCLASSIFIED";
        record.notes = vec!["empty_record"];
        return record;
    }

    // 1. Labelled fields win: they state the meaning of each value.
    if let Some(parts) = parse_labelled(line) {
        if let Some(record) = assemble_labelled(&parts, psl) {
            return record;
        }
    }

    // 2. Delimiter selection by structural validity.  A leading URL is taken
    //    out first because a URL contains ':' in its scheme and port.
    let (leading_url, separator, separator_format, remainder) = match extract_leading_url(line, psl) {
        Some((url, rest)) => {
            let (separator, format, remainder) = strip_one_separator(rest);
            (Some(url), separator, format, remainder)
        }
        None => (None, ":", "delimiter_colon", line),
    };

    let mut best: Option<ParsedRecord> = None;
    for (delimiter, format) in DELIMITERS {
        if !remainder.contains(delimiter) {
            continue;
        }
        let mut parts = split_on(remainder, delimiter);
        if let Some(url) = leading_url {
            parts.insert(0, url.to_string());
        }
        if let Some(record) = assemble(&parts, delimiter, format, psl) {
            if record.password.is_some() && record.identifier.is_some() {
                return record;
            }
            if best.is_none() {
                best = Some(record);
            }
        }
    }

    // 2b. A URL followed by exactly one field (`URL:PASS`, no identifier) has
    //     no separator left to split on; build it so it is judged, not dropped.
    if let Some(url) = leading_url {
        let tail = remainder.trim();
        if !tail.is_empty() {
            let parts = vec![url.to_string(), tail.to_string()];
            if let Some(record) = assemble(&parts, separator, separator_format, psl) {
                if record.password.is_some() && record.identifier.is_some() {
                    return record;
                }
                if best.is_none() {
                    best = Some(record);
                }
            }
        }
    }

    // 3. Whitespace-separated records are the last resort, and only when the
    //    identifier is unambiguous (an email or a phone): a lone first token
    //    could be anything, and prose must never be read as credentials.
    if remainder.split_whitespace().count() >= 2 {
        let mut parts: Vec<String> = remainder.split_whitespace().map(|part| part.to_string()).collect();
        if let Some(url) = leading_url {
            parts.insert(0, url.to_string());
        }
        let identifier_index = if parts.first().map(|part| looks_like_url(part, psl)).unwrap_or(false) { 1 } else { 0 };
        let strong = parts
            .get(identifier_index)
            .map(|part| matches!(classify_token(part, psl), TokenKind::Email | TokenKind::Phone))
            .unwrap_or(false);
        if strong {
            if let Some(record) = assemble(&parts, " ", "delimiter_space", psl) {
                if record.password.is_some() && record.identifier.is_some() {
                    return record;
                }
                if best.is_none() {
                    best = Some(record);
                }
            }
        }
    }

    if let Some(mut record) = best {
        if record.classification_status == "VALID" {
            record.classification_status = "NEEDS_REVIEW";
        }
        record.notes.push("unparsable_structure");
        record.notes.sort_unstable();
        record.notes.dedup();
        return record;
    }

    // Nothing could be classified: keep the line, flag it, invent nothing.
    let mut record = finish(None, None, None, "unparsable", vec!["unparsable_structure"]);
    if let Some(url) = leading_url {
        let parsed = parse_url(url, psl);
        record.notes.extend(parsed.notes.iter().copied());
        record.url = Some(parsed);
    }
    record.classification_status = "UNCLASSIFIED";
    record.validation_status = "UNCLASSIFIED";
    record.notes.sort_unstable();
    record.notes.dedup();
    record
}

/// Build a record from explicit labels.
fn assemble_labelled(parts: &[(Label, String)], psl: &Psl) -> Option<ParsedRecord> {
    let mut notes: Vec<&'static str> = Vec::new();
    let mut url: Option<UrlParts> = None;
    let mut identifier: Option<(TokenKind, String)> = None;
    let mut password: Option<String> = None;
    let mut seen: Vec<Label> = Vec::new();

    for (label, value) in parts {
        if seen.contains(label) {
            notes.push("duplicate_label");
        }
        seen.push(*label);
        if value.is_empty() {
            continue;
        }
        match label {
            Label::Url => {
                if let Some(parsed) = try_url(value, psl, &mut notes) {
                    url = Some(parsed);
                } else {
                    notes.push("invalid_url");
                }
            }
            Label::Email => {
                if identifier.is_some() {
                    notes.push("multiple_identifiers");
                }
                let normalized: String = match classify_token(value, psl) {
                    TokenKind::Email => value.clone(),
                    // A labelled email that is not one is still an account
                    // identifier; flag it rather than dropping it.
                    _ => {
                        notes.push("invalid_email");
                        value.clone()
                    }
                };
                identifier = Some((TokenKind::Email, normalized));
            }
            Label::Phone => {
                if identifier.is_some() {
                    notes.push("multiple_identifiers");
                }
                identifier = Some((TokenKind::Phone, value.clone()));
            }
            Label::Username => {
                if identifier.is_some() {
                    // A username next to an email or phone is the "two
                    // identifiers" case the specification forbids.
                    notes.push("multiple_identifiers");
                } else {
                    identifier = Some((TokenKind::Username, value.clone()));
                }
            }
            Label::Password => password = Some(value.clone()),
        }
    }
    if let Some(ref password) = password {
        if password.contains(['|', ';']) {
            // Text after the password can be a further label we could not
            // name, or part of the password.  Keep it, and say so.
            notes.push("password_contains_delimiter");
        }
    }
    let mut record = finish(url, identifier, password, "labelled", notes);
    if record.notes.contains(&"password_contains_delimiter") {
        record.classification_status = "NEEDS_REVIEW";
        if record.validation_status == "VALID" {
            record.validation_status = "VALID_WITH_WARNINGS";
        }
    }
    Some(record)
}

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
    push_str_field(&mut out, "duplicate_of", None);
    push_str_field(&mut out, "source_file", Some(source_file));
    push_str_field(&mut out, "raw_record", Some(raw));
    out.push('}');
    out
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
    pub saturated: bool,
}

/// Which duplicate levels a record triggered.
#[derive(Default, Debug)]
pub struct DuplicateFindings {
    pub notes: Vec<&'static str>,
    pub exact_of: Option<u64>,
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
struct JsonlWriter {
    staging: PathBuf,
    dest: PathBuf,
    out: Option<BufWriter<File>>,
    bytes: u64,
    finished: bool,
}

impl JsonlWriter {
    fn create(dest: &Path) -> Result<JsonlWriter> {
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

    fn write_line(&mut self, line: &str) -> Result<()> {
        let out = match self.out {
            Some(ref mut out) => out,
            None => return Err(io_err("output already closed")),
        };
        out.write_all(line.as_bytes())?;
        out.write_all(b"\n")?;
        self.bytes += line.len() as u64 + 1;
        Ok(())
    }

    fn finish(mut self) -> Result<u64> {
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
fn verify_artifact(path: &Path, expected_records: usize) -> Result<&'static str> {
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

// ------------------------------------------------------------- the run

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
    let mut writer = JsonlWriter::create(&options.output)?;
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
            // `--valid-only` keeps the records that need no human review:
            // syntactic validity is not the same as "nothing to look at".
            if options.valid_only && record.review_required() {
                outcome.filtered += 1;
                continue;
            }
            outcome.records += 1;
            let record_id = outcome.records as u64;
            if let Some(ref mut index) = index {
                let findings = index.record(record_id, line, &record, &display);
                if !findings.notes.is_empty() {
                    outcome.duplicates += 1;
                    record.notes.extend(findings.notes);
                    record.notes.sort_unstable();
                    record.notes.dedup();
                }
            }
            let json = record_json(record_id, line_number, &display, line, &record);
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
    Ok(outcome)
}

/// Print the run summary: counts only, never a value.
pub fn print_summary(outcome: &Outcome, psl: &Psl) {
    println!(
        "extract: files={} lines={} blank={} non_utf8={} records={} filtered={} bytes={} verified={}",
        outcome.files,
        outcome.lines,
        outcome.blank,
        outcome.non_utf8,
        outcome.records,
        outcome.filtered,
        outcome.bytes,
        outcome.verification
    );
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

// --------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    fn psl() -> Psl {
        public_suffix_list()
    }

    /// The extraction examples from the specification, verbatim.
    #[test]
    fn psl_snapshot_matches_its_provenance() {
        // The list is a derived, vendored file: it must be reproducible from
        // the commit its header names, and its size must not drift silently.
        let header: Vec<&str> = PSL_TEXT.lines().take(6).collect();
        assert!(
            header[3].contains("fb7b2f6c14cfb03225337305b59adbc9a0fadc1e"),
            "upstream commit recorded: {:?}",
            header[3]
        );
        assert!(
            header[4].contains("7ecd6f01abce58910eafb7c4c6995ef2110c2bb1c492e25744cc0c9f4546d041"),
            "upstream digest recorded: {:?}",
            header[4]
        );
        let rules: Vec<&str> = PSL_TEXT
            .lines()
            .map(|line| line.trim())
            .filter(|line| !line.is_empty() && !line.starts_with("//"))
            .collect();
        assert_eq!(rules.len(), 10_637, "rule count");
        assert_eq!(rules.iter().filter(|rule| rule.starts_with("*.")).count(), 326);
        assert_eq!(rules.iter().filter(|rule| rule.starts_with('!')).count(), 8);
        // A-labels only: no raw Unicode in the data section.
        assert!(rules.iter().all(|rule| rule.is_ascii()), "the snapshot is A-label only");
        // Sorted, deduplicated, no `www.` style prefixes.
        let mut sorted = rules.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted, rules, "the snapshot is sorted and deduplicated");

        // Spot checks against the live list: one entry per rule shape.
        let psl = public_suffix_list();
        assert_eq!(psl.version, header[3].trim_start_matches("// Upstream commit: ").trim());
        for (host, suffix) in [
            ("example.com", 1),
            ("a.b.example.com", 1),
            ("example.co.uk", 2),
            ("example.co.jp", 2),
            ("example.github.io", 2),   // private-registry suffix
            ("a.b.ck", 2),              // wildcard rule `*.ck`
            ("city.kawasaki.jp", 2),    // exception rule `!city.kawasaki.jp` -> kawasaki.jp
            ("example.compute.amazonaws.com", 4),
            ("example.s3.amazonaws.com", 3),
            ("example.localhost", 1),   // not a suffix: implicit `*`
        ] {
            assert_eq!(psl.suffix_labels(host), suffix, "suffix labels of {host}");
        }
    }

    #[test]
    fn domain_extraction_matches_the_specification_examples() {
        let psl = psl();
        let cases = [
            ("https://accounts.google.com/login", "accounts.google.com", "google.com"),
            ("https://login.microsoftonline.com/", "login.microsoftonline.com", "microsoftonline.com"),
            ("https://mail.example.co.uk/", "mail.example.co.uk", "example.co.uk"),
            ("http://portal.company.org:8080/auth", "portal.company.org", "company.org"),
            ("https://sub.domain.example.com/", "sub.domain.example.com", "example.com"),
        ];
        for (url, hostname, domain) in cases {
            let parts = parse_url(url, &psl);
            assert_eq!(parts.hostname.as_deref(), Some(hostname), "hostname of {url}");
            assert_eq!(parts.domain.as_deref(), Some(domain), "domain of {url}");
        }
    }

    #[test]
    fn url_components_are_separated() {
        let psl = psl();
        let parts = parse_url("https://User@Login.Example.CO.UK:8443/a/b?x=1&y=2#frag", &psl);
        assert_eq!(parts.scheme.as_deref(), Some("https"));
        assert_eq!(parts.hostname.as_deref(), Some("login.example.co.uk"));
        assert_eq!(parts.domain.as_deref(), Some("example.co.uk"));
        assert_eq!(parts.subdomain.as_deref(), Some("login"));
        assert_eq!(parts.port, Some(8443));
        assert_eq!(parts.path.as_deref(), Some("/a/b"));
        assert_eq!(parts.query.as_deref(), Some("x=1&y=2"));
        assert_eq!(parts.fragment.as_deref(), Some("frag"));
        assert!(parts.userinfo);
        assert_eq!(parts.normalized, "https://login.example.co.uk:8443/a/b?x=1&y=2#frag");
        assert_eq!(parts.original, "https://User@Login.Example.CO.UK:8443/a/b?x=1&y=2#frag");
    }

    #[test]
    fn urls_without_scheme_and_with_ip_hosts() {
        let psl = psl();
        let bare = parse_url("www.example.com/login", &psl);
        assert_eq!(bare.scheme, None);
        assert_eq!(bare.domain.as_deref(), Some("example.com"));
        assert_eq!(bare.subdomain.as_deref(), Some("www"));
        assert_eq!(bare.path.as_deref(), Some("/login"));

        let v4 = parse_url("http://192.0.2.10:8080/x", &psl);
        assert!(v4.is_ip);
        assert_eq!(v4.domain, None);
        assert_eq!(v4.port, Some(8080));
        assert!(v4.notes.contains(&"ip_host"));

        let v6 = parse_url("http://[2001:db8::1]:8080/x", &psl);
        assert!(v6.is_ip);
        assert_eq!(v6.hostname.as_deref(), Some("2001:db8::1"));
        assert_eq!(v6.port, Some(8080));

        let local = parse_url("http://localhost:3000/app", &psl);
        assert_eq!(local.hostname.as_deref(), Some("localhost"));
        assert_eq!(local.domain, None);
        assert!(local.notes.contains(&"unresolved_domain"));
    }

    #[test]
    fn public_suffix_rules_including_wildcards_and_exceptions() {
        let psl = psl();
        // Multi-level ICANN suffix.
        let parts = parse_url("https://a.b.ck/", &psl);
        assert_eq!(parts.domain.as_deref(), Some("a.b.ck"), "*.ck wildcard: b.ck is a suffix");
        // Exception rule: !city.kawasaki.jp makes kawasaki.jp the suffix.
        let kawasaki = parse_url("https://www.city.kawasaki.jp/", &psl);
        assert_eq!(kawasaki.domain.as_deref(), Some("city.kawasaki.jp"));
        assert_eq!(kawasaki.subdomain.as_deref(), Some("www"));
        // A host that is itself a public suffix cannot yield a domain.
        let suffix = parse_url("https://co.uk/", &psl);
        assert_eq!(suffix.domain, None);
        assert!(suffix.notes.contains(&"unresolved_domain"));
    }

    #[test]
    fn internationalized_hosts_are_punycoded() {
        let psl = psl();
        let parts = parse_url("https://münchen.de/login", &psl);
        assert_eq!(parts.host_ascii.as_deref(), Some("xn--mnchen-3ya.de"));
        assert_eq!(parts.domain.as_deref(), Some("münchen.de"));
        assert!(parts.idn);
        assert_eq!(parts.normalized, "https://xn--mnchen-3ya.de/login");
        // Already punycoded input normalises to itself.
        let puny = parse_url("https://xn--mnchen-3ya.de/login", &psl);
        assert_eq!(puny.normalized, "https://xn--mnchen-3ya.de/login");
    }

    #[test]
    fn punycode_matches_rfc3492_vectors() {
        // Vectors generated with Python's punycode codec.
        let cases = [
            ("münchen", "mnchen-3ya"),
            ("exämple", "exmple-cua"),
            ("ü", "tda"),
            ("日本語", "wgv71a119e"),
            ("example", "example-"),
        ];
        for (input, expected) in cases {
            assert_eq!(punycode_encode(input).as_deref(), Some(expected), "punycode {input}");
        }
    }

    #[test]
    fn six_primary_structures_are_recognised() {
        let psl = psl();
        let cases = [
            ("https://example.com/login:user@example.com:hunter2", "URL_EMAIL_PASSWORD"),
            ("https://example.com:8443/login|user@example.com|hunter2", "URL_EMAIL_PASSWORD"),
            ("user@example.com;hunter2", "EMAIL_PASSWORD"),
            ("https://example.com/login:+31 6 1234 5678:pw", "URL_PHONE_PASSWORD"),
            ("+31612345678:pw", "PHONE_PASSWORD"),
            ("https://example.com/login:john_doe:pw", "URL_USERNAME_PASSWORD"),
            ("john_doe|pw", "USERNAME_PASSWORD"),
        ];
        for (line, expected) in cases {
            let record = parse_record(line, &psl);
            assert_eq!(record.record_type, expected, "record type of {line}: {:?}", record.notes);
            assert_eq!(record.validation_status, "VALID", "status of {line}: {:?}", record.notes);
            assert!(!record.review_required(), "review flag of {line}");
        }
    }

    #[test]
    fn labelled_records_are_parsed_semantically() {
        let psl = psl();
        let record = parse_record(
            "URL=https://example.com | EMAIL=user@example.com | PASS=secret",
            &psl,
        );
        assert_eq!(record.record_type, "URL_EMAIL_PASSWORD");
        assert_eq!(record.source_format, "labelled");
        assert_eq!(record.url.as_ref().unwrap().domain.as_deref(), Some("example.com"));
        assert_eq!(record.identifier.as_ref().unwrap().1, "user@example.com");
        assert_eq!(record.password.as_deref(), Some("secret"));

        let labelled_colons = parse_record(
            "URL=https://example.com:8443/login:EMAIL=user@example.com:PASS=sec:ret",
            &psl,
        );
        assert_eq!(labelled_colons.record_type, "URL_EMAIL_PASSWORD");
        assert_eq!(labelled_colons.url.as_ref().unwrap().port, Some(8443));
        assert_eq!(labelled_colons.password.as_deref(), Some("sec:ret"));

        let phone = parse_record("PHONE=+441234567890:PASSWORD=secret", &psl);
        assert_eq!(phone.record_type, "PHONE_PASSWORD");
        assert_eq!(phone.phone_normalized.as_deref(), Some("+441234567890"));

        let username = parse_record("USERNAME=john_doe:PASSWORD=secret", &psl);
        assert_eq!(username.record_type, "USERNAME_PASSWORD");
    }

    #[test]
    fn passwords_with_embedded_delimiters_survive() {
        let psl = psl();
        let cases = [
            ("user@example.com:pa:ss:word", "pa:ss:word"),
            ("user@example.com|pa|ss", "pa|ss"),
            ("user@example.com;pa;ss", "pa;ss"),
            ("user@example.com:a b c", "a b c"),
            ("user@example.com:!!!@#$%^&*()", "!!!@#$%^&*()"),
            // Lossless: the spaces are part of the password, not padding.
            ("user@example.com:  spaced  ", "  spaced  "),
            ("user@example.com: leading space", " leading space"),
        ];
        for (line, expected) in cases {
            let record = parse_record(line, &psl);
            assert_eq!(
                record.password.as_deref(),
                Some(expected),
                "password of {line}: {:?}",
                record.notes
            );
            if expected.starts_with(' ') || expected.ends_with(' ') {
                assert!(
                    record.notes.contains(&"password_edge_whitespace"),
                    "edge whitespace must be disclosed: {line}: {:?}",
                    record.notes
                );
            }
        }
        // A labelled password is kept byte-for-byte too.
        let labelled = parse_record(
            "URL=https://example.com | EMAIL=user@example.com | PASS= keeps  ",
            &psl,
        );
        assert_eq!(labelled.password.as_deref(), Some(" keeps  "));
        assert!(labelled.notes.contains(&"password_edge_whitespace"));
    }

    #[test]
    fn multiple_identifiers_are_flagged_not_guessed() {
        let psl = psl();
        let cases = [
            "user@example.com:+31612345678:pw",
            "user@example.com:john_doe:pw",
            "EMAIL=user@example.com:PHONE=+31612345678:PASSWORD=pw",
            "EMAIL=user@example.com:USERNAME=john:PASSWORD=pw",
        ];
        for line in cases {
            let record = parse_record(line, &psl);
            assert_eq!(record.classification_status, "NEEDS_REVIEW", "{line}: {:?}", record.notes);
            assert!(record.review_required(), "{line} must require review");
            assert!(
                record.notes.contains(&"multiple_identifiers") || record.notes.contains(&"duplicate_label"),
                "{line}: {:?}",
                record.notes
            );
        }
    }

    #[test]
    fn missing_fields_are_never_invented() {
        let psl = psl();
        let no_password = parse_record("user@example.com", &psl);
        assert_eq!(no_password.password, None);
        assert!(no_password.notes.contains(&"missing_password") || no_password.notes.contains(&"unparsable_structure"));
        assert_eq!(no_password.url, None);

        // URL + one bare token: the token sits where an identifier belongs, so
        // it is kept as a username and the password stays absent (never
        // invented), which makes the record invalid.
        let no_password_after_url = parse_record("https://example.com/login:secret", &psl);
        assert_eq!(no_password_after_url.password, None);
        assert_eq!(no_password_after_url.identifier_type(), "USERNAME");
        assert_eq!(no_password_after_url.validation_status, "INVALID");
        assert!(no_password_after_url.notes.contains(&"missing_password"));

        let url_only = parse_record("https://example.com", &psl);
        assert_eq!(url_only.url.as_ref().unwrap().domain.as_deref(), Some("example.com"));
        assert_eq!(url_only.password, None);
        assert_eq!(url_only.identifier, None);
    }

    #[test]
    fn phone_and_numeric_username_are_distinguished() {
        let psl = psl();
        let international = parse_record("+31 6 1234 5678:pw", &psl);
        assert_eq!(international.identifier_type(), "PHONE");
        assert_eq!(international.phone_normalized.as_deref(), Some("+31612345678"));

        let national = parse_record("(020) 123 4567:pw", &psl);
        assert_eq!(national.identifier_type(), "PHONE");
        assert_eq!(national.phone_normalized, None);
        assert!(national.notes.contains(&"phone_without_country_code"));

        let numeric = parse_record("12345:pw", &psl);
        assert_eq!(numeric.identifier_type(), "USERNAME");
        // A dotted username is not a hostname unless its last label is real.
        let dotted = parse_record("john.doe:pw", &psl);
        assert_eq!(dotted.identifier_type(), "USERNAME");
        assert_eq!(dotted.record_type, "USERNAME_PASSWORD");
    }

    #[test]
    fn email_edge_cases() {
        assert!(is_email("alice+tag@example.com"));
        assert!(is_email("Alice@Example.COM"));
        assert!(is_email("üser@exämple.com"));
        assert!(is_email("user@[192.0.2.1]"));
        assert!(!is_email("alice@"));
        assert!(!is_email("@example.com"));
        assert!(!is_email("alice@@example.com"));
        assert!(!is_email("a b@example.com"));
        assert!(!is_email("alice@localhost"));
    }

    #[test]
    fn unparsable_lines_are_preserved_and_flagged() {
        let psl = psl();
        for line in [
            "2026-12-26 12:00:01 INFO service started",
            "!!!",
            "just some prose about nothing",
        ] {
            let record = parse_record(line, &psl);
            assert_eq!(record.classification_status, "UNCLASSIFIED", "{line}");
            assert!(record.review_required(), "{line}");
        }
    }

    #[test]
    fn json_escaping_is_lossless() {
        let mut out = String::new();
        json_escape(&mut out, "a\"b\\c\nd\te\u{1}f");
        assert_eq!(out, "\"a\\\"b\\\\c\\nd\\te\\u0001f\"");
    }

    #[test]
    fn record_json_carries_the_schema_in_order() {
        let psl = psl();
        let record = parse_record("https://example.com:8443/l?q=1#f:user@example.com:pw", &psl);
        let json = record_json(7, 42, "corpus/a.txt", "raw line", &record);
        assert!(json.starts_with("{\"record_id\":7,\"record_type\":\"URL_EMAIL_PASSWORD\""));
        assert!(json.contains("\"source_line\":42"));
        assert!(json.contains("\"port\":8443"));
        assert!(json.contains("\"domain\":\"example.com\""));
        assert!(json.contains("\"email\":\"user@example.com\""));
        assert!(json.contains("\"password\":\"pw\""));
        assert!(json.ends_with("\"raw_record\":\"raw line\"}"));
        let mut names = Vec::new();
        for field in SCHEMA_FIELDS {
            names.push(format!("\"{}\":", field));
        }
        let mut position = 0usize;
        for name in names {
            let at = json[position..].find(&name).map(|offset| offset + position);
            match at {
                Some(index) => position = index,
                None => panic!("missing field {name} in {json}"),
            }
        }
    }

    #[test]
    fn duplicates_are_flagged_without_merging() {
        let psl = psl();
        let mut index = DuplicateIndex::default();
        let line = "user@example.com:pw";
        let record = parse_record(line, &psl);
        let first = index.record(1, line, &record, "f.txt");
        assert!(first.notes.is_empty());
        let second = index.record(2, line, &record, "f.txt");
        assert!(second.notes.contains(&"duplicate_exact"));
        assert_eq!(second.exact_of, Some(1));

        // Same account, different password: still a separate record.
        let other = parse_record("user@example.com:other", &psl);
        let third = index.record(3, "user@example.com:other", &other, "f.txt");
        assert!(third.notes.contains(&"duplicate_same_account"));
        assert!(!third.notes.contains(&"duplicate_exact"));

        // Same identifier on another domain.
        let a = parse_record("https://a.example.com:x@example.com:pw", &psl);
        index.record(4, "a", &a, "f.txt");
        let b = parse_record("https://b.example.org:x@example.com:pw", &psl);
        let findings = index.record(5, "b", &b, "f.txt");
        assert!(findings.notes.contains(&"identifier_seen_on_other_domain"), "{:?}", findings.notes);
    }
}

