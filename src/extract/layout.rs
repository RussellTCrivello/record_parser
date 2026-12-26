//! Stages 6–9 — layout analysis: find the structure of a line, place the
//! fields, detect the password boundary, and judge the result.
//!
//! Labelled fields are parsed by meaning (`URL=… | EMAIL=… | PASS=…`), then
//! delimiters are tried in a fixed order and accepted only when the resulting
//! fields actually validate.  Positional parsing is therefore a *hypothesis*
//! that has to survive classification, not a shortcut.

use super::psl::Psl;
use super::sanitize;
use super::tokens::{
    classify_phone, classify_token, is_email, is_url_scheme, looks_like_prose, normalise_phone,
    password_evidence, username_evidence, TokenKind,
};
use super::url::{looks_like_url, parse_url, UrlParts};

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
    /// Anything that is not `VALID`/`VALID_WITH_WARNINGS` needs a human: an
    /// `INVALID` record is a defect to look at, not a finished record.
    pub fn review_required(&self) -> bool {
        !matches!(self.classification_status, "VALID" | "VALID_WITH_WARNINGS")
    }

    /// A record is *storable* when it really is one of the six structures: it
    /// has exactly one primary identifier and a password.  Everything else --
    /// prose, a header, a lone URL, a bare identifier -- is counted and written
    /// to the rejects artifact instead of pretending to be a record.
    pub fn is_storable(&self) -> bool {
        self.reject_reason().is_none()
    }

    /// Why this line is not a record, or `None` when it is one.  The reasons
    /// are a fixed vocabulary so the summary stays auditable.
    pub fn reject_reason(&self) -> Option<&'static str> {
        if self.notes.contains(&"prose_password") {
            return Some("prose_password");
        }
        Some(match (self.url.is_some(), self.identifier.is_some(), self.password.is_some()) {
            (_, true, true) => return None,
            (_, true, false) => "no_password",
            (_, false, true) => "no_identifier",
            (true, false, false) => "url_only",
            (false, false, false) => "no_fields",
        })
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

/// Whether the password contains a spaced comment marker (` # note`,
/// ` // note`, ` -- note`) that looks like prose rather than a value.
fn password_holds_comment(password: &str) -> bool {
    for marker in [" #", " //", " -- "] {
        if let Some(at) = password.rfind(marker) {
            let tail = password[at + marker.len()..].trim();
            let word_like = tail.chars().all(|c| {
                c.is_alphanumeric() || matches!(c, ' ' | '.' | ',' | '-' | '\'' | '_')
            });
            if tail.len() >= 4 && word_like && tail.chars().any(|c| c.is_ascii_alphabetic()) {
                return true;
            }
        }
    }
    false
}

/// Whether the password contains a structural separator that is spaced like a
/// field boundary (` | `, `, `, ` ;`).
fn password_holds_separator(password: &str) -> bool {
    let bytes = password.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        if !matches!(byte, b'|' | b';' | b',') {
            continue;
        }
        let before = index.checked_sub(1).and_then(|at| bytes.get(at)).copied();
        let after = bytes.get(index + 1).copied();
        if before == Some(b' ') || before == Some(b'\t') || after == Some(b' ') || after == Some(b'\t') {
            return true;
        }
    }
    false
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
    // `https://example.com/login user@example.com secret` is not a user called
    // `https`: a scheme followed by `//` is always a URL, whatever delimiter
    // produced the split.
    if matches!(kind, TokenKind::Username)
        && is_url_scheme(identifier_text)
        && rest.first().map(|part| part.starts_with("//")).unwrap_or(false)
    {
        return None;
    }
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
    if !looks_like_url(text, psl) && !starts_with_scheme(text) {
        // A URL that is malformed (a space in the host, an unclosed bracket)
        // is still a URL to every reader: keep it, flag it, never reinterpret
        // it as a username.
        return None;
    }
    let parsed = parse_url(text, psl);
    notes.extend(parsed.notes.iter().copied());
    Some(parsed)
}

/// Whether the text begins with a known `scheme://`.
fn starts_with_scheme(text: &str) -> bool {
    match text.split_once("://") {
        Some((scheme, _)) => is_url_scheme(scheme),
        None => false,
    }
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
            TokenKind::Phone => match normalise_phone(value) {
                Some(normalised) => phone_normalized = Some(normalised),
                None => match classify_phone(value) {
                    // International, but not a length E.164 allows.
                    Some(true) => notes.push("invalid_phone"),
                    Some(false) => notes.push("phone_without_country_code"),
                    None => notes.push("invalid_phone"),
                },
            },
            TokenKind::Username => {}
            _ => {}
        }
    }
    if let Some(ref password) = password {
        if password.is_empty() {
            notes.push("empty_password");
        } else {
            if password.starts_with([' ', '\t']) || password.ends_with([' ', '\t']) {
                // Preserved exactly; flagged so a reader knows the bytes are real.
                notes.push("password_edge_whitespace");
            }
            // `pw |`, `pw, 2024-01-01`, `pw ; x`: a structural separator next to
            // a space inside the password means a field boundary is hiding
            // there.  The bytes stay; the record asks for a human.
            if password_holds_separator(password) {
                notes.push("password_contains_delimiter");
            }
            // `pw # old login` reads as a comment, but the bytes are the
            // password: nothing is removed here, the record says what it saw.
            if password_holds_comment(password) {
                notes.push("trailing_comment_suspected");
            }
        }
    }
    // Evidence, not hope: a bare word on either side is reported, and a prose
    // password next to a username-shaped identifier means the line is far more
    // likely to be a log message than an account.  A strong identifier (email
    // or telephone) always keeps its password, prose or not.
    if let Some((TokenKind::Username, ref name)) = identifier {
        if !username_evidence(name) {
            if let Some(ref password) = password {
                if looks_like_prose(password) {
                    notes.push("prose_password");
                } else if !password_evidence(password) {
                    notes.push("weak_identifier_evidence");
                }
            }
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
    let ambiguous = notes
        .iter()
        .any(|note| matches!(*note, "multiple_identifiers" | "password_contains_delimiter"));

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
                | "weak_identifier_evidence"
                | "trailing_comment_suspected"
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
///
/// The line is first read as it stands.  Only when that reading is not already
/// a clean, storable record does the engine consider the harmonised readings
/// the sanitiser offers (row numbers, timestamps, log levels, bullets,
/// wrappers, dangling separators) and keep the best-scoring one.  Data that was
/// already understood is therefore never rewritten, and every removal that is
/// accepted is named in `validation_notes`.
pub fn parse_record(line: &str, psl: &Psl) -> ParsedRecord {
    let line = line.trim_end_matches(['\r', '\n']);
    if line.trim().is_empty() {
        let mut record = finish(None, None, None, "empty", vec!["empty_record"]);
        record.classification_status = "UNCLASSIFIED";
        record.validation_status = "UNCLASSIFIED";
        return record;
    }

    let direct = analyse(line, psl);
    if direct.is_storable() && !direct.review_required() {
        return direct;
    }

    let mut best = direct;
    let mut best_rank = rank(&best, 0);
    for candidate in sanitize::candidates(line) {
        if candidate.text == line {
            continue;
        }
        let mut record = analyse(candidate.text, psl);
        let candidate_rank = rank(&record, candidate.cost);
        if candidate_rank > best_rank {
            record.notes.extend_from_slice(candidate.notes.as_slice());
            record.notes.sort_unstable();
            record.notes.dedup();
            best = record;
            best_rank = candidate_rank;
        }
    }
    best
}

/// How good a reading is.  Structure first (a storable record beats a partial
/// one), then how clean the verdict is, then how few notes it needed, and only
/// then how much context had to be removed to get there.
fn rank(record: &ParsedRecord, cost: u32) -> i64 {
    let mut score: i64 = match (record.identifier.is_some(), record.password.is_some()) {
        (true, true) => 100_000,
        (true, false) => 10_000,
        (false, true) => 1_000,
        (false, false) => 0,
    };
    score += match record.classification_status {
        "VALID" => 20_000,
        "VALID_WITH_WARNINGS" => 15_000,
        "INVALID" => 5_000,
        _ => 0,
    };
    if record.reject_reason().is_some() {
        score -= 50_000;
    }
    score -= (record.notes.len() as i64) * 200;
    score -= cost as i64;
    score
}

/// Read one text as a record: labels first, then delimiters by structural
/// validity, then whitespace.  This is the layout stage proper.
fn analyse(line: &str, psl: &Psl) -> ParsedRecord {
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

    // Nothing could be classified.  A line that is a single field is still
    // information -- it is kept as an identifier with no password, so the reason
    // recorded for it says `no_password` rather than "nothing at all".
    let single = line.trim();
    let single_token = match classify_token(single, psl) {
        kind @ (TokenKind::Email | TokenKind::Phone | TokenKind::Username) => Some((kind, single.to_string())),
        _ => None,
    };
    let mut record = match single_token {
        Some(identifier) => finish(None, Some(identifier), None, "single_field", vec!["unparsable_structure"]),
        None => finish(None, None, None, "unparsable", vec!["unparsable_structure"]),
    };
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

