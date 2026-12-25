use std::collections::HashSet;

use regex::Regex;

use crate::util::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Cat {
    Url,
    Domain,
    Ipv4,
    Ipv6,
    Email,
    Username,
    Password,
    Port,
    NumericalId,
    AccountId,
    Timestamp,
    Token,
    ApiKey,
    AccessToken,
    PasswordHash,
    Phone,
    Metadata,
    Unknown,
}

impl Cat {
    pub fn code(self) -> i32 {
        match self {
            Cat::Url => 1, Cat::Domain => 2, Cat::Ipv4 => 3, Cat::Ipv6 => 4,
            Cat::Email => 5, Cat::Username => 6, Cat::Password => 7, Cat::Port => 8,
            Cat::NumericalId => 9, Cat::AccountId => 10, Cat::Timestamp => 11,
            Cat::Token => 12, Cat::ApiKey => 13, Cat::AccessToken => 14,
            Cat::PasswordHash => 15, Cat::Phone => 16, Cat::Metadata => 17,
            Cat::Unknown => 0,
        }
    }

    pub fn from_code(c: i32) -> Cat {
        match c {
            1 => Cat::Url, 2 => Cat::Domain, 3 => Cat::Ipv4, 4 => Cat::Ipv6,
            5 => Cat::Email, 6 => Cat::Username, 7 => Cat::Password, 8 => Cat::Port,
            9 => Cat::NumericalId, 10 => Cat::AccountId, 11 => Cat::Timestamp,
            12 => Cat::Token, 13 => Cat::ApiKey, 14 => Cat::AccessToken,
            15 => Cat::PasswordHash, 16 => Cat::Phone, 17 => Cat::Metadata,
            _ => Cat::Unknown,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Cat::Url => "url", Cat::Domain => "domain", Cat::Ipv4 => "ipv4",
            Cat::Ipv6 => "ipv6", Cat::Email => "email", Cat::Username => "username",
            Cat::Password => "password", Cat::Port => "port",
            Cat::NumericalId => "numerical_id", Cat::AccountId => "account_id",
            Cat::Timestamp => "timestamp", Cat::Token => "token",
            Cat::ApiKey => "api_key", Cat::AccessToken => "access_token",
            Cat::PasswordHash => "password_hash", Cat::Phone => "phone",
            Cat::Metadata => "metadata", Cat::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Option<Cat> {
        let all = [
            Cat::Url, Cat::Domain, Cat::Ipv4, Cat::Ipv6, Cat::Email, Cat::Username,
            Cat::Password, Cat::Port, Cat::NumericalId, Cat::AccountId, Cat::Timestamp,
            Cat::Token, Cat::ApiKey, Cat::AccessToken, Cat::PasswordHash, Cat::Phone,
            Cat::Metadata, Cat::Unknown,
        ];
        all.into_iter().find(|c| c.as_str() == s.to_ascii_lowercase())
    }

    pub fn is_sensitive(self) -> bool {
        matches!(
            self,
            Cat::Password | Cat::Token | Cat::ApiKey | Cat::AccessToken | Cat::PasswordHash
        )
    }

    pub fn is_host(self) -> bool {
        matches!(self, Cat::Url | Cat::Domain | Cat::Ipv4 | Cat::Ipv6)
    }

    pub fn is_identity(self) -> bool {
        matches!(self, Cat::Email | Cat::Username | Cat::Phone | Cat::AccountId)
    }
}

#[derive(Clone, Debug)]
pub struct Candidate {
    pub category: Cat,
    pub confidence: u16,
    pub method: &'static str,
    pub alternatives: Vec<(Cat, u16)>,
}

fn cand(category: Cat, confidence: u16, method: &'static str) -> Candidate {
    Candidate { category, confidence, method, alternatives: Vec::new() }
}

pub trait Recognizer: Send + Sync {
    fn recognize(&self, value: &str) -> Vec<Candidate>;
}

pub struct Patterns {
    pub url_scheme: Regex,
    pub url_bare: Regex,
    pub url_scheme_unicode: Regex,
    pub url_bare_unicode: Regex,
    pub ipv6_span: Regex,
    pub email: Regex,
    pub email_unicode: Regex,
    pub domain: Regex,
    pub domain_unicode: Regex,
    pub bracket: Regex,
    pub port_colon: Regex,
    pub ipv4: Regex,
    pub ipv6_literal: Regex,
    pub phone: Regex,
    pub digits: Regex,
    pub iso_ts: Regex,
    pub jwt: Regex,
    pub aws: Regex,
    pub gh: Regex,
    pub sk: Regex,
    pub slack: Regex,
    pub google: Regex,
    pub hash_prefix: Regex,
    pub kv_label: Regex,
}

impl Patterns {
    pub fn new() -> Result<Patterns> {
        let host_ascii = r"(?:\[[0-9A-Fa-f:.]+\]|(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})";
        let host_unicode = r"(?:\[[0-9A-Fa-f:.]+\]|(?:[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?\.)+\p{L}{2,}|\d{1,3}(?:\.\d{1,3}){3})";
        let tail = r#"(?:/[^\s,;|"'\\:=?]*)?(?:\?[^\s,;|"'\\]*)?"#;
        Ok(Patterns {
            url_scheme: Regex::new(&format!(r"(?:[A-Za-z][A-Za-z0-9+.\-]*://|www\.){}(?::\d{{1,5}})?{}", host_ascii, tail))?,
            url_bare: Regex::new(&format!(r"{}{}", host_ascii, tail))?,
            url_scheme_unicode: Regex::new(&format!(r"(?:[A-Za-z][A-Za-z0-9+.\-]*://|www\.){}(?::\d{{1,5}})?{}", host_unicode, tail))?,
            url_bare_unicode: Regex::new(&format!(r"{}{}", host_unicode, tail))?,
            ipv6_span: Regex::new(r"(?:[0-9A-Fa-f]{1,4}:){2,}[0-9A-Fa-f:.]*")?,
            email: Regex::new(r"^[^\s@]+@[^\s@]+\.[A-Za-z]{2,}$")?,
            email_unicode: Regex::new(r"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$")?,
            domain: Regex::new(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}$")?,
            domain_unicode: Regex::new(r"^(?:[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?\.)+\p{L}{2,}$")?,
            bracket: Regex::new(r"\[[^\]]*\]")?,
            port_colon: Regex::new(r":\d{1,5}(?:\D|$)")?,
            ipv4: Regex::new(r"^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?$")?,
            ipv6_literal: Regex::new(r"^\[?([0-9A-Fa-f:.]+)\]?(?::(\d{1,5}))?$")?,
            phone: Regex::new(
                r"(?i)^\+?\(?[0-9][0-9\-\s().]{6,30}(?:\s*(?:x|ext\.?|extension|#)\s*\d{1,6})?$",
            )?,
            digits: Regex::new(r"^\d{1,19}$")?,
            iso_ts: Regex::new(r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}.*)?$")?,
            jwt: Regex::new(r"^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")?,
            aws: Regex::new(r"^AKIA[0-9A-Z]{16}$")?,
            gh: Regex::new(r"^(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})$")?,
            sk: Regex::new(r"^sk-[A-Za-z0-9_-]{16,}$")?,
            slack: Regex::new(r"^xox[baprs]-[A-Za-z0-9-]{10,}$")?,
            google: Regex::new(r"^AIza[0-9A-Za-z_-]{35}$")?,
            hash_prefix: Regex::new(r"^\$(?:2[aby]|argon2|[156])\$")?,
            kv_label: Regex::new(r"(?:^|[|;,\s])([A-Za-z_][A-Za-z0-9_.\-]*)\s*=\s*")?,
        })
    }
}

pub const KNOWN_LABELS: &[&str] = &[
    "url", "uri", "host", "hostname", "domain", "site", "website", "ip", "ipv4", "ipv6",
    "email", "mail", "user", "username", "login", "account", "account_id", "id", "uid",
    "pass", "password", "pwd", "passwd", "secret", "hash", "password_hash", "api_key",
    "apikey", "key", "token", "access_token", "refresh_token", "oauth_token", "bearer",
    "session", "session_id", "cookie", "port", "phone", "status", "method", "auth_method",
    "source", "source_id", "created", "expires", "expiry", "timestamp", "service", "app",
    "protocol", "path", "endpoint", "note", "metadata",
    "name", "full_name", "first_name", "last_name", "surname", "display_name",
    "customer", "contact", "applicant",
];

const PASSWORD_LABELS: &[&str] = &["pass", "password", "pwd", "passwd", "secret", "credential"];
const ID_LABELS: &[&str] = &["id", "uid", "account_id", "source_id", "record_id"];
const TIME_LABELS: &[&str] = &["created", "expires", "expiry", "timestamp", "date"];
const META_LABELS: &[&str] = &[
    "status", "method", "auth_method", "source", "service", "app", "protocol", "note",
    "metadata", "path", "endpoint", "account",
];
const NAME_LABELS: &[&str] = &[
    "name", "full_name", "fullname", "first_name", "firstname", "last_name", "lastname",
    "surname", "display_name", "customer", "contact", "applicant",
];

#[derive(Clone, Debug)]
pub struct Token {
    pub value: String,
    pub label: Option<String>,
    pub quoted: bool,
}

#[derive(Clone, Debug)]
pub struct Tokenization {
    pub tokens: Vec<Token>,
    pub format: &'static str,
    pub delimiters: Vec<&'static str>,
    pub boundary_ambiguous: bool,
    pub warnings: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Delim {
    Pipe, Semi, Tab, Comma, MultiSpace, Colon, Equals, Slash, Backslash, Space,
}

impl Delim {
    fn name(self) -> &'static str {
        match self {
            Delim::Pipe => "pipe", Delim::Semi => "semicolon", Delim::Tab => "tab",
            Delim::Comma => "comma", Delim::MultiSpace => "multi_space",
            Delim::Colon => "colon", Delim::Equals => "equals", Delim::Slash => "slash",
            Delim::Backslash => "backslash", Delim::Space => "space",
        }
    }
    fn weight(self) -> f64 {
        match self {
            Delim::Pipe => 1.0, Delim::Semi => 0.95, Delim::Tab => 0.95,
            Delim::Comma => 0.90, Delim::MultiSpace => 0.85, Delim::Colon => 0.60,
            Delim::Equals => 0.50, Delim::Slash => 0.35, Delim::Backslash => 0.30,
            Delim::Space => 0.20,
        }
    }
    fn all() -> [Delim; 10] {
        [Delim::Pipe, Delim::Semi, Delim::Tab, Delim::Comma, Delim::MultiSpace,
         Delim::Colon, Delim::Equals, Delim::Slash, Delim::Backslash, Delim::Space]
    }
}

fn protected_mask(raw: &str, p: &Patterns) -> Vec<bool> {
    let b = raw.as_bytes();
    let mut mask = vec![false; b.len()];
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'"' || b[i] == b'\'' {
            let q = b[i];
            let start = i;
            let mut j = i + 1;
            while j < b.len() {
                if b[j] == b'\\' && j + 1 < b.len() {
                    j += 2;
                    continue;
                }
                if b[j] == q {
                    j += 1;
                    break;
                }
                j += 1;
            }
            for k in start..j.min(b.len()) {
                mask[k] = true;
            }
            i = j;
            continue;
        }
        i += 1;
    }
    // Fast paths: skip regex automata whose trigger bytes are absent.
    // Brackets need '['; IPv6 spans need ':'; URLs need '.' (host) or
    // ':'/'/' (scheme/path). Most lines lack some of these.
    if raw.contains('[') {
        for m in p.bracket.find_iter(raw) {
            for k in m.start()..m.end() {
                mask[k] = true;
            }
        }
    }
    if raw.contains('.') || raw.contains('/') || raw.contains(':') {
        // Unicode automata are more expensive; ASCII records use the ASCII set.
        let url_res: [&Regex; 2] = if raw.is_ascii() {
            [&p.url_scheme, &p.url_bare]
        } else {
            [&p.url_scheme_unicode, &p.url_bare_unicode]
        };
        for re in url_res {
            for m in re.find_iter(raw) {
                for k in m.start()..m.end() {
                    mask[k] = true;
                }
            }
        }
    }
    if raw.contains(':') {
        for m in p.ipv6_span.find_iter(raw) {
            for k in m.start()..m.end() {
                mask[k] = true;
            }
        }
    }
    // Timestamps must survive delimiter detection: ':' and '/' are
    // otherwise high-value splitters that shatter ISO/CLF/date values.
    if raw.contains('-') {
        for m in iso_span().find_iter(raw) {
            for k in m.start()..m.end() {
                mask[k] = true;
            }
        }
    }
    if raw.contains('/') {
        for m in slash_span().find_iter(raw) {
            for k in m.start()..m.end() {
                mask[k] = true;
            }
        }
        if raw.contains(':') {
            for m in clf_span().find_iter(raw) {
                for k in m.start()..m.end() {
                    mask[k] = true;
                }
            }
        }
    }
    if raw.contains('-') {
        for m in uuid_span().find_iter(raw) {
            for k in m.start()..m.end() {
                mask[k] = true;
            }
        }
    }
    if raw.bytes().any(|b| b.is_ascii_digit()) {
        for m in phone_span().find_iter(raw) {
            for k in m.start()..m.end() {
                mask[k] = true;
            }
        }
    }
    mask
}

fn positions(kind: Delim, raw: &str, mask: &[bool]) -> Vec<(usize, usize)> {
    let b = raw.as_bytes();
    let mut out = Vec::new();
    if kind == Delim::MultiSpace {
        let mut i = 0;
        while i < b.len() {
            if b[i] == b' ' && !mask[i] {
                let start = i;
                while i < b.len() && b[i] == b' ' {
                    i += 1;
                }
                if i - start >= 2 {
                    out.push((start, i));
                }
            } else {
                i += 1;
            }
        }
        return out;
    }
    let ch: u8 = match kind {
        Delim::Pipe => b'|', Delim::Semi => b';', Delim::Tab => b'\t',
        Delim::Comma => b',', Delim::Colon => b':', Delim::Equals => b'=',
        Delim::Slash => b'/', Delim::Backslash => b'\\', Delim::Space => b' ',
        Delim::MultiSpace => unreachable!(),
    };
    for i in 0..b.len() {
        if b[i] != ch || mask[i] {
            continue;
        }
        if kind == Delim::Equals {
            if (i + 1 < b.len() && b[i + 1] == b'=') || (i > 0 && b[i - 1] == b'=') {
                continue;
            }
            if i + 1 == b.len() && i >= 8 && raw[..i].bytes().all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/') {
                continue;
            }
        }
        out.push((i, i + 1));
    }
    out
}

fn unquote(chunk: &str) -> (String, bool) {
    let text = chunk.trim();
    let bytes = text.as_bytes();
    if bytes.len() >= 2 && (bytes[0] == b'"' || bytes[0] == b'\'') && bytes[bytes.len() - 1] == bytes[0] {
        let inner = &text[1..text.len() - 1];
        let mut out = String::new();
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(n) = chars.next() {
                    out.push(n);
                }
            } else {
                out.push(c);
            }
        }
        (out, true)
    } else {
        (text.to_string(), false)
    }
}

fn parse_json_pairs(raw: &str) -> Option<Vec<(String, String)>> {
    let b = raw.as_bytes();
    let mut i = 0;
    let skip = |i: &mut usize| {
        while *i < b.len() && b[*i].is_ascii_whitespace() {
            *i += 1;
        }
    };
    skip(&mut i);
    if i >= b.len() || b[i] != b'{' {
        return None;
    }
    i += 1;
    let mut pairs = Vec::new();
    loop {
        skip(&mut i);
        if i >= b.len() || b[i] == b'}' {
            break;
        }
        if b[i] != b'"' {
            return None;
        }
        let (key, ni) = parse_json_string(b, i)?;
        i = ni;
        skip(&mut i);
        if i >= b.len() || b[i] != b':' {
            return None;
        }
        i += 1;
        skip(&mut i);
        let value;
        if i < b.len() && b[i] == b'"' {
            let (v, ni2) = parse_json_string(b, i)?;
            value = v;
            i = ni2;
        } else {
            let start = i;
            while i < b.len() && b[i] != b',' && b[i] != b'}' {
                i += 1;
            }
            value = raw[start..i].trim().to_string();
        }
        pairs.push((key, value));
        skip(&mut i);
        if i < b.len() && b[i] == b',' {
            i += 1;
            continue;
        }
        break;
    }
    if pairs.is_empty() { None } else { Some(pairs) }
}

fn parse_json_string(b: &[u8], mut i: usize) -> Option<(String, usize)> {
    i += 1;
    let mut out = String::new();
    while i < b.len() {
        match b[i] {
            b'"' => return Some((out, i + 1)),
            b'\\' if i + 1 < b.len() => {
                let esc = b[i + 1];
                let (ch, consumed): (char, usize) = match esc {
                    b'n' => ('\n', 2),
                    b't' => ('\t', 2),
                    b'r' => ('\r', 2),
                    b'b' => ('\u{8}', 2),
                    b'f' => ('\u{c}', 2),
                    b'u' => {
                        // \uXXXX, with surrogate-pair combining. Malformed or
                        // out-of-range escapes decode to U+FFFD rather than
                        // failing the whole record -- this is a best-effort
                        // tokenizer for hostile text, not a strict parser.
                        let hex4 = |at: usize| -> Option<u32> {
                            if at + 4 > b.len() { return None; }
                            u32::from_str_radix(std::str::from_utf8(&b[at..at + 4]).ok()?, 16).ok()
                        };
                        match hex4(i + 2) {
                            Some(hi) if (0xD800..0xDC00).contains(&hi) => {
                                if b.get(i + 6) == Some(&b'\\') && b.get(i + 7) == Some(&b'u') {
                                    if let Some(lo) = hex4(i + 8) {
                                        if (0xDC00..0xE000).contains(&lo) {
                                            let cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                                            (char::from_u32(cp).unwrap_or('\u{fffd}'), 12)
                                        } else { ('\u{fffd}', 6) }
                                    } else { ('\u{fffd}', 6) }
                                } else { ('\u{fffd}', 6) }
                            }
                            Some(cp) => (char::from_u32(cp).unwrap_or('\u{fffd}'), 6),
                            None => ('\u{fffd}', 2),
                        }
                    }
                    c => (c as char, 2),
                };
                out.push(ch);
                i += consumed;
            }
            _ => {
                // Decode a full UTF-8 char, not a single byte: pushing bytes
                // as chars mangles every multi-byte sequence. The input was
                // already validated as UTF-8 upstream, so a failure here just
                // skips one byte defensively.
                match std::str::from_utf8(&b[i..]) {
                    Ok(s) => {
                        let ch = s.chars().next()?;
                        out.push(ch);
                        i += ch.len_utf8();
                    }
                    Err(e) => {
                        // valid_up_to() guarantees &b[i..i+valid] is valid
                        // UTF-8, so the safe from_utf8 on that prefix succeeds.
                        let valid = e.valid_up_to();
                        if valid > 0 {
                            if let Ok(s) = std::str::from_utf8(&b[i..i + valid]) {
                                if let Some(ch) = s.chars().next() {
                                    out.push(ch);
                                    i += ch.len_utf8();
                                    continue;
                                }
                            }
                            i += valid;
                        } else {
                            i += 1;
                        }
                    }
                }
            }
        }
    }
    None
}

fn parse_xml_pairs(raw: &str) -> Option<Vec<(String, String)>> {
    let mut pairs = Vec::new();
    let mut rest = raw;
    while let Some(open) = rest.find('<') {
        rest = &rest[open + 1..];
        if rest.starts_with('?') || rest.starts_with('!') || rest.starts_with('/') {
            continue;
        }
        let end = rest.find('>')?;
        let tag_full = &rest[..end];
        let tag = tag_full.split_whitespace().next().unwrap_or("").trim_end_matches('/');
        if tag.is_empty() || tag_full.ends_with('/') {
            continue;
        }
        rest = &rest[end + 1..];
        let close = format!("</{}>", tag);
        let close_pos = rest.find(&close)?;
        let text = &rest[..close_pos];
        if !text.trim().is_empty() {
            pairs.push((tag.to_string(), text.trim().to_string()));
        }
        rest = &rest[close_pos + close.len()..];
    }
    if pairs.is_empty() { None } else { Some(pairs) }
}

fn csv_tokens(raw: &str, delimiter: u8) -> Option<Vec<Token>> {
    let mut rdr = csv::ReaderBuilder::new()
        .delimiter(delimiter)
        .has_headers(false)
        .from_reader(raw.as_bytes());
    let mut out = Vec::new();
    for record in rdr.records() {
        let record = record.ok()?;
        for field in record.iter() {
            out.push(Token { value: field.to_string(), label: None, quoted: raw.contains('"') });
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

pub fn tokenize(raw: &str, p: &Patterns) -> Tokenization {
    let mask = protected_mask(raw, p);
    let trimmed = raw.trim_start_matches('\u{feff}').trim_start();

    if trimmed.starts_with('{') {
        if let Some(pairs) = parse_json_pairs(raw) {
            let tokens = pairs.into_iter()
                .map(|(k, v)| Token { value: v, label: Some(k), quoted: false })
                .collect();
            return Tokenization {
                tokens, format: "structured_json", delimiters: vec!["structured"],
                boundary_ambiguous: false, warnings: vec![],
            };
        }
    }
    if trimmed.starts_with('<') {
        if let Some(pairs) = parse_xml_pairs(raw) {
            let tokens = pairs.into_iter()
                .map(|(k, v)| Token { value: v, label: Some(k), quoted: false })
                .collect();
            return Tokenization {
                tokens, format: "structured_xml", delimiters: vec!["structured"],
                boundary_ambiguous: false, warnings: vec![],
            };
        }
    }
    if raw.contains('"') {
        let delim = if raw.contains('\t') && !raw.contains(',') { b'\t' } else { b',' };
        if let Some(tokens) = csv_tokens(raw, delim) {
            return Tokenization {
                tokens,
                format: if delim == b'\t' { "structured_tsv" } else { "structured_csv" },
                delimiters: vec![if delim == b'\t' { "tab" } else { "comma" }],
                boundary_ambiguous: false,
                warnings: vec![],
            };
        }
    }

    // key=value records
    let kv_matches: Vec<(usize, usize, String)> = p.kv_label.find_iter(raw)
        .filter(|m| !(m.start()..m.end()).any(|k| mask[k]))
        .filter_map(|m| {
            let caps = p.kv_label.captures(m.as_str())?;
            Some((m.start(), m.end(), caps.get(1)?.as_str().to_string()))
        })
        .collect();
    if !kv_matches.is_empty()
        && kv_matches.iter().any(|(_, _, l)| KNOWN_LABELS.contains(&l.to_ascii_lowercase().as_str()))
    {
        let mut tokens = Vec::new();
        for idx in 0..kv_matches.len() {
            let (_, start, label) = &kv_matches[idx];
            let end = if idx + 1 < kv_matches.len() { kv_matches[idx + 1].0 } else { raw.len() };
            let chunk = raw[*start..end].trim_end_matches(|c: char| c.is_whitespace() || "|;,".contains(c));
            let (value, quoted) = unquote(chunk);
            tokens.push(Token { value, label: Some(label.clone()), quoted });
        }
        return Tokenization {
            tokens, format: "key_value", delimiters: vec!["equals"],
            boundary_ambiguous: false, warnings: vec![],
        };
    }

    // delimiter detection (fast path: skip kinds whose byte is absent)
    let mut stats: Vec<(Delim, f64, Vec<(usize, usize)>)> = Vec::new();
    for kind in Delim::all() {
        let present = match kind {
            Delim::Pipe => raw.contains('|'),
            Delim::Semi => raw.contains(';'),
            Delim::Tab => raw.contains('\t'),
            Delim::Comma => raw.contains(','),
            Delim::MultiSpace => raw.contains("  "),
            Delim::Colon => raw.contains(':'),
            Delim::Equals => raw.contains('='),
            Delim::Slash => raw.contains('/'),
            Delim::Backslash => raw.contains('\\'),
            Delim::Space => raw.contains(' '),
        };
        if !present {
            continue;
        }
        let pos = positions(kind, raw, &mask);
        if !pos.is_empty() {
            stats.push((kind, kind.weight(), pos));
        }
    }
    let mut warnings = Vec::new();
    let mut boundary_ambiguous = false;

    if stats.is_empty() {
        let (value, quoted) = unquote(raw);
        return Tokenization {
            tokens: vec![Token { value, label: None, quoted }],
            format: "single_field", delimiters: vec![], boundary_ambiguous, warnings,
        };
    }

    let best = stats.iter()
        .max_by(|a, b| {
            let sa = a.1 * ((a.2.len() + 1).min(12) as f64) - if a.2.len() > 8 { 0.15 } else { 0.0 };
            let sb = b.1 * ((b.2.len() + 1).min(12) as f64) - if b.2.len() > 8 { 0.15 } else { 0.0 };
            sa.partial_cmp(&sb).unwrap()
        })
        .unwrap();

    let mut strong: Vec<(usize, usize)> = Vec::new();
    let mut strong_kinds: Vec<&'static str> = Vec::new();
    for (kind, weight, pos) in &stats {
        if *weight >= 0.60 {
            if !strong_kinds.contains(&kind.name()) {
                strong_kinds.push(kind.name());
            }
            strong.extend(pos.iter().copied());
        }
    }
    strong.sort();
    strong.dedup();
    let mixed_fields = strong.len() + 1;
    let (chosen, delims): (Vec<(usize, usize)>, Vec<&'static str>) = if strong_kinds.len() >= 2
        && mixed_fields > best.2.len() + 1
        && mixed_fields <= 8
        && strong.len() <= 6
    {
        warnings.push("mixed delimiter types; boundaries inferred from their union".to_string());
        boundary_ambiguous = true;
        (strong, strong_kinds)
    } else {
        if best.0 == Delim::Colon && p.port_colon.is_match(raw) {
            boundary_ambiguous = true;
            warnings.push("colon may be a port separator rather than a field boundary".to_string());
        }
        if best.0 == Delim::Space {
            boundary_ambiguous = true;
            warnings.push("single-space boundaries are weak evidence".to_string());
        }
        (best.2.clone(), vec![best.0.name()])
    };

    let mut tokens = Vec::new();
    let mut cursor = 0;
    let mut chunks: Vec<&str> = Vec::new();
    for (start, end) in &chosen {
        chunks.push(&raw[cursor..*start]);
        cursor = *end;
    }
    chunks.push(&raw[cursor..]);

    for chunk in &chunks {
        let (mut value, quoted) = unquote(*chunk);
        let mut label = None;
        if let Some(pos) = value.find('=') {
            let left = &value[..pos];
            if !left.is_empty() && left.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c)) {
                label = Some(left.to_string());
                value = value[pos + 1..].to_string();
            }
        }
        if value.is_empty() && chunks.len() > 1 {
            warnings.push("empty field produced by delimiter splitting".to_string());
            continue;
        }
        tokens.push(Token { value, label, quoted });
    }
    if tokens.is_empty() {
        let (value, quoted) = unquote(raw);
        tokens.push(Token { value, label: None, quoted });
    }
    if tokens.len() > 8 {
        boundary_ambiguous = true;
        warnings.push("unusually high field count; boundaries may be over-split".to_string());
    }
    if boundary_ambiguous {
        warnings.push("original delimiters preserved in provenance".to_string());
    }
    let format = if tokens.len() == 1 {
        "single_field"
    } else if delims.len() > 1 {
        "mixed_delimited"
    } else {
        "delimited"
    };
    Tokenization { tokens, format, delimiters: delims, boundary_ambiguous, warnings }
}

fn entropy(s: &str) -> f64 {
    // ASCII fast path with a stack array (no HashMap allocation per
    // token); Unicode falls back to the map.
    if s.is_ascii() {
        let mut counts = [0u32; 128];
        for &b in s.as_bytes() {
            counts[b as usize] += 1;
        }
        let n = s.len() as f64;
        if n == 0.0 {
            return 0.0;
        }
        return -counts
            .iter()
            .filter(|&&k| k > 0)
            .map(|&k| { let p = k as f64 / n; p * p.log2() })
            .sum::<f64>();
    }
    let mut counts = std::collections::HashMap::new();
    for c in s.chars() {
        *counts.entry(c).or_insert(0u32) += 1;
    }
    let n = s.chars().count() as f64;
    -counts.values()
        .map(|&k| { let p = k as f64 / n; p * p.log2() })
        .sum::<f64>()
}

fn basic_candidates(value: &str, label: Option<&str>, p: &Patterns) -> Vec<Candidate> {
    let v = value.trim();
    let mut out = Vec::new();
    let lab = label.map(|l| l.to_ascii_lowercase());

    if let Some(ref l) = lab {
        if PASSWORD_LABELS.contains(&l.as_str()) {
            out.push(cand(Cat::Password, 950, "explicit_label"));
        } else if l == "email" || l == "mail" {
            if is_email_like(v, p) { out.push(cand(Cat::Email, 960, "explicit_label")); }
        } else if l == "port" {
            if is_digits_fast(v, p) { out.push(cand(Cat::Port, 950, "explicit_label")); }
        } else if ID_LABELS.contains(&l.as_str()) {
            if is_digits_fast(v, p) { out.push(cand(Cat::NumericalId, 900, "explicit_label")); }
        } else if l == "api_key" || l == "apikey" || l == "key" {
            out.push(cand(Cat::ApiKey, 900, "explicit_label"));
        } else if l.contains("token") || l == "bearer" {
            out.push(cand(Cat::AccessToken, 900, "explicit_label"));
        } else if l.contains("hash") {
            out.push(cand(Cat::PasswordHash, 900, "explicit_label"));
        } else if TIME_LABELS.contains(&l.as_str()) {
            out.push(cand(Cat::Timestamp, 800, "explicit_label"));
        } else if NAME_LABELS.contains(&l.as_str()) {
            let mut c = cand(Cat::Metadata, 860, "name_label");
            c.alternatives.push((Cat::Username, 300));
            out.push(c);
        } else if META_LABELS.contains(&l.as_str()) {
            out.push(cand(Cat::Metadata, 780, "explicit_label"));
        } else if l == "url" || l == "uri" || l == "website" {
            // content recognizer below still applies
        }
    }

    // Fast paths: each regex is gated on bytes/prefixes it requires, so
    // most tokens skip most automata. Results are identical (a regex
    // cannot match when its required trigger is absent).
    if v.contains('.') && v.as_bytes().first().map(|b| b.is_ascii_digit()).unwrap_or(false) {
        if let Some(m) = p.ipv4.captures(v) {
            if valid_ipv4(m.get(1).map(|x| x.as_str()).unwrap_or("")) {
                out.push(cand(Cat::Ipv4, 990, "ipv4_literal"));
            }
        }
    }
    if v.contains(':') {
        if let Some(m) = p.ipv6_literal.captures(v) {
            let addr = m.get(1).map(|x| x.as_str()).unwrap_or("");
            if addr.matches(':').count() >= 2 && valid_ipv6(addr) {
                let mut c = cand(Cat::Ipv6, 990, "ipv6_literal");
                c.alternatives.push((Cat::Port, 20));
                out.push(c);
            }
        }
    }
    if v.contains('@') && is_email_like(v, p) {
        let mut c = cand(Cat::Email, 980, "email_regex");
        c.alternatives.push((Cat::Username, 350));
        out.push(c);
    }
    let domain_match = if v.contains('.') {
        if v.is_ascii() {
            p.domain.is_match(v)
        } else {
            p.domain_unicode.is_match(v)
        }
    } else {
        false
    };
    if domain_match {
        let mut c = cand(Cat::Domain, 900, "domain_regex");
        c.alternatives.push((Cat::Url, 250));
        out.push(c);
    }
    let has_scheme = v.contains("://") || v.to_ascii_lowercase().starts_with("www.");
    let has_path = v.contains('/');
    if has_scheme || has_path {
        if let Some(host) = extract_host(v) {
            // A host must look like one: dotted name, bracketed IPv6, or
            // an explicit scheme (http://localhost/...). Keeps slash
            // dates like 01/02/2024 from reading as URLs.
            if has_scheme || host.contains('.') || host.starts_with('[') {
                let mut c = cand(Cat::Url, if has_scheme { 940 } else { 780 }, "url_parse");
                c.alternatives.push((Cat::Domain, 400));
                out.push(c);
            }
            let _ = host;
        }
    }
    if v.len() >= 10 && v.contains('-') && p.iso_ts.is_match(v) && parse_timestamp_any(v).is_some() {
        let mut c = cand(Cat::Timestamp, 900, "iso8601");
        c.alternatives.push((Cat::Metadata, 200));
        out.push(c);
    }
    // Additional date formats: day-first vs month-first is only accepted
    // when the numbers disambiguate it; otherwise the value is marked
    // ambiguous and never converted (accuracy over guessing).
    if let Some(c) = date_candidate(v, p) {
        out.push(c);
    }
    if is_digits_fast(v, p) {
        let n: i64 = v.parse().unwrap_or(i64::MAX);
        let mut id = cand(Cat::NumericalId, 520, "numeric_shape");
        let mut alts = vec![(Cat::AccountId, 220)];
        if (1..=65535).contains(&n) {
            let mut port = cand(Cat::Port, 440, "numeric_range");
            port.alternatives = vec![(Cat::NumericalId, 520)];
            out.push(port);
            alts.push((Cat::Port, 440));
        }
        let epoch_ok = match (v.len(), v.parse::<i64>()) {
            (10, Ok(s)) => (1_000_000_000..=4_102_444_800).contains(&s),
            (13, Ok(ms)) => (1_000_000_000_000..=4_102_444_800_000).contains(&ms),
            _ => false,
        };
        if epoch_ok {
            let mut ts = cand(Cat::Timestamp, 300, "epoch_shape");
            ts.alternatives = vec![(Cat::NumericalId, 520)];
            out.push(ts);
            alts.push((Cat::Timestamp, 300));
        }
        id.alternatives = alts;
        out.push(id);
    }
    if [32, 40, 64, 128].contains(&v.len()) && is_hex_fast(v) {
        let mut c = cand(Cat::PasswordHash, 900, "hex_digest");
        c.alternatives.push((Cat::Token, 250));
        out.push(c);
    }
    if v.starts_with('$') && p.hash_prefix.is_match(v) {
        out.push(cand(Cat::PasswordHash, 950, "hash_prefix"));
    }
    let token_sig = (v.starts_with("eyJ") && p.jwt.is_match(v))
        || (v.starts_with("gh") && p.gh.is_match(v))
        || (v.starts_with("xox") && p.slack.is_match(v));
    if token_sig {
        let mut c = cand(Cat::AccessToken, 930, "token_signature");
        c.alternatives = vec![(Cat::PasswordHash, 100), (Cat::Password, 50)];
        out.push(c);
    }
    let key_sig = (v.starts_with("AKIA") && p.aws.is_match(v))
        || (v.starts_with("sk-") && p.sk.is_match(v))
        || (v.starts_with("AIza") && p.google.is_match(v));
    if key_sig {
        let mut c = cand(Cat::ApiKey, 900, "key_signature");
        c.alternatives = vec![(Cat::PasswordHash, 100)];
        out.push(c);
    }
    if v.len() >= 24 && is_opaque_fast(v) && entropy(v) >= 3.3 {
        let mut c = cand(Cat::Token, 450, "entropy_shape");
        c.alternatives = vec![(Cat::PasswordHash, 300), (Cat::Password, 250)];
        out.push(c);
    }
    if v.len() >= 7
        && v.as_bytes()
            .first()
            .map(|b| b.is_ascii_digit() || *b == b'+' || *b == b'(')
            .unwrap_or(false)
        && p.phone.is_match(v)
        && v.chars().any(|c| "-+ ()xX#".contains(c))
    {
        let mut c = cand(Cat::Phone, 850, "phone_shape");
        c.alternatives.push((Cat::NumericalId, 250));
        out.push(c);
    }
    if uuid_shape(v).is_some() {
        let mut c = cand(Cat::AccountId, 930, "uuid_shape");
        c.alternatives.push((Cat::Metadata, 200));
        out.push(c);
    }
    if is_ident_fast(v) && !is_digits_fast(v, p) && uuid_shape(v).is_none() {
        let conf = match lab.as_deref() {
            Some("user") | Some("username") | Some("login") | Some("account") => 920,
            _ => 500,
        };
        let mut c = cand(Cat::Username, conf, "identifier_shape");
        c.alternatives = vec![(Cat::Metadata, 250), (Cat::Password, 200)];
        out.push(c);
    }
    if out.is_empty() {
        out.push(cand(Cat::Unknown, 100, "fallback"));
    }
    out.sort_by(|a, b| b.confidence.cmp(&a.confidence));
    out
}

/// ASCII fast paths equivalent to the anchored regexes (same language
/// for ASCII input; non-ASCII digits fall back to the regex so Unicode
/// `\d` semantics are preserved).
fn is_digits_fast(v: &str, p: &Patterns) -> bool {
    if v.is_ascii() {
        !v.is_empty() && v.len() <= 19 && v.bytes().all(|b| b.is_ascii_digit())
    } else {
        p.digits.is_match(v)
    }
}

fn is_hex_fast(v: &str) -> bool {
    !v.is_empty() && v.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_opaque_fast(v: &str) -> bool {
    !v.is_empty()
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-'))
}

fn is_ident_fast(v: &str) -> bool {
    (2..=64).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
}

fn valid_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 3
                && p.bytes().all(|b| b.is_ascii_digit())
                // Reject octal-looking forms ("010") that some parsers
                // reinterpret; a leading zero is only valid alone ("0").
                && (p.len() == 1 || !p.starts_with('0'))
                && p.parse::<u8>().is_ok()
        })
}

fn canonical_ipv4(s: &str) -> String {
    s.split('.')
        .map(|p| {
            p.parse::<u8>()
                .map(|n| n.to_string())
                .unwrap_or_else(|_| p.to_string())
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// Strict IPv6 parse (RFC 4291): at most one `::`, 1-4 hex digits per
/// group, optional IPv4 tail for the low 32 bits. Zone ids (`%eth0`)
/// are rejected here and kept verbatim by the normalizer.
fn parse_ipv6(s: &str) -> Option<[u16; 8]> {
    if s.is_empty() || s.contains('%') {
        return None;
    }
    let (head, tail) = match s.split_once("::") {
        Some((h, t)) => {
            if t.contains("::") {
                return None;
            }
            (h, Some(t))
        }
        None => (s, None),
    };
    let parse_groups = |part: &str| -> Option<Vec<u16>> {
        if part.is_empty() {
            return Some(Vec::new());
        }
        let segs: Vec<&str> = part.split(':').collect();
        let mut out = Vec::with_capacity(segs.len());
        for (i, seg) in segs.iter().enumerate() {
            if seg.contains('.') {
                // IPv4 tail: only valid as the final segment overall.
                if i + 1 != segs.len() || !valid_ipv4(seg) {
                    return None;
                }
                let mut high = 0u16;
                let mut low = 0u16;
                for (j, oct) in seg.split('.').enumerate() {
                    let n = oct.parse::<u16>().ok()?;
                    if j < 2 {
                        high = (high << 8) | n;
                    } else {
                        low = (low << 8) | n;
                    }
                }
                out.push(high);
                out.push(low);
            } else {
                if seg.is_empty() || seg.len() > 4 {
                    return None;
                }
                out.push(u16::from_str_radix(seg, 16).ok()?);
            }
        }
        Some(out)
    };
    let h = parse_groups(head)?;
    let t = match tail {
        Some(x) => parse_groups(x)?,
        None => Vec::new(),
    };
    let mut g = [0u16; 8];
    if tail.is_none() {
        if h.len() != 8 {
            return None;
        }
        g.copy_from_slice(&h);
    } else {
        let fill = 8usize.checked_sub(h.len() + t.len())?;
        if fill < 1 {
            return None; // `::` must compress at least one group
        }
        for (i, v) in h.iter().enumerate() {
            g[i] = *v;
        }
        for (i, v) in t.iter().enumerate() {
            g[8 - t.len() + i] = *v;
        }
    }
    Some(g)
}

fn valid_ipv6(s: &str) -> bool {
    parse_ipv6(s).is_some()
}

/// RFC 5952 canonical form: lowercase, no leading zeros, longest zero
/// run replaced by `::` (leftmost on ties).
fn canonical_ipv6(s: &str) -> Option<String> {
    let g = parse_ipv6(s)?;
    let mut best: Option<(usize, usize)> = None;
    let mut i = 0;
    while i < 8 {
        if g[i] == 0 {
            let start = i;
            while i < 8 && g[i] == 0 {
                i += 1;
            }
            let len = i - start;
            if len >= 2 && best.map(|(_, bl)| len > bl).unwrap_or(true) {
                best = Some((start, len));
            }
        } else {
            i += 1;
        }
    }
    let hx = |x: u16| format!("{:x}", x);
    Some(match best {
        Some((s0, l0)) => {
            let left: Vec<String> = g[..s0].iter().map(|&x| hx(x)).collect();
            let right: Vec<String> = g[s0 + l0..].iter().map(|&x| hx(x)).collect();
            if left.is_empty() && right.is_empty() {
                "::".to_string()
            } else if left.is_empty() {
                format!("::{}", right.join(":"))
            } else if right.is_empty() {
                format!("{}::", left.join(":"))
            } else {
                format!("{}::{}", left.join(":"), right.join(":"))
            }
        }
        None => g.iter().map(|&x| hx(x)).collect::<Vec<_>>().join(":"),
    })
}

/// UUID shape: 8-4-4-4-12 hex with optional `urn:uuid:` prefix or
/// braces. Returns the canonical lowercase form.
fn uuid_shape(v: &str) -> Option<String> {
    let s = v
        .strip_prefix("urn:uuid:")
        .or_else(|| v.strip_prefix("URN:UUID:"))
        .unwrap_or(v);
    let s = s
        .strip_prefix('{')
        .and_then(|x| x.strip_suffix('}'))
        .unwrap_or(s);
    if s.len() != 36 {
        return None;
    }
    for (i, c) in s.char_indices() {
        let is_sep = matches!(i, 8 | 13 | 18 | 23);
        if is_sep {
            if c != '-' {
                return None;
            }
        } else if !c.is_ascii_hexdigit() {
            return None;
        }
    }
    Some(s.to_ascii_lowercase())
}

/// Email shape: ASCII or IDN domain, plus dot-atom local-part rules
/// (RFC 5321): no leading/trailing/consecutive dots outside quotes, no
/// empty or edge-hyphen domain labels.
fn is_email_like(v: &str, p: &Patterns) -> bool {
    let shape = if v.is_ascii() {
        p.email.is_match(v)
    } else {
        p.email_unicode.is_match(v)
    };
    if !shape {
        return false;
    }
    let at = match v.rfind('@') {
        Some(i) => i,
        None => return false,
    };
    let (local, domain) = (&v[..at], &v[at + 1..]);
    if local.starts_with('"') {
        if !local.ends_with('"') || local.len() < 3 {
            return false;
        }
    } else if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return false;
    }
    if domain.starts_with('.') || domain.ends_with('.') || domain.contains("..") {
        return false;
    }
    domain
        .split('.')
        .all(|l| !l.is_empty() && !l.starts_with('-') && !l.ends_with('-'))
}

// ---------------------------------------------------- registrable domain

/// Public multi-label suffixes (practical subset of the Public Suffix
/// List — the full list is data we deliberately do not ship). Anything
/// not listed falls back to the last two labels.
const MULTI_LABEL_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "ltd.uk", "plc.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp", "lg.jp",
    "com.br", "net.br", "org.br", "gov.br",
    "com.mx", "net.mx", "org.mx", "gob.mx",
    "com.ar", "net.ar", "org.ar", "gob.ar",
    "co.nz", "net.nz", "org.nz", "govt.nz",
    "co.za", "net.za", "org.za", "gov.za",
    "com.tr", "net.tr", "org.tr", "gov.tr",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
    "com.hk", "net.hk", "org.hk", "gov.hk",
    "com.sg", "net.sg", "org.sg", "gov.sg",
    "com.tw", "net.tw", "org.tw", "gov.tw",
    "co.kr", "or.kr", "ne.kr", "re.kr", "go.kr",
    "co.in", "firm.in", "net.in", "org.in", "gen.in", "ind.in",
    "com.pl", "net.pl", "org.pl", "gov.pl",
    "com.ua", "net.ua", "org.ua", "gov.ua",
    "co.il", "org.il", "net.il", "gov.il",
    "com.ru", "net.ru", "org.ru",
    "com.es", "net.es", "org.es", "gob.es",
    "com.pt", "net.pt", "org.pt", "gov.pt",
    "com.gr", "net.gr", "org.gr", "gov.gr",
    "com.sa", "net.sa", "org.sa", "gov.sa",
    "com.eg", "net.eg", "org.eg", "gov.eg",
    "com.ng", "net.ng", "org.ng", "gov.ng",
    "com.pk", "net.pk", "org.pk", "gov.pk",
    "com.bd", "net.bd", "org.bd",
    "co.id", "or.id", "net.id", "web.id",
    "com.my", "net.my", "org.my", "gov.my",
    "com.ph", "net.ph", "org.ph", "gov.ph",
    "com.vn", "net.vn", "org.vn", "gov.vn",
    "com.th", "net.th", "org.th", "go.th",
    "com.tw", "org.tw",
];

/// Registrable domain (eTLD+1): `login.api.example.co.uk` ->
/// `example.co.uk`. IP literals and single-label hosts pass through
/// lowercased. Trailing dots are dropped.
fn registrable_domain(host: &str) -> String {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.parse::<std::net::IpAddr>().is_ok() {
        return h;
    }
    let labels: Vec<&str> = h.split('.').filter(|l| !l.is_empty()).collect();
    if labels.len() <= 2 {
        return labels.join(".");
    }
    let n = labels.len();
    let last2 = format!("{}.{}", labels[n - 2], labels[n - 1]);
    if MULTI_LABEL_SUFFIXES.contains(&last2.as_str()) {
        return labels[n - 3..].join(".");
    }
    if n >= 4 {
        let last3 = format!("{}.{}", labels[n - 3], last2);
        if MULTI_LABEL_SUFFIXES.contains(&last3.as_str()) {
            return labels[n - 4..].join(".");
        }
    }
    labels[n - 2..].join(".")
}

// ------------------------------------------------------------ timestamps

#[derive(Clone, Copy, PartialEq)]
enum Ambiguity {
    Unambiguous,
    /// 01/02/2024 could be Jan 2 or Feb 1 — never guess.
    DmyMdy,
}

#[derive(Clone, Copy)]
struct TsParts {
    y: i32,
    mo: u32,
    d: u32,
    h: u32,
    mi: u32,
    s: u32,
    /// `Some(offset_minutes)` when the source carried a zone; `None`
    /// means naive local time (never converted — no zone is invented).
    offset_min: Option<i32>,
    has_time: bool,
}

fn is_leap(y: i32) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn days_in_month(y: i32, mo: u32) -> u32 {
    match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn valid_date(y: i32, mo: u32, d: u32) -> bool {
    (1..=9999).contains(&y) && (1..=12).contains(&mo) && d >= 1 && d <= days_in_month(y, mo)
}

// Howard Hinnant's civil calendar algorithms (public domain).
fn days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let y = y as i64 - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = (i64::from(m) + 9) % 12;
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe as i64 * 365 + yoe as i64 / 4 - yoe as i64 / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    ((if m <= 2 { y + 1 } else { y }) as i32, m, d)
}

const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];

fn month_from_name(s: &str) -> Option<u32> {
    MONTHS
        .iter()
        .position(|m| m.eq_ignore_ascii_case(s))
        .map(|i| i as u32 + 1)
}

/// Parse `±HHMM` / `±HH:MM` / `Z` zone suffixes into minutes.
fn parse_offset(s: &str) -> Option<i32> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if s.eq_ignore_ascii_case("z") {
        return Some(0);
    }
    let sign = match s.as_bytes()[0] {
        b'+' => 1i32,
        b'-' => -1,
        _ => return None,
    };
    let rest = &s[1..];
    let digits: String = rest.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() != 4 {
        return None;
    }
    let hh: i32 = digits[..2].parse().ok()?;
    let mm: i32 = digits[2..].parse().ok()?;
    if hh > 14 || mm > 59 {
        return None;
    }
    Some(sign * (hh * 60 + mm))
}

/// Full timestamp parse covering ISO-8601, epoch seconds/millis,
/// day-first/month-first dates (with ambiguity), year-first slashes and
/// Apache/CLF log times. `None` means "not a trustworthy timestamp".
fn parse_timestamp_any(v: &str) -> Option<(TsParts, Ambiguity)> {
    let v = v.trim();

    // Epoch seconds / milliseconds.
    if v.bytes().all(|b| b.is_ascii_digit()) {
        let n: i64 = v.parse().ok()?;
        let secs = match v.len() {
            10 => n,
            13 => n / 1000,
            _ => return None,
        };
        if !(1_000_000_000..=4_102_444_800).contains(&secs) {
            return None;
        }
        let days = secs.div_euclid(86400);
        let rem = secs.rem_euclid(86400);
        let (y, mo, d) = civil_from_days(days);
        return Some((
            TsParts {
                y,
                mo,
                d,
                h: (rem / 3600) as u32,
                mi: ((rem % 3600) / 60) as u32,
                s: (rem % 60) as u32,
                offset_min: Some(0),
                has_time: true,
            },
            Ambiguity::Unambiguous,
        ));
    }

    // ISO-8601: YYYY-MM-DD[(T| )HH:MM:SS[.frac][ zone]].
    if v.len() >= 10 && v.as_bytes()[4] == b'-' && v.as_bytes()[7] == b'-' {
        let y: i32 = v[..4].parse().ok()?;
        let mo: u32 = v[5..7].parse().ok()?;
        let d: u32 = v[8..10].parse().ok()?;
        if !valid_date(y, mo, d) {
            return None;
        }
        let rest = v[10..].trim_start_matches(['T', 't', ' ']);
        if rest.is_empty() {
            return Some((
                TsParts { y, mo, d, h: 0, mi: 0, s: 0, offset_min: None, has_time: false },
                Ambiguity::Unambiguous,
            ));
        }
        let (time_part, zone) = split_zone(rest);
        let hm: Vec<&str> = time_part.split(':').collect();
        if hm.len() < 2 {
            return None;
        }
        let h: u32 = hm[0].parse().ok()?;
        let mi: u32 = hm[1].parse().ok()?;
        let s: u32 = hm
            .get(2)
            .map(|x| x.split('.').next().unwrap_or("0").parse().unwrap_or(0))
            .unwrap_or(0);
        if h > 23 || mi > 59 || s > 60 {
            return None;
        }
        return Some((
            TsParts { y, mo, d, h, mi, s, offset_min: parse_offset(zone), has_time: true },
            Ambiguity::Unambiguous,
        ));
    }

    // Apache/CLF: 17/Oct/2024:08:12:34 +0200.
    if let Some(c) = clf_re().captures(v) {
        let d: u32 = c[1].parse().ok()?;
        let mo = month_from_name(&c[2])?;
        let y: i32 = c[3].parse().ok()?;
        let (h, mi, s) = (c[4].parse().ok()?, c[5].parse().ok()?, c[6].parse().ok()?);
        if !valid_date(y, mo, d) || h > 23 || mi > 59 || s > 60 {
            return None;
        }
        return Some((
            TsParts { y, mo, d, h, mi, s, offset_min: parse_offset(&c[7]), has_time: true },
            Ambiguity::Unambiguous,
        ));
    }

    // Year-first slashes: 2024/10/17[ 08:12:34[ zone]].
    if let Some(c) = ymd_re().captures(v) {
        let (y, mo, d) = (c[1].parse().ok()?, c[2].parse().ok()?, c[3].parse().ok()?);
        if !valid_date(y, mo, d) {
            return None;
        }
        return finish_slash_date(y, mo, d, c.get(4).map(|m| m.as_str()), Ambiguity::Unambiguous);
    }

    // Day-first / month-first: DD/MM/YYYY or MM/DD/YYYY.
    if let Some(c) = dm_re().captures(v) {
        let a: u32 = c[1].parse().ok()?;
        let b: u32 = c[2].parse().ok()?;
        let y: i32 = c[3].parse().ok()?;
        let (day, mon, amb) = if a > 12 && b <= 12 {
            (a, b, Ambiguity::Unambiguous) // must be day-first
        } else if b > 12 && a <= 12 {
            (b, a, Ambiguity::Unambiguous) // must be month-first
        } else if a > 12 && b > 12 {
            return None; // impossible
        } else if a == b {
            (a, b, Ambiguity::Unambiguous) // 01/01 — same either way
        } else {
            (a, b, Ambiguity::DmyMdy) // both plausible: do not guess
        };
        if amb == Ambiguity::DmyMdy {
            // Still validate that BOTH readings are legal dates; if only
            // one is, it becomes unambiguous below.
            let dmy_ok = valid_date(y, a, b);
            let mdy_ok = valid_date(y, b, a);
            if dmy_ok && !mdy_ok {
                return finish_slash_date(y, b, a, c.get(4).map(|m| m.as_str()), Ambiguity::Unambiguous);
            }
            if !dmy_ok && mdy_ok {
                return finish_slash_date(y, a, b, c.get(4).map(|m| m.as_str()), Ambiguity::Unambiguous);
            }
            if !dmy_ok && !mdy_ok {
                return None;
            }
            return finish_slash_date(y, a, b, c.get(4).map(|m| m.as_str()), Ambiguity::DmyMdy);
        }
        if !valid_date(y, mon, day) {
            return None;
        }
        return finish_slash_date(y, mon, day, c.get(4).map(|m| m.as_str()), amb);
    }

    None
}

fn finish_slash_date(
    y: i32,
    mo: u32,
    d: u32,
    tail: Option<&str>,
    amb: Ambiguity,
) -> Option<(TsParts, Ambiguity)> {
    if !valid_date(y, mo, d) {
        return None;
    }
    let tail = tail.unwrap_or("").trim();
    if tail.is_empty() {
        return Some((
            TsParts { y, mo, d, h: 0, mi: 0, s: 0, offset_min: None, has_time: false },
            amb,
        ));
    }
    let (time_part, zone) = split_zone(tail);
    let hm: Vec<&str> = time_part.split(':').collect();
    if hm.len() < 2 {
        return None;
    }
    let h: u32 = hm[0].parse().ok()?;
    let mi: u32 = hm[1].parse().ok()?;
    let s: u32 = hm
        .get(2)
        .map(|x| x.split('.').next().unwrap_or("0").parse().unwrap_or(0))
        .unwrap_or(0);
    if h > 23 || mi > 59 || s > 60 {
        return None;
    }
    Some((
        TsParts { y, mo, d, h, mi, s, offset_min: parse_offset(zone), has_time: true },
        amb,
    ))
}

/// Split a trailing zone (`Z`, `+0200`, `+02:00`) off a time tail.
fn split_zone(rest: &str) -> (&str, &str) {
    let rest = rest.trim();
    if let Some(i) = rest.rfind(['+', '-']) {
        if i > 0 {
            let (t, z) = rest.split_at(i);
            return (t, z);
        }
    }
    if rest.len() >= 1 && (rest.ends_with('z') || rest.ends_with('Z')) {
        let t = &rest[..rest.len() - 1];
        if !t.is_empty() {
            return (t, "Z");
        }
    }
    (rest, "")
}

/// Canonical text for a parsed timestamp. Offsets convert to UTC (`Z`);
/// naive values are reformatted but never assigned a zone.
fn canonical_timestamp(v: &str) -> Option<String> {
    let (ts, amb) = parse_timestamp_any(v)?;
    if amb == Ambiguity::DmyMdy {
        return None;
    }
    if let Some(off) = ts.offset_min {
        let total = days_from_civil(ts.y, ts.mo, ts.d) * 86400
            + i64::from(ts.h) * 3600
            + i64::from(ts.mi) * 60
            + i64::from(ts.s)
            - i64::from(off) * 60;
        let days = total.div_euclid(86400);
        let rem = total.rem_euclid(86400);
        let (y, mo, d) = civil_from_days(days);
        return Some(format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            y,
            mo,
            d,
            rem / 3600,
            (rem % 3600) / 60,
            rem % 60
        ));
    }
    if ts.has_time {
        Some(format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            ts.y, ts.mo, ts.d, ts.h, ts.mi, ts.s
        ))
    } else {
        Some(format!("{:04}-{:02}-{:02}", ts.y, ts.mo, ts.d))
    }
}

/// Candidate for the slash/CLF date formats. Ambiguous day/month order
/// yields a low-confidence `date_ambiguous` candidate (flagged, never
/// converted) rather than a guess.
fn date_candidate(v: &str, p: &Patterns) -> Option<Candidate> {
    let _ = p;
    if v.len() < 8 || !v.contains('/') || v.contains("://") {
        return None;
    }
    let (_, amb) = parse_timestamp_any(v)?;
    if amb == Ambiguity::DmyMdy {
        let mut c = cand(Cat::Timestamp, 540, "date_ambiguous");
        c.alternatives = vec![(Cat::Metadata, 300), (Cat::NumericalId, 200)];
        return Some(c);
    }
    let method = if v.as_bytes().get(2) == Some(&b'/') {
        // Two-digit-first forms and CLF share this path.
        if v.contains(':') && v.contains('+') || v.chars().filter(|c| c.is_ascii_alphabetic()).count() >= 3 {
            "clf_log_time"
        } else {
            "date_unambiguous"
        }
    } else {
        "date_unambiguous"
    };
    let mut c = cand(Cat::Timestamp, 900, method);
    c.alternatives.push((Cat::Metadata, 200));
    Some(c)
}

// Compiled once: date_candidate runs for many non-date tokens, so the
// three date regexes must not be recompiled per call. `Patterns` owns
// equivalent regexes for the tokenizer gates; these are shared statics
// for the parse dispatch.
use std::sync::OnceLock;
static CLF_RE: OnceLock<Regex> = OnceLock::new();
static YMD_RE: OnceLock<Regex> = OnceLock::new();
static DM_RE: OnceLock<Regex> = OnceLock::new();

fn clf_re() -> &'static Regex {
    CLF_RE.get_or_init(|| {
        Regex::new(r"^(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s*([+-]\d{4})$")
            .unwrap()
    })
}
fn ymd_re() -> &'static Regex {
    YMD_RE.get_or_init(|| {
        Regex::new(
            r"^(\d{4})/(\d{1,2})/(\d{1,2})(?:[T\s]+(\d{1,2}:\d{2}:\d{2}(?:\.\d+)?(?:\s*[+-]\d{4}|\s*Z)?))?$",
        )
        .unwrap()
    })
}
fn dm_re() -> &'static Regex {
    DM_RE.get_or_init(|| {
        Regex::new(
            r"^(\d{1,2})/(\d{1,2})/(\d{4})(?:[T\s]+(\d{1,2}:\d{2}:\d{2}(?:\.\d+)?(?:\s*[+-]\d{4}|\s*Z)?))?$",
        )
        .unwrap()
    })
}

// Unanchored span variants: `protected_mask` must find timestamps as
// substrings of delimited lines, not only when they are the whole line.
static ISO_SPAN: OnceLock<Regex> = OnceLock::new();
static SLASH_SPAN: OnceLock<Regex> = OnceLock::new();
static CLF_SPAN: OnceLock<Regex> = OnceLock::new();

fn iso_span() -> &'static Regex {
    ISO_SPAN.get_or_init(|| {
        Regex::new(
            r"\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?",
        )
        .unwrap()
    })
}

fn slash_span() -> &'static Regex {
    SLASH_SPAN.get_or_init(|| {
        Regex::new(
            r"(?:\d{4}/\d{1,2}/\d{1,2}|\d{1,2}/\d{1,2}/\d{4})(?:[T\s]+\d{1,2}:\d{2}:\d{2}(?:\.\d+)?(?:\s*[+-]\d{4}|\s*Z)?)?",
        )
        .unwrap()
    })
}

fn clf_span() -> &'static Regex {
    CLF_SPAN.get_or_init(|| {
        Regex::new(r"\d{1,2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}\s*[+-]\d{4}").unwrap()
    })
}

static PHONE_SPAN: OnceLock<Regex> = OnceLock::new();
static UUID_SPAN: OnceLock<Regex> = OnceLock::new();

fn phone_span() -> &'static Regex {
    PHONE_SPAN.get_or_init(|| {
        Regex::new(
            r"(?i)\+?\(?\d[\d\s().\-]{6,30}(?:\s*(?:x|ext\.?|extension|#)\s*\d{1,6})?",
        )
        .unwrap()
    })
}

fn uuid_span() -> &'static Regex {
    UUID_SPAN.get_or_init(|| {
        Regex::new(
            r"(?i)(?:urn:uuid:)?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        )
        .unwrap()
    })
}

fn extract_host(v: &str) -> Option<String> {
    let mut s = v;
    if let Some(pos) = s.find("://") {
        s = &s[pos + 3..];
    }
    let end = s.find(|c| c == '/' || c == '?' || c == '#').unwrap_or(s.len());
    let authority = &s[..end];
    let host = if authority.starts_with('[') {
        authority.trim_start_matches('[').split(']').next().unwrap_or("").to_string()
    } else {
        authority.rsplit('@').next().unwrap_or("").split(':').next().unwrap_or("").to_string()
    };
    if host.is_empty() { None } else { Some(host) }
}

pub struct Field {
    pub index: usize,
    pub label: Option<String>,
    pub category: Cat,
    pub confidence: u16,
    pub ambiguous: bool,
    pub display: Option<String>,
    pub encrypted: Option<(Vec<u8>, Vec<u8>, [u8; 32])>,
    pub value_hash: [u8; 16],
    pub alternatives: Vec<(Cat, u16)>,
}

pub struct Analysis {
    pub fields: Vec<Field>,
    pub format: &'static str,
    pub classification: String,
    pub tags: Vec<&'static str>,
    pub confidence: u16,
    pub exact_fp: [u8; 32],
    pub norm_fp: [u8; 32],
    pub warnings: Vec<String>,
    pub sensitive_values: Vec<String>,
}

pub struct Registry {
    pub patterns: Patterns,
    extra: Vec<Box<dyn Recognizer>>,
}

impl Registry {
    pub fn new() -> Result<Registry> {
        Ok(Registry { patterns: Patterns::new()?, extra: Vec::new() })
    }

    pub fn register(&mut self, r: Box<dyn Recognizer>) {
        self.extra.push(r);
    }

    pub fn analyze(&self, raw: &str, key: &[u8], store_secrets: bool) -> Analysis {
        self.analyze_with_limit(raw, key, store_secrets, 256)
    }

    pub fn analyze_with_limit(
        &self,
        raw: &str,
        key: &[u8],
        store_secrets: bool,
        max_display_bytes: usize,
    ) -> Analysis {
        let _tm = crate::util::timing::timer(&crate::util::timing::ANALYZE);
        let tok = tokenize(raw, &self.patterns);
        let n = tok.tokens.len();
        let mut basic: Vec<Vec<Candidate>> = Vec::new();
        for t in &tok.tokens {
            let mut cs = basic_candidates(&t.value, t.label.as_deref(), &self.patterns);
            for r in &self.extra {
                cs.extend(r.recognize(&t.value));
            }
            cs.sort_by(|a, b| b.confidence.cmp(&a.confidence));
            basic.push(cs);
        }
        let best_basic: Vec<Cat> = basic.iter().map(|c| c.first().map(|x| x.category).unwrap_or(Cat::Unknown)).collect();

        let mut all: Vec<Vec<Candidate>> = Vec::new();
        for i in 0..n {
            let others: Vec<Cat> = (0..n).filter(|&j| j != i).map(|j| best_basic[j]).collect();
            let neighbors: Vec<Cat> = [i.wrapping_sub(1), i + 1]
                .iter()
                .copied()
                .filter(|&j| j < n && j != i)
                .map(|j| best_basic[j])
                .collect();
            let has_anchor = others.iter().any(|c| c.is_host() || c.is_identity());
            let adjacent_host = neighbors.iter().any(|c| c.is_host());
            let is_trailing = i + 1 == n;
            let label = tok.tokens[i].label.as_deref().unwrap_or("").to_ascii_lowercase();
            let value = tok.tokens[i].value.trim();

            let mut merged = basic[i].clone();
            let best = best_basic[i];

            if ID_LABELS.contains(&label.as_str()) && is_digits_fast(value, &self.patterns) {
                merged.push(cand(Cat::NumericalId, 900, "explicit_label"));
            }
            if label == "port" || (adjacent_host && is_digits_fast(value, &self.patterns) && value.parse::<i64>().unwrap_or(0) <= 65535) {
                if is_digits_fast(value, &self.patterns) {
                    merged.push(cand(Cat::Port, 880, "context_host_port"));
                }
            }
            if adjacent_host && is_digits_fast(value, &self.patterns) && value.parse::<i64>().unwrap_or(0) > 65535 {
                merged.push(cand(Cat::NumericalId, 700, "context_range"));
            }
            if PASSWORD_LABELS.contains(&label.as_str()) && !value.is_empty() {
                merged.push(cand(Cat::Password, 950, "explicit_label"));
            } else if has_anchor
                && (is_trailing || best == Cat::Unknown)
                && !matches!(best, Cat::Url | Cat::Domain | Cat::Ipv4 | Cat::Ipv6 | Cat::Email
                    | Cat::Phone | Cat::Timestamp | Cat::Metadata | Cat::PasswordHash
                    | Cat::Token | Cat::ApiKey | Cat::AccessToken | Cat::NumericalId
                    | Cat::AccountId | Cat::Port)
                && !value.is_empty()
            {
                let conf = if is_trailing { 620 } else { 550 };
                let mut c = cand(Cat::Password, conf, "contextual_inference");
                c.alternatives = vec![(Cat::Unknown, 300), (Cat::Username, 250)];
                merged.push(c);
            }
            if TIME_LABELS.contains(&label.as_str()) && !value.is_empty() {
                merged.push(cand(Cat::Timestamp, 800, "explicit_label"));
            } else if NAME_LABELS.contains(&label.as_str()) && !value.is_empty() {
                let mut c = cand(Cat::Metadata, 860, "name_label");
                c.alternatives.push((Cat::Username, 300));
                merged.push(c);
            } else if META_LABELS.contains(&label.as_str()) && !value.is_empty() {
                merged.push(cand(Cat::Metadata, 780, "explicit_label"));
            }
            merged.sort_by(|a, b| b.confidence.cmp(&a.confidence));
            all.push(merged);
        }

        let primaries: Vec<&Candidate> = all.iter().map(|c| c.first().unwrap()).collect();
        let categories: Vec<Cat> = primaries.iter().map(|c| c.category).collect();
        let mut signature_parts = Vec::new();
        let mut seen_sig = HashSet::new();
        for c in &categories {
            if *c != Cat::Unknown && seen_sig.insert(*c) {
                signature_parts.push(c.as_str().to_ascii_uppercase());
            }
        }
        let classification = if signature_parts.is_empty() {
            "UNKNOWN_FORMAT".to_string()
        } else {
            signature_parts.join("_")
        };

        let mut tags: Vec<&'static str> = Vec::new();
        if tok.format.starts_with("structured") {
            tags.push(tok.format);
        } else if tok.format == "key_value" {
            tags.push("STRUCTURED_KV");
        }
        if !categories.iter().any(|c| c.is_sensitive()) {
            tags.push("PARTIAL_RECORD");
        }
        if categories.contains(&Cat::Unknown) {
            tags.push("PARTIALLY_RECOGNIZED");
        }
        if tok.format == "mixed_delimited" || tok.delimiters.len() > 1 {
            tags.push("MIXED_FORMAT");
        }
        if tok.boundary_ambiguous {
            tags.push("AMBIGUOUS_BOUNDARIES");
        }
        if n == 1 {
            tags.push("SINGLE_FIELD");
        }
        if signature_parts.len() >= 5 {
            tags.push("MULTI_FIELD_CREDENTIAL");
        }
        if classification == "UNKNOWN_FORMAT" {
            tags.push("UNKNOWN_FORMAT");
        }

        let mut fields = Vec::new();
        let mut sensitive_values = Vec::new();
        let mut norm_parts = Vec::new();
        for i in 0..n {
            let primary = primaries[i];
            let gap = primary.confidence - all[i].get(1).map(|c| c.confidence).unwrap_or(0);
            let ambiguous = gap < 200
                || primary.method == "contextual_inference"
                || primary.method == "entropy_shape"
                || primary.method == "date_ambiguous";
            let value = tok.tokens[i].value.clone();
            let normalized = normalize_value(&value, primary.category);
            let mut vh = [0u8; 16];
            vh.copy_from_slice(&hmac_sha256(key, normalized.as_bytes())[..16]);
            norm_parts.push(format!("{}:{}", primary.category.as_str(), normalized));

            let mut display = None;
            let mut encrypted = None;
            if primary.category.is_sensitive() {
                sensitive_values.push(value.clone());
                if store_secrets {
                    let nonce = random_bytes(12).unwrap_or_else(|_| vec![0u8; 12]);
                    let (ct, tag) = encrypt(key, value.as_bytes(), &nonce);
                    encrypted = Some((nonce, ct, tag));
                }
            } else {
                display = Some(truncate_display(&value, max_display_bytes));
            }
            fields.push(Field {
                index: i,
                label: tok.tokens[i].label.clone(),
                category: primary.category,
                confidence: primary.confidence,
                ambiguous,
                display,
                encrypted,
                value_hash: vh,
                alternatives: primary.alternatives.clone(),
            });
            // Derived registrable-domain field: URLs and hosts also store
            // their primary domain (eTLD+1) as an extra, explicitly
            // labelled domain field. Deterministic, never replaces the
            // original value, skipped when it would duplicate it (bare
            // `example.com`) or when the host is an IP / has no dot.
            if matches!(primary.category, Cat::Url | Cat::Domain) {
                let host = if primary.category == Cat::Url {
                    extract_host(&value)
                } else if value.trim().is_empty() {
                    None
                } else {
                    Some(value.trim().to_string())
                };
                if let Some(host) = host {
                    let is_ip = host.parse::<std::net::IpAddr>().is_ok();
                    let v4_shaped = host.split('.').count() == 4
                        && host.split('.').all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit()));
                    if host.contains('.') && !is_ip && !v4_shaped {
                        let reg = registrable_domain(&host);
                        if !reg.is_empty() && reg != value.trim().to_ascii_lowercase() {
                            let mut vh2 = [0u8; 16];
                            vh2.copy_from_slice(&hmac_sha256(key, reg.as_bytes())[..16]);
                            norm_parts.push(format!("domain:{}", reg));
                            fields.push(Field {
                                index: i,
                                label: Some("registrable_domain".to_string()),
                                category: Cat::Domain,
                                confidence: primary.confidence.saturating_sub(40),
                                ambiguous: false,
                                display: Some(reg.clone()),
                                encrypted: None,
                                value_hash: vh2,
                                alternatives: vec![],
                            });
                        }
                    }
                }
            }
        }
        norm_parts.sort();
        let norm_fp = Sha256::hash(norm_parts.join("\u{1f}").as_bytes());
        let exact_fp = Sha256::hash(raw.as_bytes());
        let avg = primaries.iter().map(|c| c.confidence as u32).sum::<u32>() / n.max(1) as u32;
        let mut confidence = avg as u16;
        if tok.boundary_ambiguous {
            confidence = confidence.saturating_sub(80);
        }
        confidence = confidence.saturating_sub(50 * categories.iter().filter(|c| **c == Cat::Unknown).count() as u16);

        let mut warnings = tok.warnings.clone();
        if categories.contains(&Cat::Unknown) {
            warnings.push("unclassified fields preserved as UNKNOWN".to_string());
        }
        if tok.tokens.iter().any(|t| t.quoted) {
            warnings.push("quoted fields preserved verbatim".to_string());
        }
        for field in &fields {
            if field.ambiguous {
                let alternatives = if field.alternatives.is_empty() {
                    "none recorded".to_string()
                } else {
                    field.alternatives
                        .iter()
                        .map(|(category, confidence)| format!("{}({})", category.as_str(), confidence))
                        .collect::<Vec<_>>()
                        .join(",")
                };
                warnings.push(format!(
                    "field {} ({}) ambiguous; alternatives: {}",
                    field.index,
                    field.label.as_deref().unwrap_or("unlabeled"),
                    alternatives
                ));
            }
        }

        Analysis {
            fields,
            format: tok.format,
            classification,
            tags,
            confidence,
            exact_fp,
            norm_fp,
            warnings,
            sensitive_values,
        }
    }
}

/// Oversized lines are classified without running the recognizer. The raw line
/// is still represented only by fingerprints and its source offset/length.
pub fn oversized_analysis(raw: &str) -> Analysis {
    Analysis {
        fields: Vec::new(),
        format: "oversized",
        classification: "INVALID_OVERSIZED".to_string(),
        tags: vec!["INVALID"],
        confidence: 0,
        exact_fp: Sha256::hash(raw.as_bytes()),
        norm_fp: Sha256::hash(raw.as_bytes()),
        warnings: vec!["line exceeded max_line_bytes limit".to_string()],
        sensitive_values: Vec::new(),
    }
}

fn truncate_display(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_string();
    }
    if max_bytes == 0 {
        return "[TRUNCATED]".to_string();
    }
    let mut out = String::new();
    for c in value.chars() {
        if out.len() + c.len_utf8() > max_bytes {
            break;
        }
        out.push(c);
    }
    out.push_str("…[truncated]");
    out
}

/// Canonical form used for the field-dictionary key and the normalized
/// record fingerprint. The original text is always preserved separately
/// (`display` / encrypted storage / source content) — normalization
/// never rewrites what was read, it only defines equality.
fn normalize_value(value: &str, cat: Cat) -> String {
    let v = value.trim();
    match cat {
        // RFC 5321: the local part is case-sensitive; only the domain is
        // lowercased. IDN domains lowercase fine (Unicode simple case).
        Cat::Email => match v.rfind('@') {
            Some(i) => format!("{}@{}", &v[..i], v[i + 1..].to_ascii_lowercase()),
            None => v.to_string(),
        },
        // Full host, lowercased, trailing dot dropped. The primary
        // domain (eTLD+1) is stored as a separate derived field — folding
        // it into this key would make `api.x.com` display as `www.x.com`.
        Cat::Domain => v.trim_end_matches('.').to_ascii_lowercase(),
        Cat::Url => normalize_url(v),
        // Login names are case-insensitive by convention.
        Cat::Username => v.to_ascii_lowercase(),
        Cat::Ipv4 => canonical_ipv4(v),
        Cat::Ipv6 => canonical_ipv6(v).unwrap_or_else(|| v.to_ascii_lowercase()),
        Cat::Phone => canonical_phone(v),
        Cat::Timestamp => canonical_timestamp(v).unwrap_or_else(|| v.to_string()),
        Cat::AccountId => uuid_shape(v).unwrap_or_else(|| v.to_string()),
        _ => v.to_string(),
    }
}

/// URL normalization (RFC 3986 §6): lowercase scheme and host, drop
/// default ports; userinfo, path, query and fragment stay verbatim
/// (they are case-sensitive).
fn normalize_url(v: &str) -> String {
    let v = v.trim();
    let (scheme, rest) = match v.find("://") {
        Some(i) => (Some(v[..i].to_ascii_lowercase()), &v[i + 3..]),
        None => (None, v),
    };
    let auth_end = rest
        .find(|c| c == '/' || c == '?' || c == '#')
        .unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(auth_end);
    let (userinfo, hostport) = match authority.rfind('@') {
        Some(i) => (Some(&authority[..i]), &authority[i + 1..]),
        None => (None, authority),
    };
    let (host, port) = if hostport.starts_with('[') {
        // A bracketed authority without a closing `]` (malformed, but real
        // input) must not slice past the end: keep the text verbatim as
        // the host and treat it as having no port.
        match hostport.find(']') {
            Some(close) => {
                let h = hostport[..=close].to_string();
                let after = &hostport[close + 1..];
                let p = after
                    .strip_prefix(':')
                    .map(|x| x.chars().take_while(|c| c.is_ascii_digit()).collect::<String>())
                    .unwrap_or_default();
                (h, p)
            }
            None => (hostport.to_string(), String::new()),
        }
    } else {
        match hostport.rfind(':') {
            Some(i)
                if !hostport[i + 1..].is_empty()
                    && hostport[i + 1..].bytes().all(|b| b.is_ascii_digit()) =>
            {
                (hostport[..i].to_string(), hostport[i + 1..].to_string())
            }
            _ => (hostport.to_string(), String::new()),
        }
    };
    let host_l = host.to_ascii_lowercase();
    let default_port = match scheme.as_deref() {
        Some("http") | Some("ws") => port == "80",
        Some("https") | Some("wss") => port == "443",
        Some("ftp") => port == "21",
        _ => false,
    };
    let mut out = String::new();
    if let Some(s) = &scheme {
        out.push_str(s);
        out.push_str("://");
    }
    if let Some(ui) = userinfo {
        out.push_str(ui);
        out.push('@');
    }
    out.push_str(&host_l);
    if !port.is_empty() && !default_port {
        out.push(':');
        out.push_str(&port);
    }
    out.push_str(tail);
    out
}

/// E.164 (`+` followed by 7-15 digits) when — and only when — the
/// international form is evident. The `(0)` trunk convention is
/// removed; any other national formatting, and every number without a
/// leading `+`, is kept verbatim (country code unknown: do not guess).
fn canonical_phone(v: &str) -> String {
    let t = v.trim();
    let no_trunk = t.replace("(0)", "").replace("(0)", "");
    let s = no_trunk.trim();
    if !s.starts_with('+') {
        return t.to_string();
    }
    let base = strip_phone_extension(s);
    let digits: String = base.chars().filter(|c| c.is_ascii_digit()).collect();
    if (7..=15).contains(&digits.len()) {
        format!("+{digits}")
    } else {
        t.to_string()
    }
}

fn strip_phone_extension(s: &str) -> &str {
    let lower = s.to_ascii_lowercase();
    for kw in ["extension", "ext.", "ext", "x", "#"] {
        if let Some(i) = lower.rfind(kw) {
            let after = s[i + kw.len()..].trim();
            if !after.is_empty() && after.bytes().all(|b| b.is_ascii_digit()) {
                return &s[..i];
            }
        }
    }
    s
}

pub struct DemoRecognizer;

impl Recognizer for DemoRecognizer {
    fn recognize(&self, value: &str) -> Vec<Candidate> {
        if value.len() == 22 && value.starts_with("DE") && value[2..].bytes().all(|b| b.is_ascii_digit()) {
            vec![cand(Cat::AccountId, 930, "custom_registry")]
        } else {
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry() -> Registry {
        Registry::new().unwrap()
    }

    #[test]
    fn url_email_password() {
        let r = registry();
        let a = r.analyze("https://example.com/login:user@example.com:Summer2026!", &[1u8; 32], false);
        assert_eq!(a.classification, "URL_EMAIL_PASSWORD");
        // URL yields the original value plus the derived registrable
        // domain (inserted directly after its source field).
        assert_eq!(a.fields.len(), 4);
        assert_eq!(a.fields[0].category, Cat::Url);
        assert_eq!(a.fields[1].category, Cat::Domain);
        assert_eq!(a.fields[1].display.as_deref(), Some("example.com"));
        assert_eq!(a.fields[2].category, Cat::Email);
        assert_eq!(a.fields[3].category, Cat::Password);
        assert!(a.fields[3].display.is_none());
    }

    #[test]
    fn ipv6_is_not_split_on_colons() {
        let r = registry();
        let a = r.analyze("2001:db8::1|admin|hunter2", &[1u8; 32], false);
        assert_eq!(a.fields.len(), 3);
        assert_eq!(a.fields[0].category, Cat::Ipv6);
        assert_eq!(a.fields[1].category, Cat::Username);
        assert_eq!(a.fields[2].category, Cat::Password);
    }

    #[test]
    fn numeric_id_is_not_forced_to_password() {
        let r = registry();
        let a = r.analyze("1195114|192.0.2.11|root|r00t", &[1u8; 32], false);
        assert_eq!(a.fields[0].category, Cat::NumericalId);
        assert_eq!(a.fields[1].category, Cat::Ipv4);
        assert_eq!(a.fields[2].category, Cat::Username);
        assert_eq!(a.fields[3].category, Cat::Password);
    }

    #[test]
    fn structured_and_quoted_records() {
        let r = registry();
        let json = r.analyze("{\"email\":\"a@example.com\",\"password\":\"x\"}", &[1u8; 32], false);
        assert_eq!(json.format, "structured_json");
        assert_eq!(json.fields[0].category, Cat::Email);
        assert_eq!(json.fields[1].category, Cat::Password);

        let csv = r.analyze("example.com,\"a@example.com\",\"pa,ss\"", &[1u8; 32], false);
        assert_eq!(csv.fields.len(), 3);
        assert_eq!(csv.fields[2].category, Cat::Password);
    }

    #[test]
    fn unicode_url_and_arabic_record() {
        let r = registry();
        let a = r.analyze(
            "https://مثال.example/تسجيل|مستخدم0@example.com|كلمة123!",
            &[1u8; 32],
            false,
        );
        // URL plus its derived registrable-domain field.
        assert_eq!(a.fields.len(), 4);
        assert_eq!(a.fields[0].category, Cat::Url);
        assert_eq!(a.fields[1].category, Cat::Domain);
        assert_eq!(a.fields[2].category, Cat::Email);
        assert_eq!(a.fields[3].category, Cat::Password);
        assert_eq!(a.classification, "URL_EMAIL_PASSWORD");
    }

    #[test]
    fn json_string_decoding_utf8_and_unicode_escapes() {
        // Multi-byte UTF-8 must survive intact (was byte-wise `as char`).
        // Non-sensitive fields expose the decoded value via `display`.
        let r = registry();
        let a = r.analyze("{\"user\":\"m\u{fc}ller@example.com\",\"note\":\"caf\u{e9}\"}", &[1u8; 32], false);
        assert_eq!(a.fields[0].display.as_deref(), Some("m\u{fc}ller@example.com"));
        assert_eq!(a.fields[1].display.as_deref(), Some("caf\u{e9}"));
        // \uXXXX escapes, including a surrogate pair (emoji) and \b/\f.
        let b = r.analyze(
            "{\"user\":\"\\u0061\\u0040example.com\",\"note\":\"smile \\uD83D\\uDE00 \\b\\f\"}",
            &[1u8; 32], false,
        );
        assert_eq!(b.fields[0].display.as_deref(), Some("a@example.com"));
        assert_eq!(b.fields[1].display.as_deref(), Some("smile \u{1F600} \u{8}\u{c}"));
        // Malformed escape degrades to U+FFFD rather than failing the record.
        let c = r.analyze("{\"user\":\"bad\\uzzzz\"}", &[1u8; 32], false);
        assert_eq!(c.fields[0].display.as_deref(), Some("bad\u{fffd}zzzz"));
    }

    #[test]
    fn email_case_preserved_and_invalid_rejected() {
        let k = [7u8; 32];
        let r = registry();
        // Local part keeps its case in the dictionary key; only the
        // domain is case-insensitive (RFC 5321).
        let a = r.analyze("Alice.Smith+News@EXAMPLE.COM", &k, false);
        assert_eq!(a.fields[0].category, Cat::Email);
        assert_eq!(a.fields[0].display.as_deref(), Some("Alice.Smith+News@EXAMPLE.COM"));
        let b = r.analyze("Alice.Smith+News@example.com", &k, false);
        assert_eq!(a.fields[0].value_hash, b.fields[0].value_hash);
        let c = r.analyze("alice.smith+News@EXAMPLE.COM", &k, false);
        assert_ne!(a.fields[0].value_hash, c.fields[0].value_hash);
        // Dot-atom rules: these are not valid addresses.
        let bad = r.analyze("a..b@example.com", &k, false);
        assert_ne!(bad.fields[0].category, Cat::Email);
        let bad2 = r.analyze(".bob@example.com", &k, false);
        assert_ne!(bad2.fields[0].category, Cat::Email);
        // IDN domains are recognized.
        let idn = r.analyze("user@\u{043f}\u{0440}\u{0438}\u{043c}\u{0435}\u{0440}.\u{0440}\u{0444}", &k, false);
        assert_eq!(idn.fields[0].category, Cat::Email);
    }

    #[test]
    fn phone_e164_extension_and_domestic_verbatim() {
        let k = [9u8; 32];
        let r = registry();
        // International numbers canonicalize to E.164 for the key...
        let a = r.analyze("+44 (0)20 7946 0958", &k, false);
        assert_eq!(a.fields[0].category, Cat::Phone);
        let b = r.analyze("+44 20 7946 0958", &k, false);
        assert_eq!(a.fields[0].value_hash, b.fields[0].value_hash);
        // ...extension excluded from the E.164 form...
        let c = r.analyze("+1 212 555 1234 x88", &k, false);
        assert_eq!(c.fields[0].category, Cat::Phone);
        let d = r.analyze("+1 212 555 1234", &k, false);
        assert_eq!(c.fields[0].value_hash, d.fields[0].value_hash);
        // ...national numbers without '+' keep their exact text.
        let e = r.analyze("(020) 7946 0958", &k, false);
        assert_eq!(e.fields[0].category, Cat::Phone);
        assert_eq!(e.fields[0].display.as_deref(), Some("(020) 7946 0958"));
        let f = r.analyze("020 7946 0958", &k, false);
        assert_ne!(e.fields[0].value_hash, f.fields[0].value_hash);
    }

    #[test]
    fn ip_forms_strict_and_canonical() {
        let k = [11u8; 32];
        let r = registry();
        // Octal-looking and out-of-range octets are rejected as IPv4.
        let z = r.analyze("01.02.03.04", &k, false);
        assert_ne!(z.fields[0].category, Cat::Ipv4);
        let o = r.analyze("256.1.1.1", &k, false);
        assert_ne!(o.fields[0].category, Cat::Ipv4);
        // IPv6 canonical form (RFC 5952) drives the dictionary key.
        let a = r.analyze("2001:0DB8:0000:0000:0000:0000:0000:0001", &k, false);
        assert_eq!(a.fields[0].category, Cat::Ipv6);
        let b = r.analyze("2001:db8::1", &k, false);
        assert_eq!(a.fields[0].value_hash, b.fields[0].value_hash);
        // Malformed groups are rejected outright.
        let m1 = r.analyze("1:2:3", &k, false);
        assert_ne!(m1.fields[0].category, Cat::Ipv6);
        let m2 = r.analyze("2001:db8:::1", &k, false);
        assert_ne!(m2.fields[0].category, Cat::Ipv6);
    }

    #[test]
    fn uuid_shape_recognized_and_normalized() {
        let k = [13u8; 32];
        let r = registry();
        let a = r.analyze("session=550E8400-E29B-41D4-A716-446655440000", &k, false);
        assert_eq!(a.fields[0].category, Cat::AccountId);
        // case-insensitive hex keys the same dictionary entry
        let b = r.analyze("session=550e8400-e29b-41d4-a716-446655440000", &k, false);
        assert_eq!(a.fields[0].value_hash, b.fields[0].value_hash);
        // urn:uuid: prefix accepted
        let c = r.analyze("urn:uuid:550e8400-e29b-41d4-a716-446655440000", &k, false);
        assert_eq!(c.fields[0].category, Cat::AccountId);
        // near-miss (wrong length) is not forced into account_id
        let d = r.analyze("550e8400-e29b-41d4-a716-44665544000", &k, false);
        assert_ne!(d.fields[0].category, Cat::AccountId);
    }

    #[test]
    fn date_formats_ambiguity_and_canonical_keys() {
        let k = [17u8; 32];
        let r = registry();
        // CLF log time canonicalizes to the same UTC key as plain ISO.
        let clf = r.analyze("17/Oct/2024:08:12:34 +0200", &k, false);
        assert_eq!(clf.fields[0].category, Cat::Timestamp);
        let iso = r.analyze("2024-10-17T06:12:34Z", &k, false);
        assert_eq!(iso.fields[0].category, Cat::Timestamp);
        assert_eq!(clf.fields[0].value_hash, iso.fields[0].value_hash);
        // Day-first / month-first / ISO agree once the order is certain.
        let dmy = r.analyze("31/12/2024 23:59:59", &k, false);
        assert_eq!(dmy.fields[0].category, Cat::Timestamp);
        let mdy = r.analyze("12/31/2024", &k, false);
        assert_eq!(mdy.fields[0].category, Cat::Timestamp);
        let ymd_dt = r.analyze("2024-12-31T23:59:59", &k, false);
        let ymd_d = r.analyze("2024-12-31", &k, false);
        assert_eq!(dmy.fields[0].value_hash, ymd_dt.fields[0].value_hash);
        assert_eq!(mdy.fields[0].value_hash, ymd_d.fields[0].value_hash);
        // Ambiguous day/month order: flagged, never converted.
        let amb = r.analyze("01/02/2024", &k, false);
        assert_eq!(amb.fields[0].category, Cat::Timestamp);
        assert!(amb.fields[0].ambiguous);
        let other = r.analyze("02/01/2024", &k, false);
        assert_ne!(amb.fields[0].value_hash, other.fields[0].value_hash);
        // Impossible calendar dates are not timestamps.
        let bad = r.analyze("2024-02-30", &k, false);
        assert_ne!(bad.fields[0].category, Cat::Timestamp);
        let bad2 = r.analyze("31/02/2024", &k, false);
        assert_ne!(bad2.fields[0].category, Cat::Timestamp);
        // Epoch with explicit time label -> UTC key.
        let ep = r.analyze("timestamp=1700000000", &k, false);
        assert_eq!(ep.fields[0].category, Cat::Timestamp);
        let epi = r.analyze("timestamp=2023-11-14T22:13:20Z", &k, false);
        assert_eq!(ep.fields[0].value_hash, epi.fields[0].value_hash);
    }

    #[test]
    fn url_normalization_and_registrable_domain_fields() {
        let k = [5u8; 32];
        let r = registry();
        let a = r.analyze(
            "https://Login.API.Example.CO.UK:8443/deep/path?q=1#frag",
            &k,
            false,
        );
        assert_eq!(a.fields[0].category, Cat::Url);
        // display keeps the original text untouched
        assert_eq!(
            a.fields[0].display.as_deref(),
            Some("https://Login.API.Example.CO.UK:8443/deep/path?q=1#frag")
        );
        // derived registrable-domain field
        assert_eq!(a.fields.len(), 2);
        assert_eq!(a.fields[1].category, Cat::Domain);
        assert_eq!(a.fields[1].display.as_deref(), Some("example.co.uk"));
        // scheme/host case and the default port are normalization-only
        let x = r.analyze("https://WWW.Example.COM/a", &k, false);
        let y = r.analyze("https://www.example.com/a", &k, false);
        assert_eq!(x.fields[0].value_hash, y.fields[0].value_hash);
        let z = r.analyze("https://www.example.com:443/a", &k, false);
        assert_eq!(x.fields[0].value_hash, z.fields[0].value_hash);
        let w = r.analyze("https://www.example.com:8443/a", &k, false);
        assert_ne!(x.fields[0].value_hash, w.fields[0].value_hash);
        // path case is preserved (case-sensitive per RFC 3986)
        let p1 = r.analyze("https://example.com/Path", &k, false);
        let p2 = r.analyze("https://example.com/path", &k, false);
        assert_ne!(p1.fields[0].value_hash, p2.fields[0].value_hash);
        // subdomain and registered domain are both stored
        let sub = r.analyze("www.example.com", &k, false);
        assert_eq!(sub.fields[0].display.as_deref(), Some("www.example.com"));
        assert!(sub.fields.iter().any(|f| f.display.as_deref() == Some("example.com")));
        let apex = r.analyze("example.com", &k, false);
        assert_eq!(apex.fields.len(), 1); // nothing new to derive
    }

    #[test]
    fn name_labels_map_to_metadata_with_alternative() {
        let k = [21u8; 32];
        let r = registry();
        let a = r.analyze("name=Alice Smith", &k, false);
        assert_eq!(a.fields[0].category, Cat::Metadata);
        assert_eq!(a.fields[0].confidence, 860);
        assert!(a.fields[0].alternatives.iter().any(|(c, _)| *c == Cat::Username));
        // other meta labels keep their historical confidence
        let b = r.analyze("status=active", &k, false);
        assert_eq!(b.fields[0].category, Cat::Metadata);
        assert_eq!(b.fields[0].confidence, 780);
    }

    #[test]
    fn malformed_bracketed_urls_do_not_panic() {
        let k = [23u8; 32];
        let r = registry();
        // Real-corpus crash: an authority starting with '[' but never
        // closed made `&hostport[..=close]` slice to `..=len` (panic at
        // recognize.rs:2103, "end byte index N ... string of length N").
        assert_eq!(normalize_url("http://[abc"), "http://[abc");
        assert_eq!(normalize_url("HTTP://[ABC"), "http://[abc");
        assert_eq!(normalize_url("http://[2001:db8"), "http://[2001:db8");
        assert_eq!(
            normalize_url("http://[fd00::1/health"),
            "http://[fd00::1/health"
        );
        // Well-formed bracketed authorities keep their normalization:
        // default port dropped, non-default kept, host lowercased.
        assert_eq!(normalize_url("http://[::1]:80/x"), "http://[::1]/x");
        assert_eq!(normalize_url("http://[::1]:8080/x"), "http://[::1]:8080/x");
        // End-to-end through kv and delimited records — the real-corpus
        // paths that reached normalize_url with a malformed authority.
        for s in [
            "url=http://[abc",
            "{\"url\":\"http://[fd00::1/health\"}",
            "host=ftp://[2001:db8",
        ] {
            let a = r.analyze(s, &k, false);
            let url = a
                .fields
                .iter()
                .find(|f| f.category == Cat::Url)
                .unwrap_or_else(|| panic!("expected Url field for {s:?}"));
            assert!(
                url.display.as_deref().unwrap_or("").contains('['),
                "display must keep the original authority for {s:?}"
            );
        }
    }

    #[test]
    fn unknown_fields_are_preserved() {
        let r = registry();
        let a = r.analyze("user@example.com", &[1u8; 32], false);
        assert_eq!(a.fields.len(), 1);
        assert_eq!(a.fields[0].category, Cat::Email);
        assert!(a.tags.contains(&"PARTIAL_RECORD"));
    }
}



