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
        let tail = r#"(?:/[^\s,;|"'\\:=]*)?(?:\?[^\s,;|"'\\:=]*)?"#;
        Ok(Patterns {
            url_scheme: Regex::new(&format!(r"(?:[A-Za-z][A-Za-z0-9+.\-]*://|www\.){}(?::\d{{1,5}})?{}", host_ascii, tail))?,
            url_bare: Regex::new(&format!(r"{}{}", host_ascii, tail))?,
            url_scheme_unicode: Regex::new(&format!(r"(?:[A-Za-z][A-Za-z0-9+.\-]*://|www\.){}(?::\d{{1,5}})?{}", host_unicode, tail))?,
            url_bare_unicode: Regex::new(&format!(r"{}{}", host_unicode, tail))?,
            ipv6_span: Regex::new(r"(?:[0-9A-Fa-f]{1,4}:){2,}[0-9A-Fa-f:.]*")?,
            email: Regex::new(r"^[^\s@]+@[^\s@]+\.[A-Za-z]{2,}$")?,
            domain: Regex::new(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}$")?,
            domain_unicode: Regex::new(r"^(?:[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?\.)+\p{L}{2,}$")?,
            bracket: Regex::new(r"\[[^\]]*\]")?,
            port_colon: Regex::new(r":\d{1,5}(?:\D|$)")?,
            ipv4: Regex::new(r"^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?$")?,
            ipv6_literal: Regex::new(r"^\[?([0-9A-Fa-f:.]+)\]?(?::(\d{1,5}))?$")?,
            phone: Regex::new(r"^\+?[0-9][0-9\-\s().]{6,24}$")?,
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
];

const PASSWORD_LABELS: &[&str] = &["pass", "password", "pwd", "passwd", "secret", "credential"];
const ID_LABELS: &[&str] = &["id", "uid", "account_id", "source_id", "record_id"];
const TIME_LABELS: &[&str] = &["created", "expires", "expiry", "timestamp", "date"];
const META_LABELS: &[&str] = &[
    "status", "method", "auth_method", "source", "service", "app", "protocol", "note",
    "metadata", "path", "endpoint", "account",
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
            if p.email.is_match(v) { out.push(cand(Cat::Email, 960, "explicit_label")); }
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
    if v.contains('@') && p.email.is_match(v) {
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
            let mut c = cand(Cat::Url, if has_scheme { 940 } else { 780 }, "url_parse");
            c.alternatives.push((Cat::Domain, 400));
            out.push(c);
            let _ = host;
        }
    }
    if v.len() >= 10 && v.contains('-') && p.iso_ts.is_match(v) {
        let mut c = cand(Cat::Timestamp, 900, "iso8601");
        c.alternatives.push((Cat::Metadata, 200));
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
        if v.len() == 10 || v.len() == 13 {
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
    if v.len() >= 7 && v.as_bytes().first().map(|b| b.is_ascii_digit() || *b == b'+').unwrap_or(false) && p.phone.is_match(v) && v.chars().any(|c| "-+ ().".contains(c)) {
        let mut c = cand(Cat::Phone, 850, "phone_shape");
        c.alternatives.push((Cat::NumericalId, 250));
        out.push(c);
    }
    if is_ident_fast(v) && !is_digits_fast(v, p) {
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
    parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok())
}

fn valid_ipv6(s: &str) -> bool {
    s.contains(':') && s.chars().all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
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
                || primary.method == "entropy_shape";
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

fn normalize_value(value: &str, cat: Cat) -> String {
    match cat {
        Cat::Email | Cat::Domain | Cat::Url | Cat::Username => value.trim().to_ascii_lowercase(),
        Cat::Ipv4 | Cat::Ipv6 => value.trim().to_ascii_lowercase(),
        _ => value.trim().to_string(),
    }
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
        assert_eq!(a.fields.len(), 3);
        assert_eq!(a.fields[0].category, Cat::Url);
        assert_eq!(a.fields[1].category, Cat::Email);
        assert_eq!(a.fields[2].category, Cat::Password);
        assert!(a.fields[2].display.is_none());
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
        assert_eq!(a.fields.len(), 3);
        assert_eq!(a.fields[0].category, Cat::Url);
        assert_eq!(a.fields[1].category, Cat::Email);
        assert_eq!(a.fields[2].category, Cat::Password);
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
    fn unknown_fields_are_preserved() {
        let r = registry();
        let a = r.analyze("user@example.com", &[1u8; 32], false);
        assert_eq!(a.fields.len(), 1);
        assert_eq!(a.fields[0].category, Cat::Email);
        assert!(a.tags.contains(&"PARTIAL_RECORD"));
    }
}
