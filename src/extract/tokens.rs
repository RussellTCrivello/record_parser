//! Stage 5 — token classification: is this field an email, a phone, a username,
//! a URL, or none of them?
//!
//! Classification is evidence-based and deliberately conservative.  A blob of
//! text is never called a username merely because it is not an email address:
//! prose, log levels, timestamps and bare numbers are recognised as what they
//! are, so that log files do not turn into account records.

use super::psl::{to_ascii_host, valid_hostname, Psl};
use super::url::looks_like_url;

/// Log levels and severities.  A token from this set is scaffolding, not an
/// account name, and a leading one is noise the sanitiser may remove.
pub const LOG_LEVELS: [&str; 14] = [
    "TRACE", "DEBUG", "INFO", "NOTICE", "WARN", "WARNING", "ERROR", "ERR", "CRITICAL", "CRIT", "FATAL",
    "ALERT", "EMERG", "SEVERE",
];

/// What a token is, as far as the engine can tell from its shape alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    Url,
    Email,
    Phone,
    Username,
    Other,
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
    if (has_plus || text.starts_with("00")) && digits >= 8 && digits <= 15 {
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

/// Schemes that make `word://…` a URL rather than `username:password`.  A
/// reading that would split a URL into a user called `https` is not a reading.
pub fn is_url_scheme(text: &str) -> bool {
    matches!(
        text.to_ascii_lowercase().as_str(),
        "http"
            | "https"
            | "ftp"
            | "ftps"
            | "sftp"
            | "ssh"
            | "ws"
            | "wss"
            | "file"
            | "git"
            | "smb"
            | "telnet"
            | "ldap"
            | "ldaps"
            | "smtp"
            | "imap"
    )
}

/// Canonical E.164 form of a telephone number, when the text carries a country
/// context: a leading `+` with its country code, or the `00` international
/// prefix.  A national number has no country code that can be derived from it,
/// so it is never guessed -- it stays as supplied, with
/// `phone_without_country_code` on the record.
///
/// The original text is always kept in `phone_original`; this is the optional
/// companion the schema allows.
pub fn normalise_phone(text: &str) -> Option<String> {
    let text = text.trim();
    let plus = text.starts_with('+');
    let zero_zero = text.starts_with("00");
    if !plus && !zero_zero {
        return None;
    }
    // `+31 (0)6 1234 5678`: a bracketed trunk prefix is not part of the number.
    let cleaned = text.replace("(0)", "");
    let digits: String = cleaned.chars().filter(|c| c.is_ascii_digit()).collect();
    let digits = if plus {
        digits
    } else {
        // The `00` prefix said "international"; E.164 says the same with `+`.
        digits.get(2..)?.to_string()
    };
    if digits.len() < 8 || digits.len() > 15 {
        return None;
    }
    Some(format!("+{}", digits))
}

/// Whether the text can serve as a username: one token, bounded length, not an
/// address and not a phone number.
pub fn is_username(text: &str, psl: &Psl) -> bool {
    let text = text.trim();
    if text.is_empty() || text.chars().count() > 64 || text.chars().count() < 3 {
        return false;
    }
    if text.contains(char::is_whitespace) || text.chars().any(|c| c.is_control()) {
        return false;
    }
    // Prose, log levels, dates, addresses and bare hostnames are not account
    // names, and neither is a token with no letter or digit in it at all.
    if looks_like_prose(text) || is_log_level(text) || date_like(text) {
        return false;
    }
    if !text.chars().any(|c| c.is_alphanumeric()) {
        return false;
    }
    if looks_like_url(text, psl) || is_email(text) || classify_phone(text).is_some() {
        return false;
    }
    // A short run of digits is a number, not an account name; four or more
    // digits can be a numeric username (longer runs are telephone numbers,
    // which were already handled above).
    if text.chars().all(|c| c.is_ascii_digit()) && text.chars().count() < 4 {
        return false;
    }
    // Resembling an email address without being one (`jdoe@local`) is the
    // documented username case; a bare `@` or a domain-like tail is not.
    if let Some((local, domain)) = text.split_once('@') {
        if local.is_empty() || domain.is_empty() {
            return false;
        }
        if domain.contains('.') {
            return false;
        }
    }
    !text.starts_with('.') && !text.ends_with('.') && !text.starts_with('-') && !text.ends_with('-')
}

/// `true` when the text is a log level or severity word.
pub fn is_log_level(text: &str) -> bool {
    let upper = text.trim().to_ascii_uppercase();
    LOG_LEVELS.contains(&upper.as_str())
}

/// `true` when the text reads as prose: several words, mostly alphabetic, and
/// no credential punctuation (`@`, `:`, `|`, `;`, `://`) anywhere in it.  Prose
/// is the shape of log messages and descriptions, not of account fields.
pub fn looks_like_prose(text: &str) -> bool {
    let words: Vec<&str> = text.split_whitespace().collect();
    if words.len() < 2 {
        return false;
    }
    if text.contains(['@', ':', '|', ';', '=', '"', '/']) {
        return false;
    }
    let alphabetic = words
        .iter()
        .filter(|word| word.chars().all(|c| c.is_alphabetic() || c == ',' || c == '.'))
        .count();
    alphabetic * 4 >= words.len() * 3
}

/// Evidence that a token really is an account name rather than a bare word:
/// letters mixed with digits, an internal separator, or a handle-like prefix.
pub fn username_evidence(text: &str) -> bool {
    let text = text.trim();
    let has_letter = text.chars().any(|c| c.is_alphabetic());
    let has_digit = text.chars().any(|c| c.is_ascii_digit());
    if has_letter && has_digit {
        return true;
    }
    text.chars().any(|c| matches!(c, '_' | '.' | '-' | '+' | '@' | '#' | '$' | '%' | '&' | '\'' | '!' | '~'))
}

/// Evidence that a token really is a password rather than a word: a digit, a
/// symbol, or enough length that it is not a status word.
pub fn password_evidence(text: &str) -> bool {
    let text = text.trim();
    if text.chars().count() >= 8 {
        return true;
    }
    text.chars().any(|c| c.is_ascii_digit() || (!c.is_alphanumeric() && c != ' '))
}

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

