//! Stage 4 — URL identification and decomposition.
//!
//! `parse_url` never fails.  A URL the engine cannot fully explain keeps its
//! original text and gains a note (`invalid_url`, `invalid_host`,
//! `invalid_port`); it is never re-read as something else, so a malformed URL
//! can never turn a credential record into a username record.
//!
//! Nothing here touches the network.  There is no DNS lookup, no request and no
//! authentication: every field comes from the characters in the record.

use super::psl::{to_ascii_host, valid_hostname, Psl};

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
    let mut userinfo_text: Option<&str> = None;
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
                        // The userinfo is part of the URL's authority and is
                        // kept in `url_normalized` verbatim: dropping it would
                        // silently change which resource the URL names.
                        userinfo_text = Some(&authority[..at]);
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
            if let Some(info) = userinfo_text {
                normalized.push_str(info);
                normalized.push('@');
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

