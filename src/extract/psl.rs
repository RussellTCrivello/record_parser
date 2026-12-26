//! Stage 3 — the Public Suffix List, punycode and host validation.
//!
//! The list is snapshotted into the repository (`data/public_suffix_list.dat`)
//! so extraction is reproducible offline and cannot change underneath a run.
//! Registrable domains are the *only* thing derived from it: when the list has
//! no answer the domain stays `null` and the record says so, because a
//! manufactured domain would be worse than an unresolved one.

// --------------------------------------------------------- public suffix

/// The vendored Public Suffix List snapshot (A-labels only).
pub const PSL_TEXT: &str = include_str!("../../data/public_suffix_list.dat");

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

