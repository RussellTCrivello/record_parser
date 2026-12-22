use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
    0x5be0cd19,
];

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
    0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
    0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
    0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
    0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
    0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
];

pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total: u64,
}

impl Sha256 {
    pub fn new() -> Self {
        Sha256 { state: H0, buf: [0u8; 64], buf_len: 0, total: 0 }
    }

    fn compress(&mut self, block: &[u8]) {
        debug_assert_eq!(block.len(), 64);
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4], block[i * 4 + 1], block[i * 4 + 2], block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (s, v) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }

    fn feed(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        // Compress full blocks in place without copying them into a
        // temporary [u8; 64] first (the old code copied every block).
        while data.len() >= 64 {
            self.compress(&data[..64]);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        self.feed(data);
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total.wrapping_mul(8);
        // Padding without allocating a Vec: feed 0x80, zeros, then the
        // 64-bit length, driving the same block machinery. `total` must
        // not grow during padding, so feed via the internal path that
        // does not update `total` (feed itself does not touch total;
        // only update does).
        self.feed(&[0x80u8]);
        // Pad with zeros until the buffered length is 56 mod 64.
        // buf_len is now in 1..=64; feed zeros in small steps.
        while self.buf_len != 56 {
            self.feed(&[0u8]);
        }
        self.feed(&bit_len.to_be_bytes());
        debug_assert_eq!(self.buf_len, 0);
        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn hash(data: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(data);
        h.finalize()
    }
}

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

pub fn hex(bytes: &[u8]) -> String {
    // Lookup-table hex (the old format! per byte allocated a String per
    // byte). Called per file (archive path) and per HMAC (source key).
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX_DIGITS[(b >> 4) as usize] as char);
        s.push(HEX_DIGITS[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    // Streaming HMAC without allocating Vecs for the padded key + data.
    // This runs per field value (value_hash) and per source path, so
    // allocation overhead dominated for short values.
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = Sha256::hash(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = key_block[i] ^ 0x36;
        opad[i] = key_block[i] ^ 0x5c;
    }
    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(data);
    let ih = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&ih);
    outer.finalize()
}

/// Encrypt-then-MAC using a SHA-256 counter-mode keystream and HMAC-SHA256.
/// This is NOT a vetted AEAD; see README for the production recommendation.
pub fn encrypt(key: &[u8], plaintext: &[u8], nonce: &[u8]) -> (Vec<u8>, [u8; 32]) {
    let mut ct = Vec::with_capacity(plaintext.len());
    let mut counter: u64 = 0;
    let mut off = 0;
    while off < plaintext.len() {
        // Streaming keystream block (no seed Vec allocation per block).
        let mut h = Sha256::new();
        h.update(key);
        h.update(nonce);
        h.update(&counter.to_be_bytes());
        let ks = h.finalize();
        let n = 32.min(plaintext.len() - off);
        for i in 0..n {
            ct.push(plaintext[off + i] ^ ks[i]);
        }
        off += n;
        counter += 1;
    }
    let mut tagged = Vec::with_capacity(nonce.len() + ct.len());
    tagged.extend_from_slice(nonce);
    tagged.extend_from_slice(&ct);
    let tag = hmac_sha256(key, &tagged);
    (ct, tag)
}

pub fn decrypt(key: &[u8], nonce: &[u8], ct: &[u8], tag: &[u8; 32]) -> Option<Vec<u8>> {
    let mut tagged = Vec::with_capacity(nonce.len() + ct.len());
    tagged.extend_from_slice(nonce);
    tagged.extend_from_slice(ct);
    let expected = hmac_sha256(key, &tagged);
    if !constant_eq(&expected, tag) {
        return None;
    }
    let mut pt = Vec::with_capacity(ct.len());
    let mut counter: u64 = 0;
    let mut off = 0;
    while off < ct.len() {
        let mut h = Sha256::new();
        h.update(key);
        h.update(nonce);
        h.update(&counter.to_be_bytes());
        let ks = h.finalize();
        let n = 32.min(ct.len() - off);
        for i in 0..n {
            pt.push(ct[off + i] ^ ks[i]);
        }
        off += n;
        counter += 1;
    }
    Some(pt)
}

pub fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn random_bytes(n: usize) -> Result<Vec<u8>> {
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        let mut out = vec![0u8; n];
        f.read_exact(&mut out)?;
        return Ok(out);
    }
    // Documented fallback for platforms without /dev/urandom: NOT cryptographically secure.
    let mut seed = Vec::new();
    seed.extend_from_slice(&SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos().to_be_bytes());
    seed.extend_from_slice(&std::process::id().to_be_bytes());
    let mut out = Vec::with_capacity(n);
    let mut counter: u64 = 0;
    while out.len() < n {
        seed.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&Sha256::hash(&seed));
        counter += 1;
    }
    out.truncate(n);
    Ok(out)
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn ensure_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    Ok(())
}

pub fn file_size(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

pub fn dir_size(path: &Path) -> Result<u64> {
    let mut total = 0u64;
    if !path.exists() {
        return Ok(0);
    }
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        if meta.is_dir() {
            total += dir_size(&entry.path())?;
        } else {
            total += meta.len();
        }
    }
    Ok(total)
}

pub fn glob_match(pattern: &str, text: &str) -> bool {
    let (neg, p) = match pattern.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, pattern),
    };
    let matched = wild_match(p, text);
    if neg { !matched } else { matched }
}

fn wild_match(pattern: &str, text: &str) -> bool {
    // Fast paths for the common include/exclude shapes (e.g. "*.txt").
    // The general DP below is O(|pattern| * |text|) with two Vec
    // allocations per call; walk calls it per file per pattern.
    if pattern == "*" {
        return true;
    }
    if !pattern.contains('*') && !pattern.contains('?') {
        return pattern == text;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if !suffix.contains('*') && !suffix.contains('?') {
            return text.len() >= suffix.len() + 1
                && text.as_bytes()[text.len() - suffix.len() - 1] == b'.'
                && text.ends_with(suffix);
        }
    }
    if pattern.ends_with('*') && !pattern[..pattern.len() - 1].contains('*') && !pattern[..pattern.len() - 1].contains('?') {
        return text.starts_with(&pattern[..pattern.len() - 1]);
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut dp = vec![false; t.len() + 1];
    dp[0] = true;
    for &c in &p {
        let mut next = vec![false; t.len() + 1];
        if c == '*' {
            next[0] = dp[0];
        }
        for j in 1..=t.len() {
            next[j] = if c == '*' {
                next[j - 1] || dp[j]
            } else if c == '?' || c == t[j - 1] {
                dp[j - 1]
            } else {
                false
            };
        }
        dp = next;
    }
    dp[t.len()]
}

/// Total physical RAM in bytes (best effort; 0 when undetectable).
/// Used to size the SQLite page cache for the machine at hand instead
/// of a fixed 16 MiB that under-uses high-end hardware.
pub fn total_memory_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(s) = fs::read_to_string("/proc/meminfo") {
            for line in s.lines() {
                if let Some(rest) = line.strip_prefix("MemTotal:") {
                    let kb: u64 = rest
                        .split_whitespace()
                        .next()
                        .and_then(|n| n.parse().ok())
                        .unwrap_or(0);
                    if kb > 0 {
                        return kb * 1024;
                    }
                }
            }
        }
    }
    0
}

/// SQLite cache_size in KiB (negative means KiB in SQLite). Scales with
/// RAM: 1/16 of RAM clamped to [64 MiB, 1 GiB], defaulting to 256 MiB.
pub fn sqlite_cache_kib() -> i64 {
    let ram = total_memory_bytes();
    if ram == 0 {
        return -262144;
    }
    let target = (ram / 16).clamp(64 * 1024 * 1024, 1024 * 1024 * 1024);
    let kib = (target / 1024) as i64;
    -kib
}

/// Escape text for embedding in XML, and sanitise it to the XML 1.0 `Char`
/// production.
///
/// Markup characters become entities; characters XML 1.0 forbids (control
/// bytes such as `0x01`-`0x08`, `0x0B`, `0x0C`, `0x0E`-`0x1F`, and the
/// noncharacters `U+FFFE`/`U+FFFF`) cannot be expressed as character
/// references either — writing them verbatim makes Excel reject the sheet
/// with "Illegal xml character" and repair the file by dropping its
/// content. Corpus data legitimately contains such bytes, so they are
/// replaced with `U+FFFD`: the cell keeps its shape and the substitution
/// stays visible instead of silently merging words together.
pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if is_xml10_char(c) => out.push(c),
            _ => out.push('\u{FFFD}'),
        }
    }
    out
}

/// True when `c` belongs to the XML 1.0 `Char` production:
/// `#x9 | #xA | #xD | [#x20-#xD7FF] | [#xE000-#xFFFD] | [#x10000-#x10FFFF]`.
fn is_xml10_char(c: char) -> bool {
    matches!(
        c,
        '\u{9}' | '\u{A}' | '\u{D}'
            | '\u{20}'..='\u{D7FF}'
            | '\u{E000}'..='\u{FFFD}'
            | '\u{10000}'..='\u{10FFFF}'
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Reference,
    Archive,
    Hybrid,
}

impl Mode {
    pub fn parse(s: &str) -> Option<Mode> {
        match s.to_ascii_lowercase().as_str() {
            "reference" | "ref" => Some(Mode::Reference),
            "archive" | "compressed" => Some(Mode::Archive),
            "hybrid" => Some(Mode::Hybrid),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Reference => "reference",
            Mode::Archive => "archive",
            Mode::Hybrid => "hybrid",
        }
    }

    pub fn code(self) -> i64 {
        match self {
            Mode::Reference => 0,
            Mode::Archive => 1,
            Mode::Hybrid => 2,
        }
    }

    pub fn from_code(c: i64) -> Mode {
        match c {
            1 => Mode::Archive,
            2 => Mode::Hybrid,
            _ => Mode::Reference,
        }
    }

    pub fn stores_payload(self) -> bool {
        self != Mode::Reference
    }
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            _ => out.push(c),
        }
    }
    out
}

pub fn read_lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

pub fn io_err(msg: &str) -> Box<dyn std::error::Error + Send + Sync> {
    Box::new(io::Error::new(io::ErrorKind::Other, msg.to_string()))
}

/// Packed record-field entry: ordinal, dictionary ID, confidence, ambiguity,
/// and category. Category is used only to build the record's category bitmask.
pub fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

pub fn read_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0;
    loop {
        if *pos >= data.len() || shift > 63 {
            return None;
        }
        let byte = data[*pos];
        *pos += 1;
        result |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return Some(result);
        }
        shift += 7;
    }
}

pub fn pack_fields(entries: &[(usize, i64, u16, bool, i32)]) -> (Vec<u8>, i64) {
    let mut data = Vec::new();
    let mut mask = 0i64;
    for &(ordinal, dict_id, confidence, ambiguous, category) in entries {
        put_varint(&mut data, ordinal as u64);
        put_varint(&mut data, dict_id as u64);
        data.extend_from_slice(&confidence.to_le_bytes());
        data.push(if ambiguous { 1 } else { 0 });
        if (0..63).contains(&category) {
            mask |= 1i64 << category;
        }
    }
    (data, mask)
}

pub fn unpack_fields(data: &[u8]) -> Option<Vec<(usize, i64, u16, bool)>> {
    let mut pos = 0;
    let mut out = Vec::new();
    while pos < data.len() {
        let ordinal = read_varint(data, &mut pos)? as usize;
        let dict_id = read_varint(data, &mut pos)? as i64;
        if pos + 3 > data.len() {
            return None;
        }
        let confidence = u16::from_le_bytes([data[pos], data[pos + 1]]);
        let ambiguous = data[pos + 2] != 0;
        pos += 3;
        out.push((ordinal, dict_id, confidence, ambiguous));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_vectors() {
        assert_eq!(
            hex(&Sha256::hash(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&Sha256::hash(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let mut h = Sha256::new();
        h.update(b"a");
        h.update(b"bc");
        assert_eq!(h.finalize(), Sha256::hash(b"abc"));
    }

    #[test]
    fn hmac_rfc4231() {
        let key = vec![0x0bu8; 20];
        assert_eq!(
            hex(&hmac_sha256(&key, b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn authenticated_encryption_roundtrip() {
        let key = [7u8; 32];
        let nonce = [9u8; 12];
        let (ct, tag) = encrypt(&key, b"secret value", &nonce);
        assert_eq!(decrypt(&key, &nonce, &ct, &tag).unwrap(), b"secret value");
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert!(decrypt(&key, &nonce, &bad, &tag).is_none());
    }

    #[test]
    fn globbing() {
        assert!(glob_match("*.txt", "a.txt"));
        assert!(!glob_match("*.txt", "a.log"));
        assert!(glob_match("!*.log", "a.txt"));
        assert!(glob_match("a?c", "abc"));
    }
}

/// Environment-gated phase timers (`DV_TIMING=1`): whole-run totals for
/// analysis, line reads, inserts, progress writes, chunk discovery, and
/// archive storage. Zero overhead when disabled.
pub mod timing {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::OnceLock;
    use std::time::Instant;

    pub static ANALYZE: AtomicU64 = AtomicU64::new(0);
    pub static READ: AtomicU64 = AtomicU64::new(0);
    pub static INSERT: AtomicU64 = AtomicU64::new(0);
    pub static PROGRESS: AtomicU64 = AtomicU64::new(0);
    pub static RANGES: AtomicU64 = AtomicU64::new(0);
    pub static ARCHIVE: AtomicU64 = AtomicU64::new(0);
    pub static UPSERT: AtomicU64 = AtomicU64::new(0);
    pub static RECORD: AtomicU64 = AtomicU64::new(0);
    pub static COMMIT: AtomicU64 = AtomicU64::new(0);

    pub fn on() -> bool {
        static ON: OnceLock<bool> = OnceLock::new();
        *ON.get_or_init(|| std::env::var("DV_TIMING").is_ok())
    }

    pub struct Timer {
        slot: &'static AtomicU64,
        start: Option<Instant>,
    }

    pub fn timer(slot: &'static AtomicU64) -> Timer {
        Timer {
            slot,
            start: on().then(Instant::now),
        }
    }

    impl Drop for Timer {
        fn drop(&mut self) {
            if let Some(start) = self.start {
                let nanos = start.elapsed().as_nanos() as u64;
                self.slot.fetch_add(nanos, Ordering::Relaxed);
            }
        }
    }

    fn ms(v: u64) -> f64 {
        v as f64 / 1_000_000.0
    }

    pub fn report(label: &str) {
        if !on() {
            return;
        }
        let g = |s: &AtomicU64| s.load(Ordering::Relaxed);
        eprintln!(
            "[timing] {label} analyze={:.0}ms read={:.0}ms insert={:.0}ms (upsert={:.0} record={:.0} commit={:.0}) progress={:.0}ms ranges={:.0}ms archive={:.0}ms",
            ms(g(&ANALYZE)),
            ms(g(&READ)),
            ms(g(&INSERT)),
            ms(g(&UPSERT)),
            ms(g(&RECORD)),
            ms(g(&COMMIT)),
            ms(g(&PROGRESS)),
            ms(g(&RANGES)),
            ms(g(&ARCHIVE)),
        );
    }
}


#[cfg(test)]
mod xml_escape_tests {
    use super::xml_escape;

    #[test]
    fn escapes_markup_characters() {
        assert_eq!(
            xml_escape(r#"<a href="x">&'y'"#),
            "&lt;a href=&quot;x&quot;&gt;&amp;&apos;y&apos;"
        );
    }

    #[test]
    fn passes_legal_xml_text_through_unchanged() {
        let s = "héllo\ttab\nline\rreturn 世界 \u{1F600} plain ";
        assert_eq!(xml_escape(s), s);
    }

    #[test]
    fn replaces_xml_illegal_characters_with_replacement_char() {
        // Control bytes forbidden by XML 1.0 (and not representable as
        // character references) plus the noncharacters U+FFFE/U+FFFF.
        let dirty = "a\u{1}b\u{8}c\u{B}d\u{C}e\u{1F}f\u{1E}g\u{FFFE}h\u{FFFF}i";
        assert_eq!(
            xml_escape(dirty),
            "a\u{FFFD}b\u{FFFD}c\u{FFFD}d\u{FFFD}e\u{FFFD}f\u{FFFD}g\u{FFFD}h\u{FFFD}i"
        );
        // Tab, LF and CR are legal in XML and must survive.
        assert_eq!(xml_escape("a\u{9}b\u{A}c\u{D}d"), "a\u{9}b\u{A}c\u{D}d");
    }

    #[test]
    fn output_contains_only_xml10_characters() {
        for s in [
            "",
            "\u{0}",
            "\u{1}\u{B}\u{C}\u{1F}",
            "\u{FFFE}\u{FFFF}",
            "mixed\u{1}text\u{7F}ok", // DEL (0x7F) is legal in XML 1.0
            "emoji \u{1F600} cjk 世界",
        ] {
            for c in xml_escape(s).chars() {
                let legal = matches!(
                    c,
                    '\u{9}' | '\u{A}' | '\u{D}'
                        | '\u{20}'..='\u{D7FF}'
                        | '\u{E000}'..='\u{FFFD}'
                        | '\u{10000}'..='\u{10FFFF}'
                );
                assert!(legal, "xml_escape produced illegal U+{:04X} from {s:?}", c as u32);
            }
        }
    }
}
