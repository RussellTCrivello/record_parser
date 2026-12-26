//! Stage 3 — noise harmonisation.
//!
//! Real dumps are wrapped in scaffolding: row numbers, timestamps, log levels,
//! bullets, `[42]` counters, quotes, angle brackets, trailing commas, comments.
//! None of that is part of a credential, and all of it varies, so the engine
//! does not pattern-match one blessed shape: it *enumerates* the plausible
//! readings of a line (the line itself, plus every combination of stripping a
//! recognised leading decoration and a recognised trailing one) and lets the
//! layout stage judge them by what they actually parse into.
//!
//! Two rules keep this honest:
//!
//! * every removal has a name in the note vocabulary, so a record always says
//!   what was cut away;
//! * a candidate may only ever *improve* a reading.  It is allowed to win over
//!   the raw line only when the raw line yields no storable record, or one that
//!   contradicts itself.  A line that already parses is never rewritten, so
//!   harmonisation cannot quietly change data that was already understood.
//!
//! Nothing here allocates: the candidates borrow the line and carry their notes
//! in fixed-size inline arrays, so a four-million-line input costs no more than
//! a one-line input.

use super::tokens::LOG_LEVELS;

/// Note names a candidate can carry.  Fixed capacity keeps `Notes` `Copy`, so
/// combining a leading and a trailing decoration costs nothing.
const MAX_NOTES: usize = 12;

/// A small, copyable set of note names.
#[derive(Clone, Copy, Debug)]
pub struct Notes {
    items: [&'static str; MAX_NOTES],
    len: u8,
}

impl Notes {
    const EMPTY: Notes = Notes {
        items: [""; MAX_NOTES],
        len: 0,
    };

    fn push(&mut self, note: &'static str) {
        if (self.len as usize) < MAX_NOTES {
            self.items[self.len as usize] = note;
            self.len += 1;
        }
    }

    fn join(&self, other: &Notes, extra: Option<&'static str>) -> Notes {
        let mut out = Notes::EMPTY;
        for note in self.as_slice() {
            out.push(note);
        }
        for note in other.as_slice() {
            out.push(note);
        }
        if let Some(note) = extra {
            out.push(note);
        }
        out
    }

    pub fn as_slice(&self) -> &[&'static str] {
        &self.items[..self.len as usize]
    }
}

/// One plausible reading of a raw line.
#[derive(Clone, Copy, Debug)]
pub struct Candidate<'a> {
    /// The text the layout stage should parse.
    pub text: &'a str,
    /// What had to be removed to get here (note vocabulary).
    pub notes: Notes,
    /// Bytes of context removed: the tie-break, so the least invasive reading
    /// of two equally good parses wins.
    pub cost: u32,
}

/// Hard cap on how many readings are offered for one line.  A pathological
/// prefix cannot turn one line into a hundred parses.
const MAX_CANDIDATES: usize = 32;

/// Every plausible reading of `line`, least invasive first.  The first
/// candidate is always the line itself.
pub fn candidates(line: &str) -> Vec<Candidate<'_>> {
    let mut out: Vec<Candidate<'_>> = Vec::with_capacity(MAX_CANDIDATES);

    let base = strip_bom(line);

    // Leading chain: the raw text, then progressively after each recognised
    // decoration, so `2026-01-02 03:04:05 INFO #1: …` yields every prefix.
    let mut leads: Vec<(usize, Notes)> = vec![(0, Notes::EMPTY)];
    let mut offset = 0usize;
    let mut notes = Notes::EMPTY;
    let mut steps = 0;
    while steps < 6 {
        match leading_decoration(&base[offset..]) {
            Some((consumed, note)) if consumed > 0 && offset + consumed < base.len() => {
                offset += consumed;
                notes.push(note);
                leads.push((offset, notes));
                steps += 1;
            }
            _ => break,
        }
    }

    // Trailing chain: the same, from the end inwards.
    let mut trails: Vec<(usize, Notes)> = vec![(base.len(), Notes::EMPTY)];
    let mut end = base.len();
    let mut notes = Notes::EMPTY;
    let mut steps = 0;
    while steps < 4 {
        match trailing_decoration(&base[..end]) {
            Some((new_end, note)) if new_end > 0 && new_end < end => {
                end = new_end;
                notes.push(note);
                trails.push((end, notes));
                steps += 1;
            }
            _ => break,
        }
    }

    // Wrappers (`"…"`, `(…)`, `<…>`, `[…]`, `{…}`) are pairs.
    let wrapper = wrapper_span(base);

    for &(start, lead_notes) in &leads {
        for &(stop, trail_notes) in &trails {
            if stop <= start {
                continue;
            }
            let text = &base[start..stop];
            if text.trim().is_empty() {
                continue;
            }
            push(&mut out, text, lead_notes.join(&trail_notes, None), start as u32 + (base.len() - stop) as u32);
        }
    }

    if let Some((inner_start, inner_end)) = wrapper {
        for &(start, lead_notes) in &leads {
            for &(stop, trail_notes) in &trails {
                let start = start.max(inner_start);
                let stop = stop.min(inner_end);
                if stop <= start {
                    continue;
                }
                let text = &base[start..stop];
                if text.trim().is_empty() {
                    continue;
                }
                push(
                    &mut out,
                    text,
                    lead_notes.join(&trail_notes, Some("wrapper_removed")),
                    start as u32 + (base.len() - stop) as u32,
                );
            }
        }
    }

    out.sort_by_key(|candidate| (candidate.cost, candidate.text.len()));
    out
}

fn push<'a>(out: &mut Vec<Candidate<'a>>, text: &'a str, notes: Notes, cost: u32) {
    if out.len() >= MAX_CANDIDATES {
        return;
    }
    if out.iter().any(|existing| existing.text == text) {
        return;
    }
    out.push(Candidate { text, notes, cost });
}

/// A leading byte-order mark is not data.
fn strip_bom(line: &str) -> &str {
    line.trim_start_matches('\u{feff}')
}

/// How many bytes of `text` are a recognised leading decoration, and its name.
fn leading_decoration(text: &str) -> Option<(usize, &'static str)> {
    let mut index = 0usize;
    while text[index..].starts_with([' ', '\t']) {
        index += 1;
    }
    let rest = &text[index..];
    if rest.is_empty() {
        return None;
    }

    // `[42]`, `(42)`, `{42}` counters.
    if let Some((consumed, _)) = bracket_counter(rest) {
        return Some((index + consumed, "leading_line_number_removed"));
    }

    // `#42`, `no. 42`, `row 42`, `line 42`, `id: 42`.
    for prefix in ["#", "no.", "nr.", "no ", "nr ", "row ", "line ", "id:", "id "] {
        if let Some(after_prefix) = strip_prefix_ci(rest, prefix) {
            let digits = count_digits(after_prefix);
            if digits > 0 && digits <= 9 {
                let after = &after_prefix[digits..];
                if decoration_ends(after, true) {
                    return Some((index + prefix.len() + digits + separator_run(after), "leading_line_number_removed"));
                }
            }
        }
    }

    // A bare counter: `42. `, `42) `, `42] `, `42 | `, `42<TAB>`.  A `:` is not
    // consumed here: `1234:password` is a numeric username record.
    let digits = count_digits(rest);
    if digits > 0 && digits <= 9 {
        let after_digits = &rest[digits..];
        // A `|`, `;` or `,` after the counter belongs to the decoration (the
        // counter is a column of its own); a `:` does not, because
        // `1234:password` is a numeric username record.
        let (skip, ends) = match after_digits.as_bytes().first() {
            Some(b'.') | Some(b')') | Some(b']') | Some(b'>') | Some(b'-') => {
                (1, decoration_ends(&after_digits[1..], false))
            }
            Some(b'|') | Some(b';') | Some(b',') => (0, true),
            Some(_) => (0, decoration_ends(after_digits, false)),
            None => (0, false),
        };
        if ends {
            let consumed = digits + skip + separator_run(&after_digits[skip..]);
            if consumed < rest.len() {
                return Some((index + consumed, "leading_line_number_removed"));
            }
        }
    }

    // `2026-01-02 03:04:05` / `2026-01-02T03:04:05.123Z` timestamps.
    if let Some(consumed) = timestamp_len(rest) {
        return Some((index + consumed, "leading_timestamp_removed"));
    }

    // `INFO `, `ERROR: `, `WARN| ` log levels.
    let token_len = rest
        .bytes()
        .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        .count();
    if token_len > 0 && token_len <= 12 {
        let token = rest[..token_len].to_ascii_uppercase();
        if LOG_LEVELS.contains(&token.as_str()) {
            let after = &rest[token_len..];
            if decoration_ends(after, true) {
                let consumed = token_len + separator_run(after);
                if consumed < rest.len() {
                    return Some((index + consumed, "leading_log_level_removed"));
                }
            }
        }
    }

    // Bullets and markers: `- `, `* `, `• `, `> `, `=> `.
    for marker in ["- ", "* ", "• ", "· ", "> ", "=> "] {
        if rest.starts_with(marker) && rest.len() > marker.len() {
            return Some((index + marker.len(), "leading_marker_removed"));
        }
    }

    None
}

/// `[42]` / `(42)` / `{42}`: how much to consume, and whether a field follows.
fn bracket_counter(text: &str) -> Option<(usize, bool)> {
    for (open, close) in [('[', ']'), ('(', ')'), ('{', '}')] {
        if let Some(inner) = text.strip_prefix(open) {
            let digits = count_digits(inner);
            if digits > 0 && digits <= 9 && inner[digits..].starts_with(close) {
                let after = &inner[digits + 1..];
                if decoration_ends(after, true) {
                    return Some((1 + digits + 1 + separator_run(after), true));
                }
            }
        }
    }
    None
}

/// Whether a decoration ends here: whitespace (a field follows), or — when
/// `allow_separators` — a structural separator that the decoration owns.
fn decoration_ends(text: &str, allow_separators: bool) -> bool {
    match text.as_bytes().first() {
        Some(b' ') | Some(b'\t') => !text.trim_start().is_empty(),
        Some(b'|') | Some(b';') | Some(b',') | Some(b':') if allow_separators => text.len() > 1,
        _ => false,
    }
}

/// Whitespace, and (when it opens the next field) the separator itself.
fn separator_run(text: &str) -> usize {
    let mut run = 0usize;
    for byte in text.bytes() {
        match byte {
            b' ' | b'\t' | b'|' | b';' | b',' | b':' | b'-' | b']' | b'>' => run += 1,
            _ => break,
        }
    }
    // Never eat the whole remainder.
    if run >= text.len() {
        return 0;
    }
    // Trailing whitespace that belongs to the next field is fine to skip;
    // a trailing identifier character would not be.
    run
}

fn count_digits(text: &str) -> usize {
    text.bytes().take_while(|byte| byte.is_ascii_digit()).count()
}

/// How many bytes at the end of `text` are a recognised trailing decoration.
fn trailing_decoration(text: &str) -> Option<(usize, &'static str)> {
    let trimmed_len = text.trim_end_matches([' ', '\t']).len();
    let trimmed = &text[..trimmed_len];
    if trimmed.is_empty() {
        return None;
    }
    // Trailing whitespace is not a value: a password that ends here is reported
    // as `password_edge_whitespace` when it is kept, and this reading exists for
    // the cases where keeping it would hide the real fields.
    if trimmed_len < text.len() {
        return Some((trimmed_len, "trailing_whitespace_removed"));
    }
    // A run of structural separators at the end (`… |`, `…;`, `…,,`) is a
    // dangling delimiter, not a value.
    let separators = trimmed
        .bytes()
        .rev()
        .take_while(|byte| matches!(byte, b',' | b';' | b'|'))
        .count();
    if separators > 0 && separators < trimmed.len() {
        return Some((trimmed_len - separators, "trailing_separator_removed"));
    }
    // A trailing `[42]` / `(42)` counter.
    for (open, close) in [('[', ']'), ('(', ')')] {
        if trimmed.ends_with(close) {
            let without = &trimmed[..trimmed.len() - 1];
            let digits = without.bytes().rev().take_while(|byte| byte.is_ascii_digit()).count();
            if digits > 0
                && digits <= 9
                && without.len() > digits
                && without[..without.len() - digits].ends_with(open)
            {
                let keep = without.len() - digits - 1;
                if keep > 0 {
                    return Some((keep, "trailing_counter_removed"));
                }
            }
        }
    }
    // ` #comment` / ` // comment` after a record: a comment is words, not a
    // credential tail, so it must read as prose.
    for marker in [" #", " //", " -- "] {
        if let Some(at) = trimmed.rfind(marker) {
            let tail = trimmed[at + marker.len()..].trim();
            // A comment is words: it has to contain letters and stay word-like,
            // so `pw #2024` (a digit tail) is never mistaken for one.
            let word_like = tail
                .chars()
                .all(|c| c.is_alphanumeric() || c == ' ' || c == '.' || c == ',' || c == '-' || c == '\'' || c == '_');
            let prose = tail.len() >= 4 && word_like && tail.chars().any(|c| c.is_ascii_alphabetic());
            if prose && at > 0 {
                let keep = trimmed[..at].trim_end().len();
                if keep > 0 {
                    return Some((keep, "trailing_comment_removed"));
                }
            }
        }
    }
    None
}

/// The byte span of the text inside a matching wrapper, when the whole line is
/// wrapped in one (`"…"`, `'…'`, `(…)`, `[…]`, `<…>`, `{…}`).
fn wrapper_span(text: &str) -> Option<(usize, usize)> {
    let trimmed = text.trim();
    let offset = text.find(trimmed)?;
    if trimmed.len() < 4 {
        return None;
    }
    let first = trimmed.chars().next()?;
    let last = trimmed.chars().last()?;
    let closes = match first {
        '"' => '"',
        '\'' => '\'',
        '(' => ')',
        '[' => ']',
        '<' => '>',
        '{' => '}',
        _ => return None,
    };
    if last != closes {
        return None;
    }
    // Only when the value genuinely sits inside the pair: the inner text must
    // not contain the opening character (a URL can legitimately contain `<`).
    let inner = &trimmed[first.len_utf8()..trimmed.len() - last.len_utf8()];
    if inner.contains(first) || inner.is_empty() {
        return None;
    }
    Some((offset + first.len_utf8(), offset + trimmed.len() - last.len_utf8()))
}

fn strip_prefix_ci<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    if text.len() >= prefix.len() && text.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes()) {
        Some(&text[prefix.len()..])
    } else {
        None
    }
}

/// `YYYY-MM-DD[ T]HH:MM[:SS][.fff][Z|±HH:MM]` at the start of `text`.
fn timestamp_len(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let digit = |index: usize| bytes.get(index).map(|byte| byte.is_ascii_digit()).unwrap_or(false);
    let digits = |start: usize, count: usize| (start..start + count).all(digit);
    let is = |index: usize, value: u8| bytes.get(index).map(|byte| *byte == value).unwrap_or(false);

    if !(digits(0, 4) && is(4, b'-') && digits(5, 2) && is(7, b'-') && digits(8, 2)) {
        return None;
    }
    let mut index = 10usize;
    let mut had_time = false;
    if (is(index, b'T') || is(index, b' ')) && digits(index + 1, 2) && is(index + 3, b':') && digits(index + 4, 2) {
        // The separator plus `HH:MM`.
        index += 6;
        had_time = true;
        if is(index, b':') && digits(index + 1, 2) {
            index += 3;
            if is(index, b'.') {
                let fraction = bytes[index + 1..].iter().take_while(|byte| byte.is_ascii_digit()).count();
                if fraction > 0 && fraction <= 9 {
                    index += 1 + fraction;
                }
            }
        }
        if is(index, b'Z') || is(index, b'z') {
            index += 1;
        } else if (is(index, b'+') || is(index, b'-'))
            && digits(index + 1, 2)
            && is(index + 3, b':')
            && digits(index + 4, 2)
        {
            index += 6;
        }
    }
    // The timestamp has to be followed by the record itself.
    if !(is(index, b' ') || is(index, b'\t')) {
        return None;
    }
    let after = text[index..].trim_start_matches([' ', '\t']);
    if after.is_empty() {
        return None;
    }
    if had_time {
        return Some(index + (text[index..].len() - after.len()));
    }
    // A bare date is only scaffolding when something field-like follows it.
    if after.contains([':', '|', ';', ',']) {
        return Some(index + (text[index..].len() - after.len()));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(line: &str) -> Vec<&str> {
        candidates(line).into_iter().map(|candidate| candidate.text).collect()
    }

    fn notes_of(line: &str, text: &str) -> Vec<&'static str> {
        candidates(line)
            .into_iter()
            .find(|candidate| candidate.text == text)
            .map(|candidate| candidate.notes.as_slice().to_vec())
            .unwrap_or_default()
    }

    #[test]
    fn the_line_itself_is_always_the_first_reading() {
        for line in ["user@example.com:pw", "  spaced  ", "123|a|b"] {
            assert_eq!(candidates(line)[0].text, line, "raw reading first for {line:?}");
            assert!(candidates(line)[0].notes.as_slice().is_empty());
        }
    }

    #[test]
    fn line_numbers_counters_and_prefixes_are_recognised() {
        for (line, expected, note) in [
            ("42. user@example.com:pw", "user@example.com:pw", "leading_line_number_removed"),
            ("42) user@example.com:pw", "user@example.com:pw", "leading_line_number_removed"),
            ("42\tuser@example.com:pw", "user@example.com:pw", "leading_line_number_removed"),
            ("123|user@example.com|pw", "user@example.com|pw", "leading_line_number_removed"),
            ("[7] admin|pa$$", "admin|pa$$", "leading_line_number_removed"),
            ("(12) admin|pa$$", "admin|pa$$", "leading_line_number_removed"),
            ("#42 admin|pa$$", "admin|pa$$", "leading_line_number_removed"),
            ("Row 12: jane@example.com:secret", "jane@example.com:secret", "leading_line_number_removed"),
            ("line 3: jane@example.com:secret", "jane@example.com:secret", "leading_line_number_removed"),
            ("- jane@example.com:secret", "jane@example.com:secret", "leading_marker_removed"),
            ("INFO: jane@example.com:secret", "jane@example.com:secret", "leading_log_level_removed"),
            ("WARN jane@example.com:secret", "jane@example.com:secret", "leading_log_level_removed"),
            (
                "2026-12-26 12:00:01 jane@example.com:secret",
                "jane@example.com:secret",
                "leading_timestamp_removed",
            ),
            (
                "2026-12-26T12:00:01.123Z jane@example.com:secret",
                "jane@example.com:secret",
                "leading_timestamp_removed",
            ),
        ] {
            assert!(texts(line).contains(&expected), "{line:?} must offer {expected:?}: {:?}", texts(line));
            assert!(notes_of(line, expected).contains(&note), "{line:?} -> {:?}", notes_of(line, expected));
        }
    }

    #[test]
    fn a_numeric_first_field_is_not_eaten_when_it_could_be_a_username() {
        // `1234:password` is a numeric username record; the counter rule must
        // not claim it.
        assert_eq!(texts("1234:password"), vec!["1234:password"]);
        assert!(!texts("1234:password").iter().any(|text| *text == "password"));
    }

    #[test]
    fn wrappers_and_trailing_debris_are_recognised() {
        for (line, expected) in [
            ("\"user@example.com:pw\"", "user@example.com:pw"),
            ("'user@example.com:pw'", "user@example.com:pw"),
            ("<https://example.com/x|bob|pw>", "https://example.com/x|bob|pw"),
            ("[user@example.com:pw]", "user@example.com:pw"),
            ("(user@example.com:pw)", "user@example.com:pw"),
            ("user@example.com:pw |", "user@example.com:pw"),
            ("user@example.com:pw,,", "user@example.com:pw"),
            ("user@example.com:pw [12]", "user@example.com:pw"),
            ("user@example.com:pw # imported 2026", "user@example.com:pw"),
            ("user@example.com:pw // comment", "user@example.com:pw"),
        ] {
            assert!(texts(line).contains(&expected), "{line:?} must offer {expected:?}: {:?}", texts(line));
        }
    }

    #[test]
    fn several_decorations_can_stack() {
        let line = "2026-12-26 12:00:01 WARN [42] https://example.com:8443/a|bob|pw";
        let all = texts(line);
        assert!(all.contains(&"https://example.com:8443/a|bob|pw"), "{all:?}");
        let notes = notes_of(line, "https://example.com:8443/a|bob|pw");
        assert!(notes.contains(&"leading_timestamp_removed"), "{notes:?}");
        assert!(notes.contains(&"leading_log_level_removed"), "{notes:?}");
        assert!(notes.contains(&"leading_line_number_removed"), "{notes:?}");
    }

    #[test]
    fn a_real_url_is_never_treated_as_noise() {
        // The angle brackets belong to the host: not a wrapper.
        let all = texts("<https://example.com/x|bob|pw>");
        assert!(all.contains(&"https://example.com/x|bob|pw"), "{all:?}");
        // A URL's own colons and slashes are not decorations.
        assert_eq!(texts("https://example.com/a?b=1#c"), vec!["https://example.com/a?b=1#c"]);
    }

    #[test]
    fn candidate_count_is_bounded() {
        let line = format!("{}{}", "1. ".repeat(20), "user@example.com:pw");
        assert!(candidates(&line).len() <= MAX_CANDIDATES);
    }
}

