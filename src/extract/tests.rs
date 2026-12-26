//! Unit tests for every stage of the extraction pipeline.
//!
//! Each test names the stage it exercises, so a failure points at a stage
//! rather than at "the parser".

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
        // The userinfo is part of the authority: `url_normalized` keeps it
        // verbatim (only scheme and host are canonicalised), and the record
        // says so with `userinfo_present`.
        assert_eq!(parts.normalized, "https://User@login.example.co.uk:8443/a/b?x=1&y=2#frag");
        assert_eq!(parts.hostname.as_deref(), Some("login.example.co.uk"));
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
        let json = record_json(7, 42, "corpus/a.txt", "raw line", &record, None);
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


// ------------------------------------------------ stage 3: noise & disposition

#[test]
fn a_clean_record_is_never_rewritten() {
let psl = psl();
let record = parse_record("user@example.com:pw", &psl);
assert_eq!(record.record_type, "EMAIL_PASSWORD");
assert_eq!(record.password.as_deref(), Some("pw"));
assert!(record.notes.is_empty(), "no harmonisation happened: {:?}", record.notes);
assert_eq!(record.source_format, "delimiter_colon");

// Trailing whitespace is data in a password: it is kept and disclosed, not
// trimmed away by the harmoniser.
let spaced = parse_record("user@example.com:pw  ", &psl);
assert_eq!(spaced.password.as_deref(), Some("pw  "));
assert!(spaced.notes.contains(&"password_edge_whitespace"));
assert!(!spaced.notes.iter().any(|note| note.starts_with("trailing_")));
}

#[test]
fn noisy_lines_are_harmonised_and_every_removal_is_named() {
let psl = psl();
for (line, expected_password, note) in [
        ("42. user@example.com:pw", "pw", "leading_line_number_removed"),
        ("[7] admin|pa$$", "pa$$", "leading_line_number_removed"),
        ("Row 12: jane@example.com:secret", "secret", "leading_line_number_removed"),
        ("INFO jane@example.com:secret", "secret", "leading_log_level_removed"),
        ("2026-12-26 12:00:01 jane@example.com:secret", "secret", "leading_timestamp_removed"),
        ("- jane@example.com:secret", "secret", "leading_marker_removed"),
        ("\"jane@example.com:secret\"", "secret", "wrapper_removed"),
        ("jane@example.com:secret |", "secret", "trailing_separator_removed"),
        ("123|jane@example.com|secret", "secret", "leading_line_number_removed"),
] {
        let record = parse_record(line, &psl);
        assert_eq!(record.password.as_deref(), Some(expected_password), "{line}: {:?}", record.notes);
        assert!(record.notes.contains(&note), "{line} must disclose {note}: {:?}", record.notes);
        assert!(record.is_storable(), "{line} is a record after harmonisation");
}
}

#[test]
fn log_lines_and_prose_are_not_records() {
let psl = psl();
for line in [
        "2026-12-26 12:00:01 INFO service started",
        "just some prose about nothing at all",
        "# a header comment line",
        "10.0.0.1, 10.0.0.2",
] {
        let record = parse_record(line, &psl);
        assert!(!record.is_storable(), "{line} must not become a record");
}
// A log level is never a username, and prose is never a password.
assert!(!is_username("INFO", &psl));
assert!(!is_username("service started", &psl));
let prose = parse_record("started:the service is running", &psl);
assert_eq!(prose.reject_reason(), Some("prose_password"), "{:?}", prose.notes);
}

#[test]
fn a_single_field_is_recognised_but_is_not_a_record() {
let psl = psl();
let lone_email = parse_record("lone@example.com", &psl);
assert_eq!(lone_email.identifier_type(), "EMAIL");
assert_eq!(lone_email.password, None, "no password is invented");
assert_eq!(lone_email.reject_reason(), Some("no_password"));

let lone_url = parse_record("https://example.com/x", &psl);
assert_eq!(lone_url.reject_reason(), Some("url_only"));
assert!(lone_url.url.is_some(), "the URL is still understood");

let empty = parse_record("   ", &psl);
assert_eq!(empty.reject_reason(), Some("no_fields"));
assert!(empty.notes.contains(&"empty_record"));
}

#[test]
fn invalid_records_require_review() {
let psl = psl();
let record = parse_record("https://example.com:99999999/x|bob|pw", &psl);
assert_eq!(record.validation_status, "INVALID");
assert!(record.review_required(), "an invalid record is not done");
assert!(record.notes.contains(&"invalid_port"));
assert_eq!(record.password.as_deref(), Some("pw"));
}

#[test]
fn evidence_flags_the_thin_cases() {
let psl = psl();
// A bare word on both sides: still a record, but it says why it is thin.
let thin = parse_record("admin:admin", &psl);
assert_eq!(thin.record_type, "USERNAME_PASSWORD");
assert!(thin.notes.contains(&"weak_identifier_evidence"), "{:?}", thin.notes);
assert_eq!(thin.validation_status, "VALID_WITH_WARNINGS");
// A password with a digit or a symbol is evidence enough.
let strong = parse_record("jdoe:hunter2", &psl);
assert!(!strong.notes.contains(&"weak_identifier_evidence"));
assert_eq!(strong.validation_status, "VALID");
// A strong identifier is never second-guessed, whatever its password.
let email = parse_record("a@b.co:password", &psl);
assert_eq!(email.validation_status, "VALID");
assert!(email.notes.is_empty());
}

#[test]
fn numeric_usernames_are_bounded() {
let psl = psl();
let numeric = parse_record("1234:pw", &psl);
assert_eq!(numeric.identifier_type(), "USERNAME");
assert_eq!(numeric.record_type, "USERNAME_PASSWORD");
// Two or three digits are a row number, not an account.
assert!(!parse_record("123:pw", &psl).is_storable());
// Seven digits and up are a telephone number, not a username.
assert_eq!(parse_record("00441234567:pw", &psl).identifier_type(), "PHONE");
}

// ------------------------------------------- stage 4/5: URLs and identifiers

#[test]
fn a_scheme_is_never_a_username() {
    let psl = psl();
    // Without a delimiter before the identifier, this is a space-separated
    // record, not `https` with the password `//example.com/login …`.
    let spaced = parse_record("https://example.com/login user@example.com secret", &psl);
    assert_eq!(spaced.record_type, "URL_EMAIL_PASSWORD");
    assert_eq!(spaced.source_format, "delimiter_space");
    assert_eq!(spaced.url.as_ref().unwrap().hostname.as_deref(), Some("example.com"));
    assert_eq!(spaced.identifier_type(), "EMAIL");
    assert_eq!(spaced.identifier.as_ref().unwrap().1, "user@example.com");
    assert_eq!(spaced.password.as_deref(), Some("secret"));

    // Even when the colon is the only delimiter, `https` is not a user.
    let colon = parse_record("https:// user@example.com secret", &psl);
    assert_ne!(colon.identifier_type(), "USERNAME", "a scheme is never a username");
    assert_ne!(colon.identifier.as_ref().map(|(_, value)| value.as_str()), Some("https"));
}

#[test]
fn malformed_urls_stay_urls() {
    let psl = psl();
    // A space in the host is malformed, but it is still a URL: it is kept,
    // flagged and marked invalid rather than re-read as a username.
    let record = parse_record("https://exa mple.com/x|user@example.com|pw", &psl);
    assert_eq!(record.record_type, "URL_EMAIL_PASSWORD");
    assert_eq!(record.url.as_ref().unwrap().original, "https://exa mple.com/x");
    assert!(record.notes.contains(&"invalid_host"), "{:?}", record.notes);
    assert_eq!(record.validation_status, "INVALID");
    assert!(record.review_required());
    assert_eq!(record.password.as_deref(), Some("pw"));

    // An impossible port is the same story: judged, flagged, kept exact.
    let port = parse_record("https://example.com:99999999/x|jdoe|pw", &psl);
    assert!(port.notes.contains(&"invalid_port"));
    assert_eq!(port.url.as_ref().unwrap().original, "https://example.com:99999999/x");
}

#[test]
fn userinfo_survives_normalisation() {
    let psl = psl();
    let record = parse_record("https://user:pa%40ss@example.com/x|user@example.com|pw", &psl);
    let url = record.url.as_ref().unwrap();
    assert!(record.notes.contains(&"userinfo_present"));
    // The authority is part of the URL: dropping the userinfo would name a
    // different resource, so it is kept verbatim and only the host is
    // canonicalised.
    assert_eq!(url.normalized, "https://user:pa%40ss@example.com/x");
    assert_eq!(url.hostname.as_deref(), Some("example.com"));

}

#[test]
fn phones_normalise_only_with_a_country_context() {
    let psl = psl();
    for (line, expected) in [
        ("+31 6 1234 5678:pw", Some("+31612345678")),
        ("+31 (0)6-1234-5678:pw", Some("+31612345678")),
        ("0031 6 1234 5678:pw", Some("+31612345678")),
        ("+44 (0)20 7946 0958:pw", Some("+442079460958")),
        ("(020) 7946 0958:pw", None),
        ("020 7946 0958:pw", None),
    ] {
        let record = parse_record(line, &psl);
        assert_eq!(
            record.phone_normalized.as_deref(),
            expected,
            "{line} -> {:?} (notes {:?})",
            record.phone_normalized,
            record.notes
        );
        // The original is untouched, always.
        assert_eq!(
            record.identifier.as_ref().map(|(_, value)| value.as_str()),
            Some(line.rsplit_once(':').unwrap().0),
            "the original number is kept exactly"
        );
        if expected.is_none() {
            assert!(record.notes.contains(&"phone_without_country_code"));
        } else {
            assert!(!record.notes.contains(&"phone_without_country_code"));
        }
    }
}

#[test]
fn related_identifiers_are_flagged_for_review_never_merged() {
    let psl = psl();
    let mut index = DuplicateIndex::default();
    let first = parse_record("jdoe:pw1", &psl);
    assert!(index.record(1, "jdoe:pw1", &first, "f").notes.is_empty());

    // Same account, different password: level 2 only.
    let same = parse_record("jdoe:pw2", &psl);
    let findings = index.record(2, "jdoe:pw2", &same, "f");
    assert!(findings.notes.contains(&"duplicate_same_account"));
    assert!(!findings.notes.contains(&"related_identifier_for_review"));

    // Same name, different spelling: level 5.
    for line in ["j.doe:pw3", "jdoe@example.com:pw4", "J_Doe:pw5"] {
        let record = parse_record(line, &psl);
        let findings = index.record(3, line, &record, "f");
        assert!(
            findings.notes.contains(&"related_identifier_for_review"),
            "{line} is the same name shape: {:?}",
            findings.notes
        );
    }

    // A telephone number has no name shape, and two usernames that are not
    // related must stay unrelated.
    let phone = parse_record("+31612345678:pw6", &psl);
    assert!(index.record(6, "p", &phone, "f").notes.is_empty());
    let other = parse_record("mrossi:pw7", &psl);
    assert!(index.record(7, "mrossi:pw7", &other, "f").notes.is_empty());
}
