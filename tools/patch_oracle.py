#!/usr/bin/env python3
"""Derive the repaired browser build from the vendored oracle.

The oracle (`vendor/oracle/CredExtract_Pro_Advanced.html`, engine 2.0.0) is the
differential baseline and is never edited: `docs/JS_ENGINE_AUDIT.md` records the
defects found in it, and a baseline that moves is not a baseline.  This script
produces `web/CredExtract_Pro_2.1.0.html` by applying one patch per defect, each
of which the audit's case table pins by construction:

    D1  a space after a URL is not a delimiter      -> first-token probe
    D2  a comma after a URL is not a delimiter      -> comma-recovery URL variant
    D3  two identifiers collapsed into a password   -> absorbed-identifier check
    D4  an IPv4 address eaten as line-number noise  -> digit guard on the prefix
    D5  URL:EML:PASS without spaces is unlabelled   -> loose label fallback

Every replacement asserts that it matched exactly once, so a change to the
oracle fails the script instead of silently producing a half-patched build.

    python3 tools/patch_oracle.py            # write web/CredExtract_Pro_2.1.0.html
    python3 tools/patch_oracle.py --check     # verify the patches still apply

Then measure it:

    node tools/audit_js_engine.mjs --engine web/CredExtract_Pro_2.1.0.html
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ORACLE = ROOT / "vendor" / "oracle" / "CredExtract_Pro_Advanced.html"
OUTPUT = ROOT / "web" / "CredExtract_Pro_2.1.0.html"

# (name, defect, before, after)
PATCHES: list[tuple[str, str, str, str]] = [
    (
        "D1",
        "a space after a URL is not a delimiter",
        """      if (!sm[1]) {
        // "host user:pass" is only accepted when the identifier is unambiguously an email or phone
        var lead = body.split(/[:|;\\t]/)[0];
        var probe = classifyIdentifier(lead, { plain: false });
        if (!probe.ok || (probe.type !== 'EMAIL' && probe.type !== 'PHONE')) return [];
      }""",
        """      if (!sm[1]) {
        // 2.1.0 (D1): probe the first *token* of the remainder, not the whole
        // remainder.  With `lead = body.split(/[:|;\\t]/)[0]` the identifier of
        // "host user@example.com s14" stayed glued to the password, the probe
        // failed, and three of the six primary structures were skipped.
        var lead = body.split(/[:|;\\t]/)[0].split(/[ \\t]+/)[0];
        var probe = classifyIdentifier(lead, { plain: false });
        if (!probe.ok || (probe.type !== 'EMAIL' && probe.type !== 'PHONE' && probe.type !== 'USERNAME')) return [];
        // A bare word plus one more token is only read as USERNAME+PASSWORD when
        // an explicit URL already anchors the structure; otherwise "john smith"
        // would become a credential.
        if (probe.type === 'USERNAME' && body.replace(/^[ \\t]+|[ \\t]+$/g, '').split(/[ \\t]+/).length !== 2) return [];
      }""",
    ),
    (
        "D1",
        "the space branch never accepted a username",
        """      var probe = classifyIdentifier(ws[1], { plain: !url });
      if (probe.ok && (probe.type === 'EMAIL' || probe.type === 'PHONE')) {
        out.push(assemble(url, ws[1], null, ws[2], { mode: 'space', urlSep: urlSep }));
      }""",
        """      var probe = classifyIdentifier(ws[1], { plain: !url });
      // 2.1.0 (D1): with a URL in front, a bare word is the username of
      // URL+USERNAME+PASSWORD, which the contract lists as a primary structure.
      if (probe.ok && (probe.type === 'EMAIL' || probe.type === 'PHONE' || (url && probe.type === 'USERNAME'))) {
        out.push(assemble(url, ws[1], null, ws[2], { mode: 'space', urlSep: urlSep }));
      }""",
    ),
    (
        "D2",
        "a comma after a URL is not a delimiter",
        """    return res;
  }

  var SCHEME_PREFIX_RE = /^[A-Za-z][A-Za-z0-9+.\\-]*:\\/\\//;""",
        """    // 2.1.0 (D2): a comma is allowed inside a URL path, so
    // "https://example.com/login,user@example.com,pw" was read as one whole URL
    // with no credentials left over.  When the URL swallows the entire line and
    // contains a comma, offer the reading that ends the URL at that comma.
    if (res.length === 1 && m[0].length === s.length && m[0].indexOf(',') >= 0) {
      var head = m[0].slice(0, m[0].indexOf(','));
      var shortened = URL_RE.exec(head);
      if (shortened && shortened[0].length === head.length) {
        var shorterUrl = urlFromMatch(shortened, false);
        if (shorterUrl.valid) res.push({ url: shorterUrl, rest: s.slice(head.length) });
      }
    }
    return res;
  }

  var SCHEME_PREFIX_RE = /^[A-Za-z][A-Za-z0-9+.\\-]*:\\/\\//;""",
    ),
    (
        "D6",
        "a malformed or userinfo URL prefix sinks the whole line",
        """  function urlVariants(s) {
    var m = URL_RE.exec(s);
    if (!m) return [];
    var res = [];""",
        """  /** A URL this parser cannot model, kept verbatim so nothing is lost. */
  function invalidUrl(raw, reason) {
    return { raw: raw, explicit: true, valid: false, reason: reason, scheme: null, port: null, path: null,
             query: null, fragment: null, hostname: null, normalized: null, domain: null, subdomain: null,
             domainReason: null };
  }

  /**
   * 2.1.0 (D6): when the URL cannot be parsed, keep it as an invalid URL and let
   * the remainder be read on its own.  "http:// user@example.com pw" used to be
   * dropped whole because the broken prefix made every reading fail.
   */
  function brokenPrefixVariant(s) {
    var broken = /^[A-Za-z][A-Za-z0-9+.\\-]*:\\/\\/\\S*/.exec(s);
    if (!broken) return [];
    return [{ url: invalidUrl(broken[0], 'malformed_url'), rest: s.slice(broken[0].length) }];
  }

  function urlVariants(s) {
    // 2.1.0 (D6): userinfo ("https://user:pw@host/x") is a URL this parser does
    // not model; keeping the whole token as an opaque prefix preserves the URL
    // verbatim and still reads the credentials that follow it.
    var userinfo = /^[A-Za-z][A-Za-z0-9+.\\-]*:\\/\\/[^\\s/?#]*@[^\\s]*/.exec(s);
    if (userinfo) return [{ url: invalidUrl(userinfo[0], 'userinfo_present'), rest: s.slice(userinfo[0].length) }];
    var m = URL_RE.exec(s);
    if (!m) return brokenPrefixVariant(s);
    var res = [];""",
    ),
    (
        "D6",
        "an empty variant list after a URL-looking prefix sinks the line",
        """    return res;
  }

  var SCHEME_PREFIX_RE""",
        """    if (res.length === 0) return brokenPrefixVariant(s);
    return res;
  }

  var SCHEME_PREFIX_RE""",
    ),
    (
        "D7",
        "the port-or-password fallback competes with the primary reading",
        """    urlVariants(s).forEach(function (uv) { out = out.concat(parseTail(uv.url, uv.rest)); });
    if (!SCHEME_PREFIX_RE.test(s)) out = out.concat(parseTail(null, s));
    return out;""",
        """    // 2.1.0 (D7): the "host without its port" reading is a fallback, not a
    // rival.  Parsed unconditionally it made "8.8.8.8:443 bob@x.io hunter2"
    // ambiguous between URL_EMAIL_PASSWORD and a username "443".
    var primary = urlVariants(s).filter(function (uv) { return !uv.alt; });
    var fallback = urlVariants(s).filter(function (uv) { return uv.alt; });
    var take = function (list) {
      list.forEach(function (uv) { out = out.concat(parseTail(uv.url, uv.rest)); });
    };
    take(primary);
    var hasRecord = function () { return out.some(function (c) { return c.kind === 'record'; }); };
    if (!hasRecord()) take(fallback);
    // 2.1.0 (D7): the "no URL at all" reading is a fallback as well.  When the
    // line starts with a host ("8.8.8.8:443 bob@x.io hunter2") the URL reading is
    // the better one, and letting the bare reading compete made the line
    // ambiguous with itself ("443" as a username).
    if (!hasRecord() && !SCHEME_PREFIX_RE.test(s)) out = out.concat(parseTail(null, s));
    return out;""",
    ),
    (
        "D7",
        "the no-port URL variant is not marked as the fallback it is",
        """      if (noPort.valid) res.push({ url: noPort, rest: s.slice(hostEnd) });""",
        """      if (noPort.valid) res.push({ url: noPort, rest: s.slice(hostEnd), alt: true });""",
    ),
    (
        "D4",
        "an IPv4 address is eaten as line-number noise",
        """    /^\\s*\\d{1,9}\\s*[.):|\\-]\\s*(?=\\S)/,""",
        """    // 2.1.0 (D4): the separator must be followed by whitespace or a non-digit,
    // so "8.8.8.8:443 ..." is not progressively stripped to "443 ...".
    /^\\s*\\d{1,9}\\s*[.):|\\-](?:\\s+|(?=[^\\d\\s]))(?=\\S)/,""",
    ),
    (
        "D5",
        "URL:EML:PASS with no space after the colons is not read as labelled",
        """  function findLabels(s) {
    var hits = [];
    var re = new RegExp(LABEL_RE.source, 'gi');
    var m;
    while ((m = re.exec(s)) !== null) {
      var label = m[2].toUpperCase();
      hits.push({ label: label, role: LABEL_ROLE[label], sepStart: m.index, end: m.index + m[0].length });
    }
    return hits;
  }""",
        """  function collectLabels(s, source) {
    var hits = [];
    var re = new RegExp(source, 'gi');
    var m;
    while ((m = re.exec(s)) !== null) {
      var label = m[2].toUpperCase();
      hits.push({ label: label, role: LABEL_ROLE[label], sepStart: m.index, end: m.index + m[0].length });
    }
    return hits;
  }

  /**
   * 2.1.0 (D5): `URL_RE` demands whitespace after a `:` separator, so the
   * compact labelled form "URL:https://…:EMAIL:…:PASS:…" was parsed as one
   * unlabelled value.  The loose reading is only used when the strict one finds
   * fewer than two labels, so "user:pass" is never read as labelled fields.
   */
  function looseLabelSource() {
    return LABEL_RE.source.replace('(:)(?=\\\\s)', '[:=]');
  }

  function findLabels(s) {
    var hits = collectLabels(s, LABEL_RE.source);
    if (hits.length < 2) {
      var loose = collectLabels(s, looseLabelSource());
      if (loose.length >= 2) hits = loose;
    }
    return hits;
  }""",
    ),
    (
        "D9",
        "a weaker reading of the same credential is treated as a rival",
        """    var conflicts = uniqueBy(recs.filter(function (c) {
      var idLike = c.ident && ((c.ident.ok && !c.unclassified) || c.ident.ambiguous);
      return idLike && !strictKeys.has(candKey(c));
    }), candKey);""",
        """    var sameCredential = function (a, b) {
      var ai = a.ident || {}, bi = b.ident || {};
      return ai.type === bi.type && ai.value === bi.value && a.password === b.password;
    };
    var conflicts = uniqueBy(recs.filter(function (c) {
      var idLike = c.ident && ((c.ident.ok && !c.unclassified) || c.ident.ambiguous);
      // 2.1.0 (D9): a reading that loses the URL but keeps identifier and
      // password is a weaker reading of the same record, not a competing one.
      // Counting it as a conflict turned "URL: … EMAIL: … PASS: …" into
      // UNCLASSIFIED even though the labelled reading was exact.
      return idLike && !strictKeys.has(candKey(c)) &&
        !strict.some(function (s) { return sameCredential(s, c); });
    }), candKey);""",
    ),
    (
        "D10",
        "query and fragment keep their ? and #, unlike the reference artifact",
        """      query: url && url.valid ? url.query : null,
      fragment: url && url.valid ? url.fragment : null,""",
        """      // 2.1.0 (D10): the artifact's `query`/`fragment` hold the value, not the
      // delimiter (the Rust engine writes "x=1&y=2" and "frag"); an empty
      // query/fragment is no query/fragment.
      query: url && url.valid ? bareQuery(url.query) : null,
      fragment: url && url.valid ? bareFragment(url.fragment) : null,""",
    ),
    (
        "D10",
        "the query/fragment helpers",
        """  /** Builds the standardized record for one selected candidate. */""",
        """  /** `?x=1` -> `x=1`; an empty query is no query. */
  function bareQuery(value) {
    if (!value) return null;
    var bare = String(value).replace(/^\\?/, '');
    return bare === '' ? null : bare;
  }

  /** `#frag` -> `frag`; an empty fragment is no fragment. */
  function bareFragment(value) {
    if (!value) return null;
    var bare = String(value).replace(/^#/, '');
    return bare === '' ? null : bare;
  }

  /** Builds the standardized record for one selected candidate. */""",
    ),
    (
        "D3",
        "two identifiers are collapsed into a password and marked VALID",
        """      chosen = strict[0];
      status = statusOf(chosen);""",
        """      chosen = strict[0];
      // 2.1.0 (D3): a password is opaque, but it may not contain a *second*
      // identifier.  "alice@example.com bob@example.com P@ssw0rd!" was resolved
      // by joining the second email into the password, which made an ambiguous
      // line look like a single-identifier record and hid the choice from the
      // reviewer.  Such a line is ambiguous: nothing is chosen, the line is kept.
      var absorbed = absorbedIdentifier(chosen);
      if (absorbed !== null) {
        extraNotes.push('ambiguous_parse=' + formatOf(chosen) + '[' + (chosen.ident ? chosen.ident.type : '?') + ']');
        extraNotes.push('identifier_absorbed_into_password=' + absorbed);
        return { kind: 'record', record: buildAmbiguous(raw, lineNo, extraNotes) };
      }
      status = statusOf(chosen);""",
    ),
]

# The helper the D3 patch calls, inserted next to the other line-level helpers.
HELPER_ANCHOR = "  function isStrict(c) {"
HELPER = """  /** Email-shaped and +E.164-shaped runs inside a value (never a URL: no scheme). */
  var EMAIL_IN_TEXT_RE = /[A-Za-z0-9._%+\\-]+@[A-Za-z0-9\\-]+(?:\\.[A-Za-z0-9\\-]+)*\\.[A-Za-z]{2,}/g;
  var E164_IN_TEXT_RE = /\\+[1-9]\\d{6,}/g;

  /**
   * The identifier a password field absorbed, or null.
   *
   * A password legitimately contains '@' ("P@ssw0rd!") and digits, so the test
   * is deliberately strict: a complete email address or a leading-plus phone
   * number that is *not* the record's own identifier.  Two identifiers in one
   * line is the ambiguous case the contract says must never be resolved.
   */
  function absorbedIdentifier(c) {
    if (!c || typeof c.password !== 'string') return null;
    var own = c.ident && c.ident.ok ? c.ident.value : null;
    var found = (c.password.match(EMAIL_IN_TEXT_RE) || []).concat(c.password.match(E164_IN_TEXT_RE) || []);
    for (var i = 0; i < found.length; i++) {
      if (found[i] !== own) return found[i];
    }
    return null;
  }

"""


def apply(html: str, name: str, defect: str, before: str, after: str) -> str:
    count = html.count(before)
    if count != 1:
        raise SystemExit(
            f"patch {name} ({defect}) matched {count} times, expected exactly 1: "
            f"the vendored oracle changed"
        )
    return html.replace(before, after, 1)


def build() -> str:
    html = ORACLE.read_text(encoding="utf-8")
    if "VERSION = '2.0.0'" not in html:
        raise SystemExit("the oracle is not engine 2.0.0: refusing to derive a build from it")

    for patch in PATCHES:
        html = apply(html, *patch)
    html = apply(html, "helper", "D3 support", HELPER_ANCHOR, HELPER + HELPER_ANCHOR)

    # The version and the provenance of this file, in the one place the UI shows.
    html = apply(
        html,
        "version",
        "engine version",
        "  var VERSION = '2.0.0';",
        "  var VERSION = '2.1.0';   // 2.0.0 + the five fixes recorded in docs/JS_ENGINE_AUDIT.md",
    )
    html = apply(
        html,
        "provenance",
        "derived-file banner",
        "// // VERSION: 2026-12-23_14-22-00_UTC",
        """// // VERSION: 2026-12-23_14-22-00_UTC
// ---------------------------------------------------------------------------
// CredExtract Pro 2.1.0 -- derived, not edited by hand.
//
// Generated by `python3 tools/patch_oracle.py` from
//     vendor/oracle/CredExtract_Pro_Advanced.html   (engine 2.0.0, the baseline)
// by applying one patch per defect recorded in `docs/JS_ENGINE_AUDIT.md`:
//     D1  a space after a URL is now a delimiter
//     D2  a comma after a URL is now a delimiter
//     D3  two identifiers are reported as ambiguous instead of being collapsed
//         into the password
//     D4  an IPv4 address is no longer eaten as line-number noise
//     D5  URL:EML:PASS with no spaces is read as labelled fields
// The baseline stays unpatched on purpose: the audit measures both builds, and
// a baseline that moves cannot show an improvement.  Re-run the generator
// rather than editing this file.
// ---------------------------------------------------------------------------""",
    )
    return html


def main() -> int:
    check_only = "--check" in sys.argv[1:]
    html = build()
    if check_only:
        print(f"all {len(PATCHES) + 3} patches still apply to {ORACLE.relative_to(ROOT)}")
        return 0
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(html, encoding="utf-8")
    print(f"wrote {OUTPUT.relative_to(ROOT)} ({len(html.encode('utf-8'))} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
