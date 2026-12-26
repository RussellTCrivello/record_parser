# Browser-engine conformance audit — CredExtract Pro 2.0.0

The project ships one contract and, since this audit, two implementations:

| implementation | where | how it runs |
| --- | --- | --- |
| Rust engine | `src/extract/` | `datavault extract`, asserted by `tools/verify_extract.py` |
| browser engine | `vendor/oracle/CredExtract_Pro_Advanced.html` (`window.CredEngine`) | a single HTML file in a tab, offline |

A second implementation is only an asset if it is checked against the contract,
so `tools/audit_js_engine.mjs` loads the browser engine headless, runs it over
`tests/fixtures/js_engine_cases.json`, and reports every field where it
disagrees with the contract. This document is the result of that run.

```powershell
# Windows / PowerShell, from the repository root
node tools\audit_js_engine.mjs                 # report; exit code 1 if any divergence
node tools\audit_js_engine.mjs --verbose       # every case, with observed values
node tools\audit_js_engine.mjs --json audit.json
```

Requires Node 18+ and nothing else: no dependencies, no build step, no network.
The harness never touches the network and never talks to an extracted URL — it
only parses text.

## Result

Engine version 2.0.0, 33 contract cases, 274,173 bytes of engine script
evaluated in an isolated `vm` context.

```
cases      33   passed 14   failed 19
invariants 28 violation(s)   (4 kinds)
self-check clean             (the engine's own verifyIntegrity over its own output)
duplicate  consistent        ({ exactGroups: 0, accountGroups: 1, identifierGroups: 1 })
result     DIVERGENCES
```

Nineteen failing cases reduce to **five defects**, each with a one-line
reproduction. They are listed in severity order: the first one alone makes three
of the six primary structures unparseable.

## D1 — a space after a URL is not a delimiter (critical)

```text
https://example.com/login alice@example.com P@ssw0rd!    -> skipped, malformed_url
https://example.com/login alice@example.com Pa55word     -> skipped, malformed_url
https://example.com/login user@example.com s14           -> skipped, malformed_url
```

These are the canonical `URL + EMAIL + PASSWORD`, `URL + PHONE + PASSWORD` and
`URL + USERNAME + PASSWORD` lines — three of the six primary structures — in the
most common paste form. The engine skips every one of them.

The contrast that localises the bug: the same engine parses the same line when
the URL is separated by `|`, `;`, a tab, or nothing (`URL:EMAIL:PASS`), and it
parses `alice@example.com Pa55word` with no URL at all (space delimiter works
there). So the space delimiter is implemented, and URL extraction is
implemented, but the remainder after a URL is never re-entered into the
unlabelled parser. It falls through to a whole-line URL parse, which fails and
is reported as the line's reason.

The Rust engine asserts this exact shape —

```python
("https://example.com/login user@example.com s14", "URL_EMAIL_PASSWORD", "delimiter_space")
```

(`tools/verify_extract.py`, stage 6) and passes it, so this is a genuine
divergence, not an ambiguity in the contract.

**Fix.** After a URL prefix is consumed, run the unlabelled parser over the
remainder instead of parsing the whole line as a URL. The remainder parser
already handles `IDENT SPACE PASS` correctly, so no new parsing logic is needed.

## D2 — a comma after a URL is not a delimiter (high)

```text
https://example.com/login,alice@example.com,Pa55word     -> skipped, url_without_credentials
alice@example.com,Pa55word                               -> record, EMAIL_PASSWORD
```

`source_format` names `,` as supported, and it is — until a URL precedes it.
Same root cause as D1: the URL branch does not hand the remainder to the
delimiter parser.

## D3 — two identifiers are collapsed into a password, then marked VALID (critical)

```text
alice@example.com bob@example.com P@ssw0rd!
  -> EMAIL_PASSWORD
     email    "alice@example.com"
     password "bob@example.com P@ssw0rd!"      <- the second email, absorbed
     validation_status VALID, review_required false
```

```text
+31612345678 +31698765432 P@ssw0rd!
  -> PHONE_PASSWORD, phone "+31612345678", status VALID, review_required false
```

The contract's rule is that such a line is ambiguous: it must be flagged
`NEEDS_REVIEW` and no identifier may be chosen. The engine instead joins the
remaining tokens into the password field, which makes the line look like a
single-identifier record, so the ambiguity check never fires — and it reports
the result as `VALID`, not even `VALID_WITH_WARNINGS`.

This is the most damaging defect of the five: it silently invents a password
value (data fabrication), and it hides the ambiguity from the reviewer. The
engine has the machinery for the correct behaviour (`buildAmbiguous`,
`CLASSIFICATION.AMBIGUOUS`, the `NEEDS_REVIEW` status, an `AMBIGUOUS`
`source_format`) — it is simply unreachable on this path.

**Fix.** Count identifier-shaped tokens in the remainder *before* joining it
into the password; if more than one is found, route to the ambiguous branch.

## D4 — noise stripping breaks an IP address and fabricates a record (high)

```text
8.8.8.8:443 bob@x.io hunter2
  -> USERNAME_PASSWORD
     username "8"
     password "443 bob@x.io hunter2"
     validation_status VALID_WITH_WARNINGS, review_required false
     note "prefix_noise_removed=8. 8. 8."
```

The line-number prefix rule `^\s*\d{1,9}\s*[.):|\-]` matches `8.` at the start of
`8.8.8.8`, so an IPv4 address is partially consumed as noise. What survives is a
username (`8`) and a password made of the rest of the address plus the real
email. Nothing is dropped, but a record is fabricated and marked usable, and the
email that should be the identifier ends up inside the password.

**Fix.** Only strip a numeric prefix when it is followed by whitespace and is not
part of a dotted-quad / has no digit on both sides of the separator; a separator
followed immediately by a digit is not a line-number prefix.

## D5 — the colon-labelled form with a URL is not parsed (medium)

```text
URL:https://example.com/login:EMAIL:alice@example.com:PASS:P@ssw0rd!
  -> UNCLASSIFIED, password "https://example.com/login:EMAIL:alice@example.com:PASS:P@ssw0rd!"
```

The labelled `URL:EML:PASS` form the contract requires is not recognised when the
URL itself contains `:` — the whole line becomes the password of an
`IDENT:PASS` candidate. Nothing is lost (the original line survives verbatim and
the status is `UNCLASSIFIED` rather than a false `VALID`), so this is a missing
capability rather than corruption, and it is the least urgent of the five.

**Fix.** Split labelled fields only at `:` that is followed by a known label
name, leaving `scheme://` intact.

## What the browser engine gets right

Worth stating, because these parts are the reason the file is useful as an
oracle:

| area | evidence |
| --- | --- |
| registrable-domain logic | `registrableDomain()` returns `example.co.uk` / `a.b` for `a.b.example.co.uk`, passes IDN labels through unchanged, and returns `null` with a reason (`ip_address`, `localhost`, `single_label_host`) exactly where the contract forbids manufacturing a domain. This is the best-tested part of the engine and agrees with the Rust PSL behaviour on every probe. |
| schema fidelity | records carry exactly the 25 contract fields; the three Rust additions (`duplicate_of`, `source_file`, `raw_record`) are the only difference, with `original_line` providing the raw text. Field-for-field comparable. |
| self-check | `verifyIntegrity()` reports zero failures over its own output — its internal invariants (one identifier, type matches the field) hold even on the defective records, which is why the audit checks *more* than the engine does. |
| duplicate semantics | identical identifiers with different passwords group (`accountGroups: 1`, `identifierGroups: 1`), records are never merged, and a shared password groups nothing — passwords are not identity, as required. |
| statuses and formats | the five statuses and six record types are exactly the contract's, and `source_format` labels (`URL|EMAIL|PASS`, `EMAIL:PASS`, …) are better review material than a bare type. |
| opaque password | `alice@example.com:  Pa ss #1 | Aa  ` keeps the password byte-for-byte, spaces and pipe included. |
| rejections | comment lines, identifier-only lines, URL-only lines and blank lines store nothing — no invented records. |
| streaming | `processChunks()` accepts a sync or async iterable and holds back a trailing `\r` at a chunk boundary, so CRLF is never split across chunks. |

## The repaired build (2.1.0)

`web/CredExtract_Pro_2.1.0.html` is generated from the oracle by
`tools/patch_oracle.py` — one patch per defect, each asserted to apply exactly
once, so a change to the baseline fails the generator instead of producing a
half-patched build. The oracle itself is never edited: a baseline that moves
cannot show an improvement.

| build | cases | passed | failed | invariant violations |
| --- | --- | --- | --- | --- |
| `vendor/oracle/CredExtract_Pro_Advanced.html` (2.0.0) | 33 | 14 | 19 | 28 |
| `web/CredExtract_Pro_2.1.0.html` (2.1.0) | 33 | **33** | **0** | **0** |

Nine patches, in the order the failures were diagnosed:

| # | defect | fix |
| --- | --- | --- |
| D1 | a space after a URL is not a delimiter | probe the **first token** of the remainder, and accept a username when an explicit URL anchors the structure |
| D2 | a comma after a URL is not a delimiter | when the URL match swallows the whole line, re-read it ending at the first comma |
| D3 | two identifiers collapsed into a password, marked `VALID` | a password may not contain a second identifier: such a line becomes `AMBIGUOUS` / `NEEDS_REVIEW` with nothing chosen |
| D4 | an IPv4 address eaten as line-number noise | a numeric prefix must be followed by whitespace or a non-digit |
| D5 | compact `URL:EML:PASS` unlabelled | loose label fallback, used only when the strict reading finds fewer than two labels |
| D6 | a malformed or userinfo URL prefix sinks the line | keep the broken prefix as an invalid URL, parse the remainder, keep the URL verbatim |
| D7 | a port-less or no-URL reading competes with the better one | analysis order: alternatives are fallbacks, not rivals |
| D9 | a weaker reading of the same credential counted as a conflict | a reading that loses only the URL is not a competing credential |
| D10 | `query`/`fragment` keep `?`/`#` | strip the delimiter, matching the artifact |

D8 was merged into D6 once the diagnosis showed one cause (a URL prefix this
parser cannot model) behind both symptoms.

```powershell
python .	ools\patch_oracle.py --check    # do the patches still apply?
python .	ools\patch_oracle.py            # regenerate web\CredExtract_Pro_2.1.0.html
node .	oolsudit_js_engine.mjs --engine .\web\CredExtract_Pro_2.1.0.html
```

The battery prints both results side by side, so the improvement is measured on
every run rather than remembered.

## Comparison with the Rust engine

Both implementations were run over the same 33 cases; the Rust side is asserted
by `tools/verify_extract.py` (which the user runs as the full battery) rather
than by this harness, so the comparison below is by case, not by shared code.

| contract area | Rust engine | browser engine |
| --- | --- | --- |
| `URL EMAIL PASS` (space) | passes (`stage 6`, `delimiter_space`) | **skipped** (D1) |
| `URL,EMAIL,PASS` | passes | **skipped** (D2) |
| two candidate identifiers | `NEEDS_REVIEW`, never chosen | **silently resolved, `VALID`** (D3) |
| prefix noise before an IP | handled generally | **fabricates a record** (D4) |
| `URL:EML:PASS` labelled | passes | unclassified (D5) |
| PSL / registrable domain | 10,637 embedded rules, wildcard + exception | own hand-written PSL, agrees on probes |
| schema | 28 fields (25 + 3 additions) | 25 fields |

## How to use this harness from now on

1. ~~Fix D1–D4 in the HTML~~ — done in `web/CredExtract_Pro_2.1.0.html`, which
   audits at 33/33. The case table pinned each defect, so no case needed
   rewriting to accommodate the fixes. Those fixes belong in the browser
   application upstream of this copy; the generator records exactly what each
   one changes.
2. Keep the harness green as a gate for both implementations: it is the only
   check that runs without a Rust toolchain and without a browser.
3. When a new rule is agreed, add it to
   `tests/fixtures/js_engine_cases.json` first — the case table is now the
   written-down contract that both implementations are measured against.
4. The UX of the HTML is worth mining separately: the domain pane and
   `domain_unresolved=<reason>` notes belong in the Rust engine's output and in
   the review workflow, not only in the page.

## Harness design notes

- The page's engine is a UMD module, so it is evaluated in a `vm` context with
  `window`/`self`/`globalThis` aliases and no `module`: the object returned is
  the same one a browser tab gets, with no DOM and no globals shared with this
  harness.
- A `vm` context has ECMAScript built-ins only. The first run reported all 33
  cases as failing with `invalid_host` because the sandbox lacked `URL`; a real
  browser has it. The sandbox therefore supplies `URL`, `URLSearchParams`,
  `TextEncoder`/`TextDecoder`, `atob`/`btoa`, `crypto`, timers and
  `performance`. This is the trap any "just eval the file" check falls into, and
  it is recorded here so nobody re-diagnoses it as an engine bug.
- Invariants are checked on every record of every case, not only where a case
  expects them, so a defect is reported once per affected field with its
  line number, and defects are grouped by kind at the end of the report.
- The audit asserts only what the contract fixes. Fields the contract leaves open
  (scheme inference for a scheme-less URL, the choice of IDN label form) are
  printed as `observed` instead of asserted; they can be tightened once a
  decision is made.
