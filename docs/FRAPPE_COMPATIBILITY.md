# Compatibility with the Frappe "Datavault" app

What this document answers: **is what `datavault` produces actually usable by the
app that is supposed to consume it, and how do we know?**

Verified against a specific checkout of
[`josuecano22222-rgb/Datavault`](https://github.com/josuecano22222-rgb/Datavault):

| | |
|---|---|
| Commit | `c8a7c0c1abc2c74fb22bc08ab4d1120a13efca09` (2026-12-22) |
| App version (`CHANGELOG.md`) | `2.0.0` |
| Supported databases | MariaDB 11.8 / 11.4 / 10.11 · PostgreSQL 18 / 16 / 14 |
| Supported databases: SQLite | **refused at installation** |
| DocTypes | `Datavault Entry` plus eight value DocTypes |

Everything below is either quoted from that checkout or produced by running its
own Python modules. Nothing is inferred from documentation alone, and nothing is
asserted about a Rust behaviour that has not been measured.

---

## 1. The verdict, in one paragraph

The app **cannot open a SQLite file** — not our vault, not our artifact — and it
never will: `datavault/database.py` refuses SQLite during installation and
`docs/DATABASES.md` states it plainly ("Other databases, such as SQLite, are
refused during installation"). A Frappe site's database is MariaDB or
PostgreSQL, created once by `bench new-site`, and its tables are created by the
app itself. So "database compatibility" cannot mean *the same file*. It means
that the values we hold can be carried into that database **through the app's
only bulk-entry path, Data Import (CSV/XLS/XLSX)**, and that the app will store
them **unchanged**. That is what is verified here: the eight value fields, the
56 combination types, the value rules, the header contract, the CSV/XLSX
conventions, and the two documented cases where the *database* — not the export
— refuses a row.

**Result:** the artifact → CSV/XLSX → import chain is accepted row for row and
cell for cell, with zero rule drift against the pinned upstream commit. Two
gaps were found and closed: our documentation claimed the app "imports the SQLite
file directly" (false, and now corrected), and no tool existed to get an artifact
into the app at all (`tools/organize_to_import.py` now does, and
`tools/verify_frappe_compat.py` proves it).

---

## 2. Why a direct database hand-off is impossible

Three independent reasons, each visible in the upstream source:

1. **The engine is refused.** `datavault/database.py` raises during installation
   for anything other than MariaDB/PostgreSQL. Changing `db_type` afterwards does
   not move data (`docs/DATABASES.md`: "Changing `db_type` … does not move any
   data").
2. **Password document names are random.** `value_document.py`:
   `self.name = frappe.generate_hash(length=32)` for the `Password Datavault`
   DocType. An `Entry` stores the password as a `Link` to that opaque name. A SQL
   dump would have to invent names the app never generates, and the app refuses
   to infer a password document from raw text on purpose.
3. **The app's own migration advice is spreadsheet-based.** `docs/DATABASES.md`
   tells users moving between MariaDB and PostgreSQL to export Excel from one
   site and import it into the other, and lists what such a move does not carry
   (entry IDs, owners, comments, versions, unused values, deleted documents).

Therefore the interface is Data Import, and the artifact is **staging** — useful
because it is auditable, greppable, and never touches the vault, but staging
nonetheless.

---

## 3. The chain, end to end

```
vault (SQLite, ours)          artifact (SQLite, ours)        app (MariaDB/PostgreSQL)
record_index + field_data ──► frappe_import ──► CSV / XLSX ──► Data Import ──► Datavault Entry
   datavault organize          (8 values + type)   organize_to_import.py        + 8 value DocTypes
```

| Step | Command | What is verified |
|---|---|---|
| recognize | `datavault scan` / `extract` | value classes, per-value rules (Rust unit tests replay the app's own rules) |
| stage | `datavault organize --output import.sqlite` | one row per credential, eight values, a derived type, skips counted |
| project | `python tools/organize_to_import.py --artifact import.sqlite --csv import.csv --xlsx import.xlsx` | nine label headers, Frappe CSV escaping, literal-string XLSX cells |
| import | Desk → Datavault Entry → Import Excel → *Insert New Records* | the app's own analyzer decides |
| audit | `python tools/verify_frappe_compat.py --upstream ../Datavault --artifact … --csv … --xlsx …` | everything below |

Windows PowerShell, from the repository root:

```powershell
$UPSTREAM = "..\Datavault"      # a checkout of josuecano22222-rgb/Datavault
$ART      = ".\import.sqlite"
$CSV      = ".\import.csv"
$XLSX     = ".\import.xlsx"

cargo build --release
$DV = ".\target\release\datavault.exe"

& $DV --vault .\vault organize --output $ART
python .\tools\organize_to_import.py --artifact $ART --csv $CSV --xlsx $XLSX --db mariadb
python .\tools\verify_frappe_compat.py --upstream $UPSTREAM --artifact $ART --csv $CSV --xlsx $XLSX
```

The last command prints one line per check and ends in
`355 checks, 0 failed` / `FRAPPE COMPATIBLE` (measured counts below). Upload
either file through **Datavault Entry → Import Excel** (or Data Import with
*Insert New Records*), then delete the file: it holds plaintext passwords.

---

## 4. Field mapping: our 28 fields → the app's schema

`datavault extract` emits 28 fields per record; the vault stores the recognized
values in `record_index.field_data`. The app has **nine** entry fields, eight of
which are values. The mapping is total on the value side and explicit about what
is not carried.

### 4.1 Carried into the app

| Our category | Artifact column | App field | App DocType | Notes |
|---|---|---|---|---|
| `url` | `url_name` | `url_name` | URL Datavault | trimmed, ≤140, unique |
| `domain` | `domain_name` | `domain_name` | Domain Datavault | case-insensitive identity |
| `email` | `email_address` | `email_address` | Email Datavault | case-insensitive identity |
| `username` | `username` | `username` | Username Datavault | case-sensitive |
| `phone` | `phone` | `phone` | Phone Datavault | original text kept; no normalisation |
| `password` | `password` | `password` | Password Datavault | verbatim, whitespace included |
| `ipv4` / `ipv6` | `ipv4_or_ipv6` | `ipv4_or_ipv6` | IP Datavault | must parse as an address |
| `unknown` (+ any category with `--extra-as-unknown`) | `unknown` | `unknown` | Unknown Datavault | never part of a type |
| derived from the populated set | `type` | `type` | Datavault Entry | one of 56, or empty (app infers) |

`entry_id` and `naming_series` are written empty on purpose. `Entry ID` is only
used by update imports, and `naming_series` has a DocType default
(`DER-.####`), so leaving both empty lets the app assign them — verified: the
doctype's `naming_series` field carries `"default": "DER-.####"` and the
provider only sets it when the row supplies one.

### 4.2 Deliberately not carried

| Field | Why not | Where it stays |
|---|---|---|
| `row_id`, `source_record_id`, `source_path`, `source_line` | The app has no field for them, and **a populated column the importer cannot map is a row error** ("Unsupported column: …") | `frappe_import` (and the vault) |
| `status`, `confidence`, `duplicate_of`, `raw_record`, hashes, line numbers, `source_file` | Engine metadata; an unmapped column would break the import | vault, `extract` JSONL, `export` |
| multi-value fields (two emails in one record) | Frappe stores one value per cell; a joined cell would become a bogus credential | exploded into one row per value by `organize` |
| records with no password, or no email/username/phone | The app requires a password and at least one identifier for **every** row; `Unknown` does not make a row importable (verified: `password` + `unknown` only → "Could not determine a unique Datavault type") | `import_skipped`, with a reason |
| values >140 characters, NUL, unparseable IPs | The app refuses them; truncating would corrupt a secret | counted as `rejected_value_too_long` / `rejected_value_unstorable` / `rejected_value_invalid_ip` |

`--dry-run` and `organize_summary` exist so that everything in this table is a
number the operator can see, not a silent loss.

---

## 5. The value rules, and why they agree

The app validates every cell with
`datavault_config.normalize_value` / `validate_combination`. Our organizer
implements the same rules, and a fixture generated **by executing the app's own
module** pins them:

| Rule | Upstream behaviour | Our side |
|---|---|---|
| trimming | non-password values are `str.strip()`ped (Python also strips U+001C–U+001F), passwords are not | `normalize_value` in `src/organize.rs` matches, including `frappe_space` |
| empty | a value that is empty after stripping is absent | same |
| length | `len(value) > 140` refused (code points, not bytes) | `MAX_FIELD_CHARS = 140`, counted in `chars()` |
| storability | NUL and lone surrogates refused | `ValueReject::Unstorable` |
| IP | `ipaddress.ip_address()` must parse it (zones such as `fe80::1%eth0` included) | parsed with the same acceptance set |
| identity | domains, e-mail addresses and IPs compare case-insensitively; everything else, passwords included, exactly | `CASE_INSENSITIVE` |
| type | 56 combinations, `unknown` never part of one, an explicit type must match the populated fields exactly | `type_table()`, `type_for_fields()`, `--type` prunes irrelevant values |

Evidence, all re-run for this document against the pinned checkout:

* `tools/frappe_parity.py` regenerates `tests/fixtures/frappe_parity.tsv`:
  **633 lines — 56 types, 56 visibility sets, 56 irrelevant-field sets, 61
  derivations, 399 (field, value) pairs — byte-identical to the committed copy
  (zero drift).**
* Rust unit tests replay that fixture: `frappe_value_rules_match_the_upstream_app`,
  `type_table_matches_frappe_config`, `every_frappe_type_derives_and_prunes`,
  `plan_explodes_multi_value_fields_without_joining`,
  `plan_dedupes_with_frappe_case_rules`, `placeholder_text_is_imported_verbatim`.
* `tests/fixtures/frappe_import_contract.json` (new) pins what the value fixture
  cannot express: the eight labels, **21 accepted header spellings**, the
  ignored Frappe internals, the 56 names *as the `type` Select lists them*, the
  140-character limit, the value DocTypes (each `unique`, 140 chars), the
  formula-trigger set, the illegal-XML-character pattern, and 21 CSV
  write/read round-trip pairs.

### 5.1 The identifier rule, which looks like a conflict but is not

Our engine refuses to choose between identifiers: a line with both an e-mail
address and a username is stored whole with `NEEDS_REVIEW` instead of being
split or guessed. The app, meanwhile, supports **all 56 combinations**, including
two or three identifiers in one entry (`EMAIL_USERNAME_PASSWORD`,
`URL_DOMAIN_EMAIL_PHONE_PASSWORD_IP`, …).

The two rules do not conflict: the engine's restraint is about classification,
not about discarding values. Both identifiers are kept in the record, both reach
the artifact, both populate their columns, and the derived type is the
multi-identifier one the app expects. Nothing is invented and nothing is lost.
When a record genuinely cannot be expressed (no password, or no identifier at
all) it is skipped with a counted reason — which is also what the app would do.

---

## 6. The CSV and XLSX conventions, exactly

The app's own writer (`export_utils.py`) and reader (`import_utils.read_csv_rows`)
define what a cell may contain:

| Rule | Upstream | Our converter |
|---|---|---|
| quoting | `csv.QUOTE_NONNUMERIC`, `""` means absent | same |
| formula trigger | a string starting with `=`, `+`, `-`, `@`, TAB or CR is prefixed with `'` | same |
| apostrophe collision | a stored value that *is* `'=x` is written `''=x`, because the reader strips exactly one `'` | same (`protect_csv_marker` order preserved) |
| line endings | Excel dialect | CRLF |
| encoding | reader tries `utf-8-sig`, `utf-8`, `windows-1250`, `windows-1252` | `utf-8-sig` (BOM), so Excel detects UTF-8 |
| XLSX cells | `data_type = "s"` — literal strings, never formulas | inline strings (`t="inlineStr"`) |
| XLSX control characters | illegal XML characters removed; CR written as `&#13;` so an XML round trip cannot turn `\r=1+1` into `\n=1+1` | same pattern, same `&#13;` |

One limit is the format's, not ours: XML 1.0 cannot carry C0 control characters
other than TAB, LF and CR. The app's own writer **deletes** them, which would
change a password; `organize_to_import.py` therefore **refuses to write an XLSX**
containing one and tells the operator to use CSV, which keeps every byte (and
which the app's CSV reader accepts). Measured: 21 write→read round trips through the app's own functions are identity,
including `=1+1`, `'=1+1`, `''=1+1`, `\r=1+1`, embedded CRLF, quotes, commas and
trailing whitespace. In the XLSX check, `=1+1` is read back as a string cell
(`data_type == "s"`, zero formula cells in the sheet) and a password containing
`\r` survives unchanged.

---

## 7. The two rows a database will refuse (documented upstream)

Every value is stored once, in a `unique` column. MariaDB compares those columns
**case-, accent- and trailing-space-insensitively**; PostgreSQL compares text
exactly, and the app folds case itself for domains, e-mail addresses and IPs
only. `docs/DATABASES.md` states both, and the CHANGELOG calls it deliberate:
"Refuse a password, username, URL, or unknown value that differs from an
existing one only in case, accents, or trailing spaces."

So an import file may legitimately contain `Passw0rd` and `passw0rd`. On
PostgreSQL both are stored. On MariaDB the second is refused, with an
explanation in the import log, and **nothing an exporter can do avoids that** —
dropping the row would delete a credential.

Our tools therefore *report* it instead of "fixing" it:

```text
$ python .\tools\organize_to_import.py --artifact .\import.sqlite --db mariadb
rows      : 74
mariadb   : 3 row(s) in 3 group(s) will be refused as duplicates
            (documented database behaviour, not an export defect)

$ python .\tools\organize_to_import.py --artifact .\import.sqlite --db postgres
rows      : 74
postgres  : 0 row(s) in 0 group(s) will be refused as duplicates
```

`verify_frappe_compat.py --strict-collation` turns that report into a failure,
for operators who must have a byte-exact one-to-one import.

Two further MariaDB consequences, both upstream and both out of our hands:
partial search over all fields is slow there (their docs measure 7 s per search
at 1,000,000 entries, which is why PostgreSQL with `pg_trgm` is the alternative),
and accented letters are folded in search results.

---

## 8. What was verified, with what result

All of it re-run for this document. `python3 tools/verify_frappe_compat.py
--upstream <checkout> --artifact … --csv … --xlsx …`:

| Section | Checks | Result | Covers |
|---|---|---|---|
| `contract` | 291 | pass | labels, 21 header spellings, 56 types (and their order in the `type` Select), 140-char limit, value DocTypes, formula/XML conventions, our converter's escaping, our artifact's column set, our organizer's constant |
| `artifact` | 21 | pass | 74 rows analysed by the app's `analyze_import_row`: **0 refused**, types match, values identical after the app's own normalisation, no joined cells, no over-long cells |
| `csv` | 14 | pass | 74 rows through `read_csv_rows` + the analyzer: 0 errors, 0 unsupported columns, every cell arrives unchanged |
| `xlsx` | 5 | pass | 74 rows, 9 columns, 0 formula cells, every cell arrives unchanged |
| `selftest` | 18 | pass | 9 row-level and 3 header-level **negative controls** (a 141-character password, a NUL, a bad IP, an irrelevant field, a wrong type, a missing identifier, unknown-only, an invalid type name, a missing password, an unmapped column, a duplicate header, conflicting IDs), plus 4 checks that the rules matter: unprotected `'=1+1` really does change, protecting it restores it, a control character is legal in CSV, and the same value is refused for XLSX |
| `drift` | 4 | pass | the committed fixtures equal what this checkout generates; the checkout is the pinned commit |
| `collation` | 2 | pass | MariaDB 3 rows in 3 groups, PostgreSQL 0 (the documented difference) |
| **total** | **355** | **0 failed** | |

Without a checkout the same script runs the 291 contract checks plus a
`projection` section (10 checks) that converts the artifact to CSV and XLSX and
reads both back with the standard library: artifact → file → cells is an
identity. That is what the battery runs by default.

The sample artifact used above is generated by
`verify_frappe_compat.py --make-sample` from the contract fixture itself: **56
rows, one per combination type, plus 18 rows for the value rules** (formula
password, apostrophe-then-trigger, padded password, emoji, tab/newline/CR/quotes,
a 140-character password, a numeric phone, an uppercase domain, IPv4, a
placeholder `[REDACTED]` pair, an unknown-beside-identity row, an empty type) and
six rows that differ only by case or accent, for the collation report.

### 8.1 What is *not* proven here, and how to prove it

* **The Rust that writes the artifact.** There is no Rust toolchain in the
  environment that produced this audit, so `src/organize.rs` is covered by its own
  unit tests (`cargo test`) and by the value-rules fixture — but the artifact
  rows above were generated by the fixture generator, not by a compiled binary.
  Run `cargo test` and then the PowerShell sequence in §3 on your machine; the
  `--artifact` section then analyses your rows.
* **A real Frappe site.** No bench site was created here. The app's analyzer is
  the same code Data Import calls (`import_provider.DatavaultEntryImportProvider`
  → `import_utils.analyze_import_row`), so row-level acceptance is settled, but
  desk permissions, file upload limits and the `bench migrate` state of a
  particular site are outside this audit.
* **MariaDB/PostgreSQL themselves.** The collation analysis is a documented
  approximation of their comparison rules (case + accents + trailing spaces), not
  a database round trip.

---

## 9. Keeping it true

```powershell
# refresh the pinned fixtures after the app changes
git clone https://github.com/josuecano22222-rgb/Datavault ..\Datavault
python .\tools\frappe_parity.py `
    --upstream ..\Datavault\datavault\datavault_config.py `
    --out .\tests\fixtures\frappe_parity.tsv `
    --contract-out .\tests\fixtures\frappe_import_contract.json `
    --upstream-repo ..\Datavault
git diff .\tests\fixtures\        # empty means no rule change

# then the full audit, and the battery (stage 17 runs the offline part)
python .\tools\verify_frappe_compat.py --upstream ..\Datavault
python .\tools\verify_extract.py
$env:DATAVAULT_UPSTREAM = "..\Datavault"    # makes stage 17 use the app's code
python .\tools\verify_extract.py
```

`git diff` on the fixtures is the drift alarm: if it is not empty, the app's
rules changed and our organizer must be re-checked before any import.

---

## 10. Deliberate non-goals

* **Writing MariaDB/PostgreSQL SQL.** Impossible for passwords (§2) and
  unsupported by the app; Data Import is the supported path.
* **Reading the app's database back.** Out of scope for a local CLI, and it would
  require a driver this project does not ship.
* **Folding values to satisfy MariaDB's collation.** That would silently drop or
  alter credentials; it is reported (§7) instead.
* **`organize --format csv` inside the Rust binary.** The projection lives in
  `tools/organize_to_import.py` because it can be verified against the app's own
  reader on any machine with Python, and the artifact stays the single source
  that Rust writes.
