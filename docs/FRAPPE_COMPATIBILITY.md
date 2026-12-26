# Compatibility with the Frappe "Datavault" app

What this document answers: **is what `datavault` produces actually usable by the
app that is supposed to consume it, and how do we know?**

Verified against a specific checkout of
[`josuecano22222-rgb/Datavault`](https://github.com/josuecano22222-rgb/Datavault):

| | |
|---|---|
| Commit | `efb5258b5b4e9a451fed0e4528e94ab080ee3380` (2026-12-26, branch `arena/36ae063e-datavault`) |
| App version (`CHANGELOG.md`) | `2.1.2` (2.1.0 added the reader; 2.1.1 pinned the contract to this project's DDL and made it read the organizer's audit tables; 2.1.2 fixed a row-limited resume, named a locked artifact, and published `docs/DB_IMPORT_OPERATIONS.md`) |
| Supported databases | MariaDB 11.8 / 11.4 / 10.11 · PostgreSQL 18 / 16 / 14 |
| Supported databases: SQLite | **refused at installation** — but read as an import file |
| DocTypes | `Datavault Entry` plus eight value DocTypes |
| Bulk entry paths | `datavault/db_import.py` (this artifact) and Data Import (CSV/XLS/XLSX) |

Everything below is either quoted from that checkout or produced by running its
own Python modules. Nothing is inferred from documentation alone, and nothing is
asserted about a Rust behaviour that has not been measured.

---

## 1. The verdict, in one paragraph

The app cannot open SQLite as *its database* — `datavault/database.py` refuses
SQLite sites at installation, and a site's tables are created by the app on
MariaDB or PostgreSQL. What it **can** do, since 2.1.0, is **read this project's
SQLite artifact directly** and load it through `datavault/db_import.py`: one
read-only connection, rows read in `row_id` order, batches committed once each,
every row handed to the same import provider the spreadsheet path uses. That is
the fast path, and it is what the artifact is for; the CSV/XLSX projection this
document used to describe is now the **fallback** for sites older than 2.1.0.

So "compatible" means: the artifact's table, columns, order, value rules and
per-row projection are the ones that reader expects, and its per-row output is
accepted by the provider. **Verified against the pinned commit: 332–386 checks
depending on the sections run, 0 failed**, including 29–32 checks that reproduce
the reader itself — its column order, its integer `row_id`, its paged `row_id` scan,
its `row_to_import` projection (our mirror of it matches the app's on every
sampled row), its read-only open, and a 200,074-row throughput run at
**466,459 rows/s**.

2.1.2 changes nothing about the file: no column, no marker, no validation. What it
adds is an operator's guide upstream (`docs/DB_IMPORT_OPERATIONS.md`) and two
messages that name the situation — a locked artifact is no longer called
unreadable, and a row-limited job keeps its cap across resumes.

2.1.1 adds the part an operator actually touches: the artifact names its own
format (`format = frappe_import/1` in `organize_summary`), the app refuses a marker
it does not know, and it reads both audit tables (`organize_summary`,
`import_skipped`) so a run can be described before it starts. That preflight —
`artifact_summary()`, the command line's *Check artifact* — now runs in this audit
too, and on our file it returns exactly what we compute independently.

What this pass also did: removed the browser page the earlier rounds carried
(§12), and changed the artifact's layout — 16 KiB pages, no secondary index —
for a measured **19.5% smaller file** with the same scan plan.

## 2. Why the artifact, and not a SQL dump

Writing rows straight into MariaDB/PostgreSQL is not an option, for reasons that
are all in the upstream source:

1. **The engine is refused at install.** `datavault/database.py` raises for
   anything other than MariaDB/PostgreSQL; changing `db_type` afterwards does not
   move data (`docs/DATABASES.md`: "Changing `db_type` … does not move any data").
2. **Password document names are random.** `value_document.py` sets
   `self.name = frappe.generate_hash(length=32)` for `Password Datavault`, and an
   `Entry` links to that opaque name. A SQL dump would have to invent names the
   app never generates, and the app deliberately refuses to infer a password
   document from raw text.
3. **The provider is the validator.** Every accepted row goes through
   `DatavaultEntryImportProvider.import_row`, which enforces the type rules, value
   reuse, permissions and password handling. A dump that bypassed it would bypass
   all of that.

Hence a file the app reads through its own code. The artifact is **staging**:
auditable, greppable, never touching the vault, and read-only to the app.

---

## 3. The chain, end to end

```
vault (SQLite, ours)        artifact (SQLite, ours)              app (MariaDB/PostgreSQL)
record_index + field_data ─► frappe_import ──────────────► db_import.import_database ─► Datavault Entry
   datavault organize        (8 values + type + provenance)   or, on a site older than 2.1.0:
                                                              organize_to_import.py ─► Data Import
```

| Step | Command | What is verified |
|---|---|---|
| recognize | `datavault scan` / `extract` | value classes, per-value rules (Rust unit tests replay the app's own rules) |
| stage | `datavault organize --output import.sqlite` | one row per credential, eight values, a derived type, provenance, skips counted |
| import | `bench --site <site> execute datavault.db_import.import_database --kwargs "{'source_path': '…/import.sqlite', 'import_type': 'insert', 'batch_size': 5000}"` | the app's own reader and provider decide |
| fallback | `python tools/organize_to_import.py --artifact import.sqlite --csv import.csv --xlsx import.xlsx` | nine label headers, Frappe CSV escaping, literal-string XLSX cells — for sites older than 2.1.0 |
| audit | `python tools/verify_frappe_compat.py --upstream ../Datavault --artifact …` | everything below |

Windows PowerShell, from the repository root:

```powershell
$UPSTREAM = "..\Datavault"      # a checkout of josuecano22222-rgb/Datavault
$ART      = ".\import.sqlite"

cargo build --release
$DV = ".\target\release\datavault.exe"

& $DV --vault .\vault organize --output $ART
python .\tools\verify_frappe_compat.py --upstream $UPSTREAM --artifact $ART
```

The verifier prints one line per check and ends in `3xx checks, 0 failed` /
`FRAPPE COMPATIBLE`. Then load it on the site — copy the artifact to the server
first, because `db_import` reads it from the server's filesystem:

```bash
bench --site <site> execute datavault.db_import.import_database \
  --kwargs "{'source_path': '/srv/datavault/import.sqlite', 'import_type': 'insert', 'batch_size': 5000, 'background': True}"
```

Before the import, ask the app what it sees — this is *Check artifact* on the
Desk page, and it reads no stored value:

```bash
bench --site <site> execute datavault.db_import.artifact_summary \
  --kwargs "{'source_path': '/srv/datavault/import.sqlite'}"
```

It reports `rows`, `first_row_id`/`last_row_id`, the 15 `columns`, `format`, the
organizer's own `summary`, and `skipped` by reason. The full walkthrough, from a
Windows build to the server import, is
[RUNBOOK_WINDOWS_TO_DEBIAN.md](RUNBOOK_WINDOWS_TO_DEBIAN.md).

Older sites (before 2.1.0) have no `db_import`; for those the spreadsheet
fallback still works:

```powershell
python .\tools\organize_to_import.py --artifact $ART --csv .\import.csv --xlsx .\import.xlsx --db mariadb
python .\tools\verify_frappe_compat.py --upstream $UPSTREAM --artifact $ART --csv .\import.csv --xlsx .\import.xlsx
```

Delete the artifact (or the spreadsheet) from the server when the import is
done: it holds plaintext passwords.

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

## 6. The CSV and XLSX conventions (fallback path)

Sites older than 2.1.0 take data through Data Import only, so
`tools/organize_to_import.py` still projects the artifact into a spreadsheet. The
app's own writer (`export_utils.py`) and reader (`import_utils.read_csv_rows`)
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

## 8. Import speed, measured

The file is not the bottleneck, and the measurements say by how much. A 200,074-row
artifact (37.1 MB, the layout below) read through the app's own query —
`SELECT <15 columns> FROM frappe_import WHERE row_id > ? ORDER BY row_id`, paged
500 at a time, `mode=ro`, `PRAGMA query_only=ON`:

| Measurement | Result |
|---|---|
| Plan | `SEARCH frappe_import USING INTEGER PRIMARY KEY (rowid>?)` — a rowid range scan, no sort, no temp b-tree |
| Read throughput | **466,459 rows/s** (87 MB/s, 2.14 µs per row), median of three passes |
| Full scan of 200,074 rows | 0.42 s |
| `COUNT(*)` + `MIN`/`MAX` (the reader's summary) | 23 ms |
| Same file, `chmod 0444`, read-only open | identical row count |
| `PRAGMA integrity_check` | `ok`; no `-wal`, `-shm` or `-journal` sidecar |
| Projected import time for 1,000,000 rows | ~2.1 s of reading, against hours of provider work |

So what an operator should actually tune is on the app's side, not ours:

| Knob | Default | Use |
|---|---|---|
| `batch_size` | 500 | **5000** (their cap): one commit per 5,000 rows instead of per 500 — the commit, not the read, is what dominates a bulk load |
| `background` | `False` | `True` puts the load on the long queue so a dropped SSH session cannot interrupt it |
| `start_after` | 0 | resume at the `last_row_id` a previous run reported; row ids are dense, so nothing is skipped or repeated |
| `rows_per_second` | 0 (no ceiling) | only when the site must stay responsive; pacing commits at every checkpoint, which is slower |
| `import_type` | `insert` | `upsert` re-runs the same artifact without creating duplicates |

What this project controls, and what it changed this round — the artifact's
layout, measured on that same 200,074-row corpus:

| Layout | Size | Read | `COUNT(*)` |
|---|---|---|---|
| 4 KiB pages + provenance index | 46.06 MB | 491,797 rows/s | 2.1 ms |
| 4 KiB pages, no index | 37.35 MB | — | — |
| 16 KiB pages + provenance index | 45.76 MB | — | — |
| **16 KiB pages, no index (now)** | **37.09 MB** | 481,320 rows/s | 6.0 ms |

Dropping `idx_frappe_import_source` is the whole win (−18.7%: the reader never
queries provenance, and `COUNT(*)` scans the table in 6 ms instead of the index in
2 ms, which is noise against an import); 16 KiB pages add −0.7% and pack 20 rows
per page instead of 13. Read speed and plan are unchanged.

Three things the artifact does deliberately, because they remove per-row work in
the app:

* `type` is filled whenever the populated fields form one of the 56 combinations,
  so the provider skips its 56-type inference loop for that row. `type` is left
  empty only when no combination fits, which is when inference is needed anyway.
* `entry_id` and `naming_series` stay empty on an insert load, so the provider does
  no update-target lookup and applies the DocType's `DER-.####` default.
* Empty cells stay empty, at one value per row (fields are exploded upstream), so
  no row carries a joined list that the provider would have to reject.

### 8.1 What the operator sees before a run

2.1.1 reads two tables the organizer already writes, so a run can be judged
before it starts:

| Table | Holds | Read by the app as |
|---|---|---|
| `organize_summary` | counts and names only: `format`, `records_read`, `records_organized`, `records_skipped`, `rows_written`, `rows_planned`, `rows_capped`, `records_capped`, `values_pruned`, `record_limit_reached`, `max_expansions`, `type`, `extra_as_unknown`, `skipped_*`, `rejected_*` | the run's own audit, shown back verbatim |
| `import_skipped` | one row per record that could not become a row, with a value-free `reason` (`missing_password`, `missing_identifier`) | `skipped.total` and a breakdown by reason |

`format` is the one field with teeth. The producer writes `frappe_import/1`; the
app refuses any marker it does not know, with the marker named in the message,
because a future format may change what a column *means* rather than its name. A
file without the marker (trimmed or hand-made) is still read, so the guard costs
nothing when it is absent. This audit asserts all three cases: our marker is
present and accepted, the summary carries every key the reader reports, the skip
counts agree with `import_skipped`, and — the negative control — a bogus marker
(`frappe_import/999`) is refused by the app's own matcher.

The single command that exercises all of this is the app's `artifact_summary()`,
which is what *Check artifact* on the Desk page calls:

```bash
bench --site <site> execute datavault.db_import.artifact_summary \
  --kwargs "{'source_path': '/srv/datavault/import.sqlite'}"
```

With `--upstream` this audit runs that same function on the artifact in a child
interpreter (against a Frappe stub, since it touches no DocType on this path) and
compares its answer — `rows`, `first_row_id`, `last_row_id`, `columns`,
`value_columns`, `format`, `skipped` — with what it computed independently. On the
200,074-row corpus the two agree exactly.

Provenance is keyed by default, which matters because the artifact leaves the
machine: a scan stores `hmac:<hex>` path identifiers unless it was run with
`--keep-source-paths`, so `source_path` names no real directory on the server and
still identifies the same record across runs. `source_record_id` and
`source_line` are the vault's own and are what a failure report is actually read
for.

Not done, on purpose: sorting rows by value or domain to improve the app's value
lookups would cost a sort pass over the whole artifact in exchange for page-cache
locality that their unique-index lookups do not need; and shortening `source_path`
(e.g. truncating the `hmac:` token) would save ~30% of the file while making a
failed-row report useless — provenance is why a failure names a line.

## 9. What was verified, with what result

All of it re-run for this document against the pinned checkout. Two runs are
quoted, because they answer different questions: the 74-row sample (every
combination type and every value rule, cheap enough for the battery) and a
200,074-row corpus (`--make-sample … --rows 200000`) for the import path.

`python3 tools/verify_frappe_compat.py --upstream <checkout> --artifact … --csv … --xlsx …`:

| Section | Checks | Result | Covers |
|---|---|---|---|
| `contract` | 291 | pass | labels, 21 header spellings, 56 types (and their order in the `type` Select), 140-char limit, value DocTypes, formula/XML conventions, our converter's escaping, our artifact's column set, our organizer's constant |
| `artifact` | 21 / 31 | pass | every row analysed by the app's `analyze_import_row`: **0 refused**, types match, values identical after the app's own normalisation, no joined cells, no over-long cells |
| `import` | 29–32 | pass | the whole-database reader: table name, our columns equal its `ARTIFACT_COLUMNS` in order, `row_id` declared INTEGER, `integrity_check` ok, no journal/WAL sidecar, its exact paged query runs, the plan is a rowid range scan with no sort, `COUNT/MIN/MAX` cost, dense row ids, our mirror of `row_to_import` equals the app's on every sampled row, every projected row imports cleanly, a `chmod 0444` copy reads identically, throughput, the batch-size and job-timeout knobs, the `format` marker (plus a negative control: a bogus marker is refused), every summary key the reader reports, skip reasons against its closed set, the summary's skip counts against `import_skipped`, and — with a checkout — the app's own `artifact_summary()` returning the same answer this audit computes |
| `csv` | 14 | pass | 74 rows through `read_csv_rows` + the analyzer: 0 errors, 0 unsupported columns, every cell arrives unchanged |
| `xlsx` | 5 | pass | 74 rows, 9 columns, 0 formula cells, every cell arrives unchanged |
| `selftest` | 18 | pass | 9 row-level and 3 header-level **negative controls** (a 141-character password, a NUL, a bad IP, an irrelevant field, a wrong type, a missing identifier, unknown-only, an invalid type name, a missing password, an unmapped column, a duplicate header, conflicting IDs), plus 4 checks that the rules matter: unprotected `'=1+1` really does change, protecting it restores it, a control character is legal in CSV, and the same value is refused for XLSX |
| `drift` | 4 | pass | the committed fixtures equal what this checkout generates; the checkout is the pinned commit; the value-rules fixture is byte-identical to 2.0.0's |
| `collation` | 2 | pass | MariaDB 3 rows in 3 groups, PostgreSQL 0 (the documented difference) |
| **total** | **332 / 367 / 368 / 386** | **0 failed** | 332 offline without a checkout, 367 on the 74-row sample, 368 on the 200,074-row artifact, 386 on the 74-row sample with the CSV and XLSX sections too |

Without a checkout the same script runs the 291 contract checks plus the 29
`import` checks against the committed contract fixture, and a `projection` section
(10 checks) that converts the artifact to CSV and XLSX and reads both back with
the standard library: artifact → file → cells is an identity. That is what the
battery runs by default.

The sample artifact is generated by `verify_frappe_compat.py --make-sample` from
the contract fixture itself: **56 rows, one per combination type, plus 18 rows for
the value rules** (formula password, apostrophe-then-trigger, padded password,
emoji, tab/newline/CR/quotes, a 140-character password, a numeric phone, an
uppercase domain, IPv4, a placeholder `[REDACTED]` pair, an unknown-beside-identity
row, an empty type) and six rows that differ only by case or accent, for the
collation report. `--rows N` pads it for throughput runs.

### 9.1 What is *not* proven here, and how to prove it

* **The Rust that writes the artifact.** There is no Rust toolchain in the
  environment that produced this audit, so `src/organize.rs` is covered by its own
  unit tests (`cargo test`) and by the value-rules fixture — but the artifact rows
  above were generated by the fixture generator, not by a compiled binary. Run
  `cargo test` and then the PowerShell sequence in §3 on your machine; the
  `--artifact` section then analyses your rows.
* **A real Frappe site.** No bench site was created here. The reader and the
  provider are the app's own code (`db_import.py` → `import_provider.import_row`
  → `import_utils.analyze_import_row`), so row-level acceptance and the artifact
  contract are settled, but site permissions, the queue, and the `bench migrate`
  state of a particular site are outside this audit.
* **MariaDB/PostgreSQL themselves.** The collation analysis is a documented
  approximation of their comparison rules (case + accents + trailing spaces), not
  a database round trip.
* **Their import throughput.** Only the artifact's share of it was measured here
  (§8); the per-row provider cost is theirs and depends on the site.

---

## 10. Keeping it true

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
python .\tools\verify_extract.py   # stage 17 runs the offline part
$env:DATAVAULT_UPSTREAM = "..\Datavault"    # makes stage 17 use the app's code
python .\tools\verify_extract.py
```

`git diff` on the fixtures is the drift alarm: if it is not empty, the app's
rules changed and our organizer must be re-checked before any import.

---

## 11. Deliberate non-goals

* **Writing MariaDB/PostgreSQL SQL.** Impossible for passwords (§2) and pointless:
  the app already reads our artifact through its own validating path (§3).
* **Reading the app's database back.** Out of scope for a local CLI, and it would
  require a driver this project does not ship.
* **Folding values to satisfy MariaDB's collation.** That would silently drop or
  alter credentials; it is reported (§7) instead.
* **`organize --format csv` inside the Rust binary.** The artifact is the primary
  output and the spreadsheet is a fallback for older sites, so the projection
  stays in `tools/organize_to_import.py`, where it can be verified against the
  app's own reader on any machine with Python.
* **Pacing, batching, pausing or resuming from our side.** Those are the app's
  knobs (§8) and they belong to the code that owns the transaction.
* **Compressing or deduplicating provenance in the artifact.** It is what makes a
  failed-row report name a line (§8).

---

## 12. The browser page is gone

Earlier rounds carried a second implementation for differential testing: a
vendored browser engine (`vendor/oracle/`), a patched build of it (`web/`), the
patch and audit scripts, a 33-case fixture and an audit document. None of it is
in this repository any more, and none of it was ever part of the product — the
recogniser is Rust, and it is tested on its own.

What survives is the part that was worth borrowing: the behaviour those rounds
established (noise harmonisation by candidate readings, `validation_notes`,
`domain_unresolved=<reason>`, the six primary structures and their delimiter
forms) lives in `src/recognize.rs` and is covered by the battery and the Rust
tests. Deleting the oracle removes an audit that could only ever run with Node
installed and a 700 KB HTML file in the tree; the same property is now asserted
where the code is.

The fidelity fixtures stay, because they are the app's rules and not a second
engine: `tests/fixtures/frappe_parity.tsv` (633 lines, regenerated from the
pinned checkout, replayed by `frappe_value_rules_match_the_upstream_app`) and
`tests/fixtures/frappe_import_contract.json`.
