# Changelog

## [Unreleased]

### Added (a corpus larger than one artifact — found on the first 4 GB corpus)

- **`organize --after-record-id <ID>`** starts a pass strictly after that vault
  record id, so a vault bigger than `--record-limit` is organized as several
  artifacts that together cover it exactly once: no record is read twice, none is
  missed, and the chunk boundary is a record id, so a record's rows can never be
  split across two files. The default (`0`) is the old behaviour, and an artifact
  built by a default run is identical to one built by 2.1.x from the same vault.
- **The run that hits the limit now prints where the next one starts**:
  `record limit reached: only the first 1000000 record(s) were organized; the
  next chunk starts with --after-record-id 1234567`. Before, the message named the
  limit and stopped there, which left the operator to find the boundary in SQL.
- **A `--record-limit` above the ceiling is disclosed, not dropped.** The value is
  still clamped to 1,000,000 records per artifact (a 4,000 MiB corpus is plausibly
  tens of millions of records, and the app's import job is a 7,200-second job —
  one artifact per job keeps every import retryable), but the clamp now prints
  `note: --record-limit N is clamped to 1000000 records per artifact; continue
  past it with --after-record-id <ID>` before any vault work.
- Why it was needed, from the first real run: the corpus is 33 files / 4,000 MiB:
  the interrupted scan had already produced 1,162,774 records from 52.7 MiB
  (about 22,000 records per MiB), and `organize` therefore stopped after
  1,000,000 records — `organized=737108 skipped=262892 rows=1107666` — i.e. the
  artifact was a 1.3 %-of-the-corpus prefix. A `--type` pass cannot cover the
  rest: a type filter *drops* every record of another type.
- Docs: runbook §4 now carries the PowerShell chunk loop, states that the limit
  counts records read (not rows), and sizes the job from the measured density
  (~80–90 M records and 15–20 GB of artifacts if that density holds over the full
  corpus); `COMMAND_REFERENCE.md`, `POWERSHELL_REFERENCE.md` and `README.md`
  document both flags.
- Tests: `organize_chunks_a_vault_by_record_id` (end to end: a real scan, three
  chunks at `--record-limit 2`, ids disjoint and covering the vault, the hint
  printed) and `a_chunk_starts_after_the_record_it_is_given` (unit). The battery
  gained **stage 18** (the shipped binary exposes both flags, the ceiling is
  disclosed, an unopenable vault writes nothing) — `REVISION = 11`.

### Added (the operator's path, and upstream 2.1.1)

- **`docs/RUNBOOK_WINDOWS_TO_DEBIAN.md`** — the whole job as one sequence:
  repair the checkout, build and test on Windows, scan the corpus, write the
  artifact, verify it locally, copy it with a checksum, fix ownership on the
  server, preflight it with `artifact_summary`, dry-run a sample, import in the
  background, watch/pace/pause/resume, confirm the row counts, delete the file.
  It also covers the fallback for sites older than 2.1.0 and a troubleshooting
  table keyed on the exact message each failure produces.
- **Upstream 2.1.1 (`90bebc7`) is now what the audit is pinned to.** It reads the
  organizer's audit tables and refuses a `frappe_import` format marker it does not
  know, so this round asserts both: our `organize_summary` names
  `format = frappe_import/1`, every key the reader reports is present, the skip
  counts equal the rows in `import_skipped`, every reason is one the reader knows,
  and a bogus marker (`frappe_import/999`) is refused by the app's own matcher.
  With `--upstream` the audit now also runs the app's **own**
  `artifact_summary()` — the *Check artifact* preflight — over the file in a child
  interpreter and compares its answer with what the audit computed; on the
  200,074-row corpus the two agree exactly.
- **The generator now writes the summary the organizer writes.** It used to emit a
  one-key stand-in (`rows`), so the offline audit tested less than the real file
  carried: the format marker in particular was invisible to it. It now writes all
  19 keys (format, the counts, `max_expansions`, the per-reason skip and reject
  counts) and two skip rows instead of one.
- `tools/frappe_parity.py` captures the 2.1.1 names as well (`summary_table`,
  `format_key`, `artifact_format`, `skipped_table`, `skipped_reasons`) and
  evaluates constant arithmetic, so `JOB_TIMEOUT_SECONDS = 2 * 60 * 60` is
  recorded as `7200` instead of being dropped.

### Added (verified compatibility with the consuming app)

- **The app now reads this artifact directly, and that path is verified.**
  Upstream 2.1.0 (`26d2aee`) added `datavault/db_import.py`: it opens the file
  read-only, pages `SELECT <15 columns> FROM frappe_import WHERE row_id > ?
  ORDER BY row_id`, and hands every row to the app's own import provider with one
  commit per batch. `tools/verify_frappe_compat.py` grew an `import` section (24
  checks) that reproduces that reader against a real artifact: table name, our
  columns equal its `ARTIFACT_COLUMNS` in order, `row_id` declared INTEGER,
  `integrity_check`, no journal/WAL sidecar, the reader's exact query and its
  plan (`SEARCH … USING INTEGER PRIMARY KEY (rowid>?)`, no sort), the cost of its
  `COUNT/MIN/MAX` summary, dense row ids for `start_after`, our mirror of
  `row_to_import` against the app's on every sampled row, a `chmod 0444` copy, and
  throughput. On a 200,074-row artifact: **360 checks, 0 failed**, reading at
  **466,459 rows/s (2.14 µs per row)**, so a million rows cost ~2 s of reading
  against hours of provider work. `batch_size` (their default 500, cap 5000),
  `background` and `start_after` are the knobs worth setting; both the README and
  `COMMAND_REFERENCE.md` now show the `bench … execute
  datavault.db_import.import_database` call.
- **The CSV/XLSX projection is now the fallback, not the way in.**
  `tools/organize_to_import.py` still writes it, for sites older than 2.1.0: the
  nine label headers the importer maps, Frappe's CSV formula conventions
  (including the apostrophe doubling that `read_csv_rows` reverses), a UTF-8 BOM
  with CRLF, and literal-string XLSX cells with carriage returns written as
  `&#13;`. It refuses to write a file that would have to alter a value —
  including an XLSX whose cell holds a control character XML cannot carry, where
  the app's own writer deletes the character; CSV keeps every byte there — and
  reports the rows the target database refuses as duplicates (MariaDB folds case,
  accents and trailing spaces; PostgreSQL does not).
- **`tools/verify_frappe_compat.py` decides compatibility with the app's own
  code.** It executes the checkout's `datavault_config.py`, `import_utils.py` and
  `export_utils.py` and runs `canonical_header`/`analyze_import_row`/`read_csv_rows`
  over our artifact, CSV and XLSX; verifies the committed contract fixture
  (labels, 21 header spellings, 56 types in `type`-Select order, the 140-character
  limit, value DocTypes, escaping, illegal-XML-character pattern); detects drift
  by regenerating the parity fixtures; and carries 15 negative controls so a green
  run means something. Measured against upstream `26d2aee` (app 2.1.0):
  **359–379 checks, 0 failed** depending on the sections and the artifact (a
  74-row sample, a 50,000-row artifact, or a 200,074-row corpus), including every
  combination type and 24 checks of the new database reader. Two findings came out of it, both now asserted: a column the
  reader selects but the artifact lacks arrives as its *own name* (SQLite still
  resolves an unresolvable double-quoted identifier as a string literal), so
  `REQUIRED_COLUMNS` alone would not have caught a missing provenance column; and
  the reader's `SELECT` lists all 15 columns, so the three provenance columns are
  mandatory in practice whatever the contract calls optional.
- **`tests/fixtures/frappe_import_contract.json`** pins the import surface that
  the value-rules fixture cannot express (labels, header aliases, ignored Frappe
  internals, CSV/XLSX conventions, DocType limits, the upstream commit).
  `tools/frappe_parity.py --contract-out` regenerates it from a checkout; since
  2.1.0 it also captures the `db_import` literals (table, the 15 artifact
  columns, the 12 required ones, the three provenance ones, the entry-id column
  and fieldname, the tuning constants, the three import-type labels) by executing
  the checkout's `db_import_contract.py`, so a change upstream breaks the drift
  check instead of the import.
- **Battery stage 17** runs the contract and the artifact → CSV/XLSX → read-back
  projection offline, and the app's own analyzer when `DATAVAULT_UPSTREAM` points
  at a checkout.
- **`docs/FRAPPE_COMPATIBILITY.md`** is the audit: why a direct database hand-off
  is impossible (SQLite refused, password document names are random), the field
  mapping from our 28 engine fields, the 56 types and the multi-identifier case
  our `NEEDS_REVIEW` rule does not break, the value rules with their evidence,
  the two rows a database refuses, and what remains unverified here.

### Changed (CLI cost and storage growth)

- **A read-only command no longer writes the vault.** `db::init_schema` ran nine
  `CREATE INDEX IF NOT EXISTS` statements and four `INSERT OR IGNORE`s on *every*
  `Vault::open`, including `search`, `stats`, `report`, `export`, `verify` and
  `jobs`. None of them changed anything on a current vault, but each opened a
  write transaction: concurrent readers serialised on the write lock and a read
  could leave WAL frames behind. `db::schema_is_current` now answers "is anything
  missing?" in two queries and `init_schema` returns immediately when it is not.
  Battery stage 16 snapshots every vault file, runs those five commands, and
  fails if one changed, appeared or vanished — so the property is now guarded,
  not just believed.
- **The bookkeeping tables are bounded.** `processing_jobs`,
  `processing_errors` and `storage_statistics` are append-only and nothing ever
  deleted from them, so `jobs`, `report` and `stats` grew slower with every scan
  and every `stats --persist`. `db::prune_bookkeeping` keeps the newest
  `job_retention` (200) finished jobs with their errors and the newest
  `stats_retention` (500) statistics rows; unfinished jobs are never pruned.
  `optimize` applies it and prints the counts; the end of a scan applies it only
  after the table passes twice the retention, so an ordinary scan pays one
  `COUNT(*)`.
- **`search --status error` has an access path.** New partial index
  `idx_ri_status ON record_index(id) WHERE status <> 0`: it indexes only failing
  rows, so a healthy vault stores almost nothing for it while a vault with errors
  finds them without walking `record_index`. Created with the other record
  indexes and dropped/rebuilt alongside them during a bulk load.
- `migrations/004_compact_columns.sql` carries the same partial index, so a
  freshly created vault and a migrated one have the identical index set.

### Added

- `tools/bench.py` — the measurement the project was missing: a deterministic
  corpus (six structures, every delimiter, noise, duplicates), per-command
  latency (min and median over repeated runs), throughput, vault/artifact/export
  sizes, a read-only purity assertion, `--save`/`--baseline` comparison with
  percentage deltas, and `--json`. stdlib only, no shell, Windows-safe.
- `docs/PERFORMANCE.md` — the audit behind the changes: what every invocation
  cost, which tables grew forever, the index-coverage table query by query, what
  was deliberately not done (category join table, FTS5, materialised duplicate
  groups, a read-only open flag) and why, plus how to measure.

### Removed (the browser page)

- **The browser engine is out of the repository**: `web/`, `vendor/oracle/`,
  `tools/patch_oracle.py`, `tools/audit_js_engine.mjs`,
  `tests/fixtures/js_engine_cases.json` and `docs/JS_ENGINE_AUDIT.md`. It was
  never part of the deliverable — a 700 KB HTML page vendored as a differential
  oracle, rebuildable only with Node and a patch script — and it is replaced by
  nothing, because the properties it checked are asserted where the code is.
- What it contributed stays: noise harmonisation by candidate readings,
  `validation_notes`, `domain_unresolved=<reason>`, the six primary structures and
  their `: | ; tab ,` forms all live in `src/recognize.rs` and their behaviour is
  covered by the battery and the Rust tests. The app's rules remain pinned by
  `tests/fixtures/frappe_parity.tsv`, which is a fixture, not a second engine.
- `tools/verify_extract.py` drops the oracle stage (`REVISION = 9`),
  `.gitattributes` drops the rules that pinned the vendored HTML as binary (the
  `-text` policy for the files the build embeds is unchanged), and the README's
  browser-audit section is gone. `docs/FRAPPE_COMPATIBILITY.md` §12 records why.

### Changed

- **The artifact is 19.5% smaller with the same scan plan.** Measured on a
  200,074-row corpus (the shape the app reads): 4 KiB pages plus
  `idx_frappe_import_source` gave 46.06 MB, 4 KiB without the index 37.35 MB,
  16 KiB with it 45.76 MB, and 16 KiB without it **37.09 MB** — the index alone
  costs 18.7%, 16 KiB pages add another 0.7% and pack 20 rows per page instead of
  13. The reader never queries provenance and its `SELECT … WHERE row_id > ?
  ORDER BY row_id` is a rowid range scan either way (491,797 vs 481,320 rows/s,
  within noise), and only its `COUNT(*)` summary notices the index (2.1 ms →
  6.0 ms, against an import that takes hours). So `src/organize.rs` now sets
  `PRAGMA page_size=16384` before the first table and creates no index; the
  `finish()` docs and the unit test state both, and a reader who wants the index
  back has the numbers above to weigh it.
- **Pinned to upstream.** `tests/fixtures/frappe_import_contract.json` was
  regenerated against `26d2aee` (2.1.0) and again against `90bebc7` (2.1.1): the
  value rules and 56 types stay byte-identical to 2.0.0's (the drift check proves
  it), and the fixture carries the `db_import` block, now including the format
  marker and the audit-table names. `docs/FRAPPE_COMPATIBILITY.md` is rewritten around the direct
  reader: what the artifact is for, the measured import speed and the knobs,
  the spreadsheet as fallback, and the browser page as removed rather than
  audited.

### Changed (pinned to 2.1.2)

- Upstream moved again while this branch was open, to `efb5258` (2.1.2), and the
  drift check caught it — which is what it is for. **Nothing about the artifact
  changed**: no column, no marker, no validation. 2.1.2 fixes a row-limited resume
  (the cap belongs to the job, not to a session), names a locked artifact instead
  of calling it unreadable, refuses pacing on a finished job, and publishes
  `docs/DB_IMPORT_OPERATIONS.md`. The fixture is regenerated against it, the pin in
  `docs/FRAPPE_COMPATIBILITY.md` is updated, and the runbook folds in the three
  behaviours an operator meets: pause/cancel land at the next checkpoint,
  `row_limit` survives a resume, and `is_stale` means a silent worker, not a
  finished import.

### Fixed (found by the first Windows run of the release)

- **`cargo test` did not compile, and two end-to-end tests demanded the index the
  artifact no longer has.** The release build was fine; the test target was not:
  a second unit test still called `index_count(...)`, a closure that only exists
  inside the first test, and `tests/regression_e2e.rs` asserted
  `idx_frappe_import_source` in two places. All three now assert what the consumer
  actually needs instead of an implementation detail: no `idx_%` index, the
  `format = frappe_import/1` marker app 2.1.1 refuses to guess at, and the plan its
  paged read depends on (`SEARCH … USING INTEGER PRIMARY KEY`, no temp b-tree, no
  evidence besides). No behaviour change to the artifact.
- **`verify_frappe_compat.py` died on Windows building its "missing column"
  probe.** It used `ATTACH 'file:…?mode=ro'`, which only honours the URI where the
  SQLite build enables URI filenames on that connection — Debian does, the Windows
  build does not, so stage 17 aborted with `unable to open database`. The probe now
  copies one row through ordinary read and write connections, which is portable and
  tests the same thing: a column the reader selects but the artifact lacks arrives
  as its own name. `REVISION = 10`.
- The runbook's repository repair no longer asks for a hash to be typed between
  angle brackets (PowerShell reads `<` as a redirection): the hash goes into a
  variable first, and a staged deletion of a tracked file is repaired explicitly.
- The runbook's troubleshooting table gained the messages 2.1.2 can produce
  (`locked by another process`, `This import is still running`,
  `This import has already finished`, `This import reached its row limit`).

### Fixed

- **`datavault organize` and every organizer test failed on Windows with
  `Access is denied. (os error 5)`.** The artifact's final flush opened the
  finished staging file read-only and called `sync_all`, which is
  `FlushFileBuffers` on Windows — a call the OS refuses on a handle without
  write access. The file is now opened for write (no truncation, no
  modification) before the flush. This was the single cause of all 13 open
  Windows failures: the three `organize` unit tests and the ten
  `regression_e2e` organizer tests, which the battery reported as a serial
  re-run too, proving it was not test isolation.
- The `batched_writes_keep_every_row` unit test now drops its diagnostic
  connection before removing its temporary directory: Windows will not delete a
  directory that still has an open handle, so the cleanup silently failed there.
- The verification battery no longer prints `origin/main up to date` twice when
  the checkout is on `main`, and it names the platform rule behind a Windows
  failure (`os error 5` -> open handle / `FlushFileBuffers`, `os error 32` ->
  file in use) instead of leaving it as a bare error code. `REVISION = 5`.

### Added

- `tools/audit_js_engine.mjs` — differential conformance audit that runs the
  vendored browser engine (`vendor/oracle/CredExtract_Pro_Advanced.html`) in a
  `vm` context over `tests/fixtures/js_engine_cases.json`. It checks structural
  invariants on every record (one identifier, verbatim originals, no invented
  URL parts or domains, no identifier absorbed into a password, closed status
  vocabulary, every line accounted for), then the case expectations, then the
  engine's own `verifyIntegrity`, then duplicate semantics. stdlib only, no
  network, exit code 1 on any divergence.
- `docs/JS_ENGINE_AUDIT.md` — the first audit's findings: 33 cases, 14 pass, 19
  fail, reduced to five named defects with one-line reproductions and fix
  pointers, plus what the browser engine does better (PSL reasoning, domain
  reasons, `source_format` labels, chunk streaming).
- `vendor/oracle/` — the browser engine kept as a versioned oracle, with
  provenance and a SHA-256, pinned `-text` in `.gitattributes` so the bytes the
  audit evaluates are the bytes everyone else evaluates.

### Added

- `tools/verify_extract.py`, third pass (attribution): the report now stamps
  its own `battery    rev N`, prints the branch it is running from, and fails a
  check when the checkout is behind `origin/<branch>` or `origin/main` — a stale
  tree explains a report that disagrees with the code, and saying so is cheaper
  than a round trip. When a test target fails it is re-run with
  `--test-threads=1`, and the report states whether the failure is test
  isolation or real on that platform.

- `tools/verify_extract.py`, second pass (portability and diagnosis):
  - it runs each test target separately (`--bin datavault`, `--test
    migration_e2e`, `--test regression_e2e`, `--test report_e2e`), so one
    failing target no longer hides the other three;
  - when a test fails it prints the failing test names with the panic line and
    the assertion, instead of a bare "test failed";
  - the binary is resolved as the OS names it (`datavault.exe` on Windows), the
    existence check happens *after* the build, and a missing binary ends the run
    with a result line instead of a traceback (a command that cannot start is a
    failed command, not a crash);
  - peak RSS is measured on Windows through `psapi` (`GetProcessMemoryInfo`) as
    well as through `/proc` on Linux, and a platform that reports nothing is
    marked `skip`, never a vacuous pass;
  - the environment section prints `core.autocrlf` and whether the embedded data
    files were checked out with CRLF, because that changes the compiled binary
    rather than just the diff.
- `.gitattributes` pins the files the build embeds (`data/public_suffix_list.dat`,
  `tests/fixtures/frappe_parity.tsv`, `migrations/*.sql`) as `-text`: with
  `core.autocrlf=true` a text checkout would compile CRLF into the binary and
  make behaviour depend on a developer's git configuration.

- `datavault extract` restructuring (one module per pipeline stage:
  `src/extract/{mod,sanitize,layout,url,tokens,psl,emit}.rs`) plus two new
  stages:
  - **Noise harmonisation.** Row numbers (`42. `, `[7] `, `Row 12: `, `123|`),
    timestamps, log levels, bullets, wrappers (`"…"`, `<…>`, `(…)`, `[…]`) and
    trailing debris (` |`, `,,`, ` # comment`, ` [12]`) are enumerated as
    candidate readings; each is parsed and the best wins (structure, then
    verdict, then fewest notes, then least context removed). Every accepted
    removal is named in `validation_notes` and `raw_record` keeps the original
    line. A line that already parses cleanly is never rewritten, and numeric
    usernames (`1234:pw`) are not mistaken for row numbers. 1,000,000 fully
    decorated lines classify in 21 s at 6 MiB RSS.
  - **Disposition.** Only one of the six structures is a record: exactly one
    identifier *and* a password. Prose, log lines, comments, lone URLs, bare
    emails and IP lists are counted by reason (`no_fields`, `no_password`,
    `no_identifier`, `url_only`, `prose_password`) and written to a rejects
    artifact whose lines carry their source, reason and exact text
    (`--rejects-output`, `--no-rejects`; `--keep-unclassified` writes the
    complete stream into the main artifact instead). The rejects file is
    staged, renamed and read back like the main artifact, and the summary
    reports `rejected=` and the reasons.
  - **Evidence-based classification.** Usernames need evidence (length, no
    prose, no log level, no date, no hostname, four or more digits for a
    numeric handle); a bare word on both sides of the separator is stored and
    disclosed as `weak_identifier_evidence`; a username followed by a sentence
    is not stored (`prose_password`). `review_required` is now true for
    `INVALID` as well, so a defective record can never pass `--valid-only`.
  - A separator next to a space inside a password (`pw |`, `pw, 2024-01-01`)
    marks the record `NEEDS_REVIEW` without touching the value.

- New `datavault extract` command: classifies raw text files into structured
  JSON Lines, one object per record, without touching a vault.
  - Six primary record structures (`URL_EMAIL_PASSWORD`, `EMAIL_PASSWORD`,
    `URL_PHONE_PASSWORD`, `PHONE_PASSWORD`, `URL_USERNAME_PASSWORD`,
    `USERNAME_PASSWORD`) plus `UNCLASSIFIED`, and labelled forms
    (`URL=… | EMAIL=… | PASS=…`, also `:`/`;`/`,`) parsed by meaning.
  - Exactly one identifier per record (email XOR phone XOR username). When a
    second strong identifier would end up inside the password the record is
    kept whole and marked `NEEDS_REVIEW`; nothing is ever picked or merged.
  - Full URL decomposition (`url_original`, `url_normalized`, `hostname`,
    `domain`, `subdomain`, `scheme`, `port`, `path`, `query`, `fragment`).
    The registrable domain comes from a vendored Public Suffix List snapshot
    (`data/public_suffix_list.dat`, generated by `tools/build_psl.py` from
    upstream commit `fb7b2f6…`, 10,637 rules) and is `null` when it cannot be
    determined; IDN hosts are matched as A-labels while `hostname` keeps the
    text as written. No URL is ever fetched.
  - Passwords are opaque and lossless: every byte after the separator is kept,
    including spaces, `:`, `;`, `|`, `=` and backslashes. A password that had
    to absorb a delimiter is preserved and disclosed
    (`password_contains_delimiter` → `NEEDS_REVIEW`), as is edge whitespace
    (`password_edge_whitespace`). A password is never used as an identifier.
  - Statuses `VALID`/`VALID_WITH_WARNINGS`/`INVALID`/`NEEDS_REVIEW`/
    `UNCLASSIFIED`, a `review_required` flag and a sorted, deduplicated
    `validation_notes` vocabulary; four levels of duplicate analysis reported
    as notes, never as merges.
  - Streaming from the first byte: 4,000,000 records in 34 s at 6 MiB peak RSS
    (18 s / 6 MiB for 2,000,000; 22.6 s / 91 MiB with the duplicate pass).
  - Nothing is dropped silently: blank lines, non-UTF-8 bytes, truncated lines
    and a reached `--record-limit` are all counted and disclosed. The artifact
    is staged and renamed atomically, then read back (27 keys, identifier
    type) before the summary reports `verified=ok`.

- New `datavault organize` command: prepares indexed records as a SQLite
  database for the Frappe `Datavault` app's import (`frappe_import`,
  `import_skipped`, `organize_summary`; no secondary index, 16 KiB pages).
  - Values map to Frappe's eight fields; the `type` column is one of the 56
    combination names from the Frappe app's `TYPE_FIELDS` (verified name by
    name and in order), left empty when the populated fields do not match so
    Frappe infers the type.
  - Multi-value fields explode into one row per value (never a joined cell),
    capped per record by `--max-expansions`, with the capped rows reported.
  - A row is produced only with a password plus one login identifier; other
    records are written to `import_skipped` with a reason
    (`missing_password`, `missing_identifier`). Rejected values (NUL, over
    140 characters, unparseable IPs) are counted by reason.
  - The vault is only read (`search::query_records`); the artifact is a new
    file written through a staging file and renamed into place, so a failed
    run leaves an existing output file byte-identical; on Unix it is created
    owner-only (`0600`) because it holds plaintext passwords. `--dry-run`
    writes nothing. Values are never printed: counts and reasons only.
  - Values are imported verbatim, with no filtering of the vault's
    `[REDACTED]` placeholder: a password that is literally `[REDACTED]` in the
    source is imported as that text, and a vault scanned with
    `--no-store-secrets` imports its placeholders the same way.
  - Rows stream into the staging file in batches of 10,000, so peak memory no
    longer grows with the output. Replacing a locked destination is retried, a
    finished artifact is kept rather than destroyed, and staging files from
    interrupted runs are swept by the next successful run.
  - The vault is streamed in `id`-ordered keyset pages (never `OFFSET`
    re-walks) with a reader thread filling the next page while the current one
    is planned, so peak memory no longer grows with the *vault* either:
    measured 200,000 records / 260,250 rows in 5.7 s at 117 MiB (was 7.9 s /
    410 MiB) and 400,000 records / 520,368 rows in 10.3 s at 158 MiB (was
    15.5 s / 806 MiB), with byte-identical artifacts. The staging database is
    built with `journal_mode=OFF`/`synchronous=OFF` and fsynced once before the
    atomic rename, which is what removes the fsync bottleneck.
  - Value handling is pinned to the Frappe app's own rules: `tools/frappe_parity.py`
    executes the app's `datavault_config.py` and writes
    `tests/fixtures/frappe_parity.tsv` (56 types, 399 value pairs, visibility,
    derivation), replayed by a unit test. Two divergences it caught are fixed:
    Python's `str.strip()` also trims U+001C–U+001F, and
    `ipaddress.ip_address()` accepts an IPv6 `%zone` suffix.
  - `cargo test --bin datavault organize` covers the type table, value
    normalization, expansion/capping, skip reasons, verbatim values, batching,
    atomic replacement and upstream value parity (17 unit tests, including a
    round trip over all 56 types); `tests/regression_e2e.rs` adds ten
    end-to-end tests (row/skip contract, no values on stdout/stderr under every
    flag, atomic replacement, capping, dry run, verbatim placeholder import,
    every field copied exactly as the vault holds it, the 140-character
    ceiling, unchanged vault, artifact health).


## [2.0.0] — 2026-12-19

### Added

- New `datavault report` analytics and data-quality command.
  - Summary and quality accounting for records, sources, invalid/malformed
    rows, unknown/partial/ambiguous classifications, and low confidence.
  - Composite classification, overlapping field-category, structural-tag,
    confidence-band, duplicate, per-source, UTC time-series, and processing-error
    views.
  - Text, JSON, Markdown, and tidy CSV output, with optional `--output` files.
  - `--persist` stores a canonical JSON snapshot in `report_statistics`.
- Schema v5 and migration `005_report_statistics.sql`; existing vaults upgrade
  automatically without deleting source data.
- Controlled end-to-end report tests and legacy-vault persistence coverage.

### Changed

- Package version advanced from 1.0.0 to 2.0.0.
- No new runtime dependencies; the existing SQLite/CSV-based architecture is
  preserved.

### Verification

- Baseline before this change: 35 unit, 2 migration, and 12 regression tests
  passed.
- Final verification results and performance measurements are recorded in
  `ACCEPTANCE_REPORT.md` (v2.0.0 addendum).
- `tools/verify_extract.py`: a self-contained verification battery (400 checks)
  covering the six structures, every delimiter and label form, the URL matrix
  (scheme-less, IDN, punycode, IPv4, IPv6, ports, paths, queries, fragments,
  multi-level suffixes, localhost, internal hosts, malformed URLs, userinfo),
  the identifier matrix (plus-addressing, IDN email, trunk prefixes, `00`
  international numbers, national numbers, numeric usernames), password
  boundaries, noise harmonisation, disposition and rejects, the five duplicate
  levels, CRLF/BOM/non-UTF-8/overlong input, the JSON schema, determinism and a
  streaming run at scale. `python3 tools/verify_extract.py`.
- Extraction fixes found by that battery: a URL is never split into a username
  called `https` (a scheme followed by `//` is always a URL, so
  `URL EMAIL PASS` on one line parses as a record); a malformed URL that starts
  with a scheme stays a URL (`INVALID` + `invalid_host`/`invalid_port`) instead
  of being re-read as a username; `url_normalized` keeps the userinfo, because
  dropping it would name a different resource; telephone numbers normalise
  through `(0)` trunk prefixes and the `00` international prefix
  (`+31 (0)6-1234-5678` and `0031 6 1234 5678` both give `+31612345678`);
  `duplicate_of` now actually points at the earlier record id; a comment marker
  inside a password is disclosed (`trailing_comment_suspected`) instead of being
  trimmed away.
