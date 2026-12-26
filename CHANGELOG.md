# Changelog

## [Unreleased]

### Added

- New `datavault organize` command: prepares indexed records as a SQLite
  database for the Frappe `Datavault` app's import (`frappe_import`,
  `import_skipped`, `organize_summary`, index `idx_frappe_import_source`).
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
