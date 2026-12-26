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
  - Values the vault did not retain (`--no-store-secrets`, legacy hash-only
    rows) are never imported: a withheld password becomes a
    `password_not_stored` skip and withheld non-password values are counted as
    `rejected_value_redacted`, so `[REDACTED]` can never become a credential.
    The summary explains how to recover those records.
  - Rows stream into the staging file in batches of 10,000, so peak memory no
    longer grows with the output (measured on a 500,000-record vault: 917 MiB
    instead of 1213 MiB peak, same wall time). Replacing a locked destination
    is retried, a finished artifact is kept rather than destroyed, and staging
    files from interrupted runs are swept by the next successful run.
  - `cargo test --bin datavault organize` covers the type table, value
    normalization, expansion/capping, skip reasons, redaction, batching and
    atomic replacement (16 unit tests, including a round trip over all 56
    types); `tests/regression_e2e.rs` adds eight end-to-end tests (row/skip
    contract, no values on stdout/stderr under every flag, atomic replacement,
    capping, dry run, withheld passwords, unchanged vault, artifact health).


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
