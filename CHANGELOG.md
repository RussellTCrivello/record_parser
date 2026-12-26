# Changelog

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
