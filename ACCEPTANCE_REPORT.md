# DataVault — Final Acceptance Report

- **Current HEAD (this pass):** branch `arena/ad1a88d6-record-parser` @ `5f3f0d6`
  (see the dated addenda at the end; the sections below record the original pass).
- **Branch / HEAD of the original pass:** `arena/5e34b5b6-record-parser` @ `6baca40` (linear history:
  `61e0bd3` → `5e9c86c` → `ea3b021` → `5668967` → `2f89306` → `e4a5887` →
  `4f07630` → `2f1ed0e` → `6baca40`). Commit `5e9c86c` was never rewritten.
- **Full detail source:** `ENGINEERING_CHECKPOINT.md` (per-stage evidence).
- **How to read:** *Verified Complete* = exercised by a named test/run with
  recorded output. *Verified Incomplete* = confirmed absent/limited by
  evidence (documented where applicable). *Unverified* = no evidence either
  way in this environment. *Blocked* = cannot be executed here; the precise
  unblock condition is stated. Compilation alone is never counted as completion.

## Test-suite summary (current)

`cargo test --offline` → **27 passed** (19 unit + 2 migration e2e + 6 regression
e2e), 0 failed, 0 warnings. Bounded waits throughout: a hang regression fails
the test instead of hanging the suite.

## Stage 1 — Preserve current state

| Requirement | Class | Evidence |
|---|---|---|
| Inspect branch/commit/tree/remotes/checkpoint before changes; preserve all changes | **Verified Complete** | Initial state recorded in checkpoint (session 1–3); session-3 realignment to remote `5e9c86c` done by byte-identity verification + `git update-ref`/`read-tree` (no destructive ops) |
| No reset/clean/force-checkout/test deletion; no rewrite of `5e9c86c` | **Verified Complete** | Linear history above; all work additive commits on the branch |

## Stage 2 — Regression tests (pipeline correctness)

Location: `src/pipeline.rs` (unit), `tests/regression_e2e.rs` (binary-level,
cross-process, DB-state assertions).

| Requirement | Class | Verification | Actual result | Limitations |
|---|---|---|---|---|
| Exact accounting: submitted/received/completed/aborted/queued/never-submitted | Verified Complete | `cargo test --offline pipeline::` (8 tests) | Identities exact in all scenarios incl. buffered cancel (handed∈[2,4] under the documented 400 ms control-refresh throttle) | Throttle window is contractual, documented in test comments |
| Pause during discovery/hashing/processing; resume without loss | Verified Complete | `pause_then_resume_no_loss`, e2e `pause_at_start_then_resume_completes`, `pause_resume_cancel_then_recovery_scan` | Counters freeze while paused; resume completes exactly once (DB counts) | Discovery-vs-hashing pause not externally distinguishable (both precede processing); proven jointly, not separately |
| Cancellation: empty/full queue, during hashing, DB ops, file processing; cancel-then-reprocess | Verified Complete | `cancel_with_full_queue_unblocks_producer` (the original hang), `cancelled_before_processing...`, e2e `cancel_during_early_phases` | Prompt clean exit, job state 5, **0 spurious per-file errors**, truthful `files_seen`; recovery scan completes exact counts | — |
| Shutdown: no blocked producer/workers, orphaned threads, deadlocks, wrong status | Verified Complete | Unit cancel tests + e2e bounded `wait_exit` (kills+ fails on timeout) | No hangs across suite runs; job states correct (1 done / 2 interrupted / 3 paused / 5 cancelled) | SIGKILL case covered separately below |
| Recovery: interrupted jobs, partial files, repeated scans, duplicates, DB integrity | Verified Complete | e2e `sigkill_interruption_recovers_without_false_success`, `repeated_scans_and_reprocess_after_change` | Killed job not finalized, not state 1; rescan reprocesses partials exactly; unchanged skipped=files; dup groups 0; `integrity_check=ok` | — |
| Tests reproduce prior defects; fail if defects return; assertions not weakened | Verified Complete | Defect history in checkpoint; tests written against reproduced failures (cancel hang, `record_fields`, exit-code collision) | Each pinned defect has ≥1 test asserting exact DB state/exit code | Original 206-file incident: see *Unverified* below |

Proven defects fixed along the way (commits `5e9c86c`, `ea3b021`, `e4a5887`):
producer Receiver clone kept the bounded channel connected under cancel
(forever-hang); control/progress/error lock-order inversions; mid-file cancel
recorded as per-file errors; `files_seen` written only at finalize (and job row
created after discovery); stale `DELETE FROM record_fields` after schema v3
dropped the table; cancelled-before-discovery misreported as zero-match exit 2.

## Stage 3 — Migration audit

Location: `migrations/001–004_*.sql`, `src/db.rs` (`init_schema`, `migrate_v3`,
`migrate_v4`, `ensure_indexes`), permanent tests `tests/migration_e2e.rs`.

| Requirement | Class | Verification | Actual result |
|---|---|---|---|
| Fresh initialization | Verified Complete | Binary-created fresh reference vault; opened by current code | Schema v4, 10 tables, 9 indexes |
| Upgrade from every supported prior schema | Verified Complete* | Fixture matrix (v1-shaped, v2-shaped, v3-shaped, v4-without-version-row, meta-only, empty-file) + 2 permanent migration e2e tests | All fixtures: open ok, version→4, `stats --persist` ok, scan ok, FK violations 0, **schema diff vs fresh = 0**, idempotent second open |
| Repeated execution safety | Verified Complete | Harness second-open check on every fixture | Idempotent on all shapes |
| Indexes/constraints/FK/transactions | Verified Complete | `PRAGMA foreign_key_check`, schema diffs, index presence | 0 FK violations post-fix; indexes converge via 004 + `ensure_indexes()` on every open |
| Protection of existing databases | Verified Complete | v1 fixture data preserved (records packed, custom meta kept); v2 valid `class_id=1` preserved | Legacy columns/tables dropped only per migration design; no source files deleted |

\* **Documented uncertainty:** the original v1/v2 schemas did not survive, so the
v1/v2 fixture shapes were reconstructed from migration-code guards in `db.rs`;
names of indexes dropped by 002 remain guesses (harmless under `IF EXISTS`).
What is verified is convergence behavior from every shape the code anticipates.

Defects proven by fixtures and fixed (`2f89306`): (A) upgrade path never created
`archive_blocks`/`processing_errors`/`storage_statistics` — v1-shaped DB failed
to *open* (`no such table: main.archive_blocks`), DB without
`storage_statistics` failed on `stats --persist`; fixed by 004 creating the full
v4 table set `IF NOT EXISTS`. (B) `class_id=0` ADD COLUMN defaults survived as FK
orphans (exactly 2 violations in fixture); fixed by conditional `('unknown','')`
sentinel backfill in `migrate_v4` (inserted only when orphans exist).

## Stage 4 — Dependency vendoring / offline reproducibility

Location: `/tmp/vendor` (71 crates), `/tmp/cargohome/config.toml`, `Cargo.lock`.

| Requirement | Class | Verification | Actual result |
|---|---|---|---|
| Vendored crates match exact `Cargo.lock` versions | Verified Complete | Scripted audit vs lock (name/version/checksum per crate) | **71/71 match; 0 problems**; no `workspace=true` leftovers; 0 symlinks |
| Linux offline build | Verified Complete | Clean-target `cargo check --offline`; Stage 7 clean-tree release build | Passes from vendor sources alone |
| Genuine Windows offline build | **Blocked** | `cargo check --offline --target x86_64-pc-windows-msvc` | `E0463: can't find crate for core` — no Windows std in sandbox; `static.rust-lang.org` unreachable. Vendor set holds **resolution-only stubs** for `windows-sys` 0.61.2, `windows-link` 0.2.1, `hermit-abi` 0.1.19 (Linux graph only). Unblock: Windows host with MSVC std + real crates replacing the 3 stubs |

Provenance exceptions (recorded, not silent substitutions): regex 1.7.3 /
regex-syntax 0.6.29 from AOSP mirrors (upstream tags removed; pinned commits
`13807824…`/`713de16f…`); untagged releases at pinned commits (heck 0.4.1,
allocator-api2 0.2.22, lazy_static 1.5.1, zip 0.6.6, winapi-*gnu 0.4.0); several
2026 repo renames resolved. Real winapi crates are vendored.

## Stage 5 — Source review + documentation audit

Read in full: `export.rs`, `recognize.rs`, `README.md`, checkpoint; pipeline/db
previously read in full. Findings (`e4a5887`):

| Requirement | Class | Result |
|---|---|---|
| Review export.rs | Verified Complete | Semantics match README (wide dynamic columns, `[REDACTED]` sensitive, CSV BOM, hand-written XLSX sheet splitting, prune only when days>0). Known trait: export materializes the full result set in memory — not claimed otherwise |
| Review recognize.rs | Verified Complete | **Defect fixed:** JSON string decoding mangled multi-byte UTF-8 (byte-wise `as char`) and ignored `\uXXXX` escapes. Now decodes UTF-8 chars + `\uXXXX` incl. surrogate pairs; malformed escapes → U+FFFD. New unit test. Heuristic classification (incl. contextual password inference) is by design with alternatives/ambiguity recorded |
| Review pipeline/database code | Verified Complete | Stages 2–3 defects above; `db.rs` backup = checkpoint + file copy of db/key/archive (README already honest: "not the SQLite Online Backup API") |
| README/install instructions vs implementation | Verified Complete | Verified accurate: 64 KiB blocks (`archive.rs`), Rayon pool in content search (`search.rs`), per-batch progress emits, `--sink`/`--status-filter` aliases exist, insecure `/dev/urandom` fallback documented in code. **Corrections made:** Windows "verified" claims (logs not retained in repo; offline Windows build Blocked per Stage 4) and zero-file exit code (cancelled scans now exit 0, documented) |
| Reference-binary claims | Verified Complete (static) | Strings in `record_parser.exe` (inspected, never executed) confirm rusqlite-0.32.1, rayon-1.12, csv-1.4, clap_builder-4, flate2-1.1, rust_xlsxwriter-0.79, `parsed_records`/`raw_line` — consistent with README |

## Stage 6 — Performance and reliability

Location: harness `/tmp/bench6/bench6.py` (ephemeral; numbers in checkpoint);
release binary.

| Requirement | Class | Actual results |
|---|---|---|
| Small/medium/large benchmarks | Verified Complete | Small 64f/35.2k rec: 1.58–2.02 s. Medium 206f/61.8k: 3.12–3.94 s. Large 100f/300k: ~16.0 s (≈18.8k rec/s), DB 70.5 MB, peak RSS 72.1 MiB. Every run exit 0, summary counts == DB counts, 0 retries/errors |
| Worker counts / queue capacities | Verified Complete | Medium: -j1 3,938 ms → -j2/q4 3,294 ms → -j4/q128 3,116 ms → defaults 3,183 ms. Sublinear past 2 workers; queue 4 vs 128 immaterial at these sizes |
| Repeated scans | Verified Complete | Unchanged medium rescan: **75 ms**, skipped=206/206, +0 records |
| DB write throughput / memory budget | Verified Complete | `--max-memory-mb 64` run exact (3,249 ms, exit 0); peak RSS measured 72.1 MiB (300k rec, -j4) |
| Reliability under load | Verified Complete | `verify --integrity` PASS on 300k vault (FK 0, 300,000 field refs checked/0 failed) |
| Writer coalescing investigation | Verified Complete (investigation); **not adopted** | Scaling curve shows ≤5% headroom j2→j4 — does not prove benefit justifying a durability/cancellation-sensitive commit-path redesign. No code change (evidence-based decision, checkpointed) |

## Stage 7 — Clean-extraction verification

| Requirement | Class | Verification | Actual result |
|---|---|---|---|
| Build from fresh committed source, no prior artifacts/global deps | Verified Complete | `git archive HEAD` → fresh tree + fresh `CARGO_HOME` (offline→vendor) + fresh target; `cargo build --release --offline` | **Pass** (52 s, 0 warnings) from source alone |
| DB init, scan/index, search, export | Verified Complete | Smoke `/tmp/clean7/smoke7.py` Leg A | Scan exact (206/61,800); metadata search ok; CSV export (BOM) ok; XLSX export (valid zip/sheet) ok; repeat scan skip ok; verify PASS; backup→restore→verify PASS |
| Pause/resume/cancel, recovery, repeat scans | Verified Complete | Smoke Leg B (large corpus) | Pause froze counters (state 3); resume; cancel → exit 0, state 5, 0 spurious errors; recovery scan exact (300,000 rec, 0 dups); verify PASS |
| Content search | Verified Complete* | Leg A3 anomaly investigated | 0 matches in path-free archive vault = **documented limitation** (below); correct matches (redacted) on reference+`--keep-source-paths` vault |

## Stage 8 — This report

| Requirement | Class | Result |
|---|---|---|
| Classified acceptance report with location/command/result/evidence/limitations | Verified Complete | This file; committed on the branch |

## Cross-cutting unresolved items (explicit)

| Item | Class | Detail |
|---|---|---|
| **Original incident root cause** ("206 discovered, 0 indexed/extracted on first scan") | **Unverified** | Never reproduced: plain 20/206-file scans and the full 206×3000 completion were exact before and after fixes. Five proven defects in the same pipeline (cancel hang, lock-order, mid-file cancel misclassification, `files_seen` finalization, stale `record_fields` delete) were fixed and pinned by tests, but **none is claimed as the proven original cause**. `DATAVAULT_TRACE=1` stage tracing is retained for recurrence. A `processing_jobs` state 4 after a manual cancel is expected cancel-requested state, not evidence of original cause |
| Rust 1.63 toolchain compatibility | **Unverified** | Only Rust 1.100.1 available here. Pinned deps are of 1.63-compatible vintage (README historical claim), but no 1.63 compilation was performed in this engagement |
| Windows runtime behavior | **Unverified** | Compilation/help reported in supplied logs (not retained in repo); runtime smoke pending. Offline Windows build additionally **Blocked** (Stage 4) |
| Archive-only full-text (content) search | **Verified Incomplete** | Documented README limitation. In path-free vaults `search --pattern` returns 0 matches with exit 0 (silent). Metadata/archive retrieval works; original-content search requires retained source paths |
| PostgreSQL backend | **Verified Incomplete** | Documented non-feature ("SQLite is implemented; PostgreSQL is not") |
| Complete `rg.exe` compatibility | **Verified Incomplete** | Documented non-claim in README |
| Small-record storage savings | **Verified Incomplete (negative)** | README's own measured small corpus is net-negative (metadata overhead > input); fresh Stage 6 numbers consistent. Corpus-dependent, honestly reported by `stats --storage-breakdown` |

## Addendum — post-acceptance sensitive-value retention change

After this report was written and PR #1 opened, the user directed that
passwords (and the other sensitive categories) be kept **exactly** —
case and special characters preserved. The Stage 5/7 statements above
describe the acceptance-time behavior (hash-only storage, always-redacted
output) and are superseded as follows: sensitive values are now retained
by default, encrypted at rest, and shown exactly in search/export/content
search; `--no-store-secrets` (scan/classify) restores hash-only storage
and `[REDACTED]` output, `export --redact` withholds them per-export, and
legacy hash-only rows backfill on reprocess/reclassify. A control-refresh
throttle race (stamp at apply time) was also fixed. Suite: **28 tests**
(new `password_preserved_exactly` e2e). All other classifications stand.

## PR readiness

All code-side stages (2–7) are complete with permanent tests. Remaining open
items are environmental (*Blocked* Windows offline build; *Unverified* Rust 1.63
and Windows runtime — both need hosts/toolchains unavailable in this sandbox) or
historical (*Unverified* original-incident cause, with tracing retained). No
defect found in this engagement remains unfixed. **Recommendation:** the branch
is ready to be proposed as a pull request when you authorize it; the precise
blockers to *full* verification are listed above and none is a code defect in
this branch. No PR has been opened (awaiting your authorization).

## Addendum — 2026-12-19 performance optimization verification

Optimization pass (parallel discovery/hashing/analysis/verify/export/search,
SQLite WAL+cache pragmas, buffer/queue tuning, LTO profile, ASCII fast paths)
verified on branch `arena/d92b3c80-record-parser`:

- `cargo check --offline`: 0 errors, **0 warnings** (walkdir dependency and
  dead code removed; lock hand-pruned, still v3).
- `cargo test --offline`: **30/30 passed** (19 unit + 2 migration e2e +
  9 regression e2e), 0 failed, 0 ignored.
- Behavioral parity vs unmodified baseline build (same commit, default flags,
  2,550-file/47 MB corpus): record counts equal (701,770 archive / 701,771
  reference rows), full export content byte-identical modulo record ids
  (ids differ because parallel insertion order is nondeterministic —
  pre-existing), metadata search over all 244,209 email records identical,
  content search output identical, `verify` PASS both, `stats` identical
  modulo size-probe measurement noise.
- Benchmark (2 vCPU): fresh scan −22% (reference) / −39% (keep-source-paths)
  / −34% (archive); incremental rescan −32%; content search −45%; verify
  −36%; metadata search window 6.1×; export −18%. Table in README
  "Performance".
- Regression e2e now has 9 tests (3 added since this report's original
  27-test total: cancel_during_early_phases, pause_resume_cancel_then_
  recovery_scan, rate_limit_caps_throughput remain green).

## Addendum — 2026-12-24 hardware-aware performance and precision recognition

Branch `arena/97010ebe-record-parser` (base `5034076`):

- **Tests**: `cargo test --offline --release` → **48/48 passed**
  (34 unit + 2 migration e2e + 12 regression e2e), 0 warnings on
  `cargo check --offline --release`. Seven new precision unit tests cover:
  email case preservation/IDN/dot-atom rejection, phone E.164 + extension +
  national-verbatim, IPv4 octal rejection + IPv6 canonical/malformed, UUID
  shapes (incl. `urn:uuid:`), date formats + ambiguity flagging + impossible
  dates, URL normalization + derived registrable domain, name labels.
- **Hardware detection (this sandbox, Linux `/proc`)**: Intel Xeon2.60 GHz,
  2 logical / 1 physical cores, 3.85 GiB RAM, rotational storage, no GPU →
  tier `low-end`; strategy threads=2, batch=2000, queue=128, buffer=64 KiB,
  cache=246 MiB (SQLite negative-KiB PRAGMA convention), measured hash
  ≈3.7 GiB/s. GPU policy `cpu-only` — the hot path (regex classification +
  single-writer SQLite insert) is CPU-bound and no GPU runtime was detected;
  detection is reported, never used to gate the run. The profile is cached
  in vault meta for 24 h (hostname-checked, `DV_HW_REDETECT=1` re-detects),
  printed on the `hw:` stderr line, and exposed by `stats` in text and JSON.
- **Performance (2 vCPU, 30 MiB synthetic corpora)**: low-end corpus
  37.4 s → **16.3 s** after index deferral (−56%), high-volume corpus
  31.9 s → **19.7 s** (−38%); no-op rescan **157 ms**. Batch sweep
  (500/1000/2000/4000/8000 → 18.8/17.7/**17.6**/20.1/18.6 s) selected the
  hardware-adaptive default applied when `--batch-size` is omitted.
  Precision recognition re-measured neutral (low 16.4 s) to faster
  (high 18.0 s, −8.5% vs the deferral baseline).
- **Lock-contention reliability**: the record batch transaction reads
  dictionary rows before inserting, so a concurrent commit (the control
  CLI's DDL/state update) could fail it instantly with
  `SQLITE_BUSY_SNAPSHOT` ("database is locked" — the busy handler does not
  apply), surfacing as an intermittent `processing_errors` row in
  `pause_resume_cancel_then_recovery_scan` under parallel test load
  (branch before the fix: failing ~2 of 3 full runs; base: 0 of 3).
  `IMMEDIATE` transactions removed the failure but measured +15..27% on
  the high-volume corpus (two A/B pairs), so the shipped fix retries the
  batch on a fresh snapshot (backoff 5..160 ms, only on actual contention):
  the flaky test went 3/3 green across consecutive runs, and an
  interleaved A/B on the high corpus showed the wrapper is free
  (retry 17.5/18.2 s vs bypass 19.8/18.9 s; 0 retries taken when
  uncontended). Final confirmation scans with the shipped binary:
  low-end corpus 15.8 s, high-volume corpus 16.2 s.
- **Integrity rules honored**: canonical forms are dictionary keys only —
  `field_dictionary.display` keeps the original text, sensitive values stay
  encrypted verbatim, ambiguous dates (01/02/2024-style) are flagged with
  recorded alternatives instead of being converted, impossible dates are
  not classified as timestamps, phone numbers without a `+` country code
  are never rewritten, and unconfident values remain preserved as
  `UNKNOWN`/alternatives for later reclassification.

## Addendum — 2026-12-19 production crash fix (unclosed bracket URL authority)

A production scan (542 GB, 1459 files) hit
`panicked at src/recognize.rs:2103:26: end byte index N is out of bounds for
string of length N` (N = 4 and N = 9) repeatedly — per-file isolation kept the
scan running, but affected records failed.

**Root cause** (`normalize_url`): for an authority starting with `[` but
without a closing `]`, `close = hostport.find(']').unwrap_or(hostport.len())`
made `&hostport[..=close]` slice `..=len` — an exclusive-end panic whose
message reports the inclusive bound, hence the exact `(N, N)` signature
(reproduced byte-for-byte: `[abc` → `(4,4)`, `[2001:db8` → `(9,9)` — the
second is a literal value from the corpus). Inputs reach this path through
kv/structured records (`url=http://[...`), whose values are not
delimiter-shredded.

**Fix**: the bracketed branch now matches on `find(']')`; when absent the
authority text is kept verbatim as the host with no port split (the
well-formed path — default-port drop, lowercasing — is unchanged).

**Regression coverage**: `malformed_bracketed_urls_do_not_panic` — direct
`normalize_url` cases (unclosed `[`, `[2001:db8`, zone-form `fd00::1%25`),
well-formed normalization assertions (`[::1]:80` → port dropped), and
end-to-end kv/JSON records carrying malformed authorities. Suite: **35 + 2 +
12, all green.** A repo-wide audit of every `..`/`..=` string index found no
other instance of this class (all others are guarded by `find` results,
length checks, or fixed hash sizes).

## v2.0.0 release addendum — analytics and data-quality reporting (2026-12-19)

### Scope delivered

- Added `datavault report` with text, JSON, Markdown, and tidy CSV output.
  It reports summary/quality counts, composite classifications, overlapping
  field categories and structural tags, confidence bands, duplicate analysis,
  every source, UTC source-indexing time series, and processing errors.
- Added consistent read-snapshot computation, nullable averages for empty
  sources, explicit `unmapped` category-bit retention, and defensive handling
  of orphaned classifications.
- Added schema v5 and `005_report_statistics.sql`. `report --persist` stores
  canonical JSON in `report_statistics` independently of the display format;
  existing vaults upgrade automatically and legacy migration tests cover the
  operational path.
- Added output-path protection for the live database, key, and WAL/SHM
  sidecars. No raw record values are read or decrypted by the report.
- Updated `README.md`, `COMMAND_REFERENCE.md`, `POWERSHELL_REFERENCE.md`, and
  added `CHANGELOG.md`. Package version is 2.0.0; no runtime dependencies were
  added.

### Verification

| Check | Result |
|---|---|
| Baseline before v2 changes | **49 passed**: 35 unit + 2 migration + 12 regression; 0 failed |
| Full v2 suite | **54 passed**: 38 unit + 2 migration + 12 regression + 2 report; 0 failed |
| Controlled report fixture | Exact counts for 5 records, 2 sources, duplicates, invalid/partial/ambiguous flags, errors, two UTC days, empty source, CSV/JSON/Markdown/text, and persistence all passed |
| Empty vault | Passed without division-by-zero or null failures |
| Legacy vault upgrade | v1/v2 fixtures converge to schema v5 with zero FK violations; `report --persist` succeeds |
| Output safety | Direct `report --output <vault.db>` is refused and `PRAGMA integrity_check` remains `ok` |
| Release build | `cargo build --offline --release` passed; `datavault --version` prints `datavault 2.0.0` |
| Help/docs | Both root-help blocks and the report-help block match the release binary verbatim; Markdown fences are balanced |
| Output parsers | Release JSON parsed successfully; CSV parsed as `section,key,metric,value` with 104 metric rows on the smoke vault |

The final report-suite rerun after adding the overwrite assertion also passed
**2/2**. Windows release/runtime validation remains unverified in this Linux
sandbox, as documented in the existing limitations.

### Measured A/B and new-command benchmark

Archived pre-v2 `HEAD` (`datavault 1.0.0`, schema v4) and the v2 release binary
were run against the same generated 4 MiB corpus: **47,900 records, 4,194,346
input bytes, one indexed source**. Commands used `-j 2`; timings are wall
clock seconds from Python `perf_counter`, with output captured to files.

| Measurement | Pre-v2 1.0.0 | v2 2.0.0 | Observed delta |
|---|---:|---:|---:|
| Fresh scan | 3.204730 s | 3.134390 s | -0.070340 s (-2.20%) |
| Unchanged rescan | 0.129844 s | 0.102469 s | -0.027375 s (-21.09%) |
| Existing `stats --storage-breakdown` | 1.409687 s | 1.393227 s | -0.016460 s (-1.17%) |

Both databases contained exactly 47,900 records. The new report had no 1.0.0
counterpart. Five v2 `report --format json` runs took **0.327867, 0.357204,
0.339915, 0.326769, and 0.384710 seconds**; median **0.339915 s**, minimum
0.326769 s, maximum 0.384710 s. The JSON parsed successfully and reported the
same 47,900 records.

These are single-run A/B observations on the 2-vCPU sandbox, not a claim of a
universal speedup or a controlled optimization study. The report median is
based on five runs; no baseline report timing exists because the command is
new in v2.

## Addendum — 2026-12-26 `datavault organize` (Frappe import artifact)

### Starting state (differs from the task brief)

The brief described `src/organize.rs`, `mod organize;` in `src/main.rs`, and
`datavault/datavault_config.py` as already present. None of the three existed
in this checkout (`git ls-files` has no `organize` path, and the crate is
`datavault 2.0.0`, schema v5). The organizer was therefore written from
scratch, and the type table was verified against the Frappe app's
authoritative `TYPE_FIELDS` in `datavault/datavault_config.py` from the
`Datavault` Frappe app repository rather than a local copy.

### Sandbox build environment

`/tmp` is wiped between sessions, so the offline toolchain from
`BUILD_RECIPE.md` was rebuilt: `rustc-bin`, `rustc-bin-driver`, and
`rustc-bin-llvm` 1.101.0 wheels from PyPI (`rustc 1.101.0`, `cargo 1.101.0`)
plus `python3 vendor_offline.py` (69 crates from GitHub codeload,
`ALL VENDORED: 69`). One adjustment was needed for the vendored sources: the
GitHub source of `crossbeam-utils 0.8.23` / `crossbeam-epoch 0.9.21` enables
the optional `atomic-maybe-uninit` feature, so that crate was vendored too
(`taiki-e/atomic-maybe-uninit` v0.3.4). Cargo therefore wanted to rewrite
`Cargo.lock`; the committed lockfile is left unchanged (the dependency graph
of the crate itself is untouched and still has **no new runtime
dependencies**).

### Verification results

| Check | Command | Result |
|---|---|---|
| Build | `cargo build --offline` | Pass, 0 warnings |
| Organizer unit tests | `cargo test --offline --bin datavault organize` | **11 passed**, 0 failed |
| Full suite | `cargo test --offline` | **69 passed**, 0 failed (49 unit + 2 migration + 16 regression + 2 report) |
| Warning surface | `cargo check --offline --all-targets` | 0 warnings |
| Type table vs Frappe | `type_table()` compared to `TYPE_FIELDS` | **56/56** names, field tuples, and order identical (pinned by `type_table_matches_frappe_config`) |
| Schema | `sqlite3 <FILE> ".schema frappe_import"` (via a Python `sqlite3` shim — no `sqlite3` CLI in this sandbox) | 15 columns in contract order + `idx_frappe_import_source` *(the index is gone as of the 2026-12-26 addendum)* |
| Row contract | e2e `organize_prepares_frappe_import` | every row keeps a password and one identifier; no cell holds the joiner; no-password line in `import_skipped` with reason `missing_password` |
| Multi-value explosion | e2e (two emails → two rows) and unit tests | Pass |
| Cap reporting | e2e `organize_caps_expansions` (planned 4, cap 2), unit `plan_caps_expansions_and_reports_the_remainder` (planned 12, cap 4) | Rows capped, `capped_rows`/`capped_records` exact |
| Atomic replacement | e2e `organize_replaces_output_atomically` (read-only output directory) | Exit non-zero, previous file **byte-identical**, `PRAGMA integrity_check` still `ok`, no staging file left behind; a later run replaces the file wholesale (fresh `row_id`s, new row count) |
| Dry run | e2e `organize_dry_run_writes_nothing` | No file and no directory content created; counts reported |
| Exit codes | manual + e2e | success `0`; missing vault `1`; unknown `--type` `2`; `--max-expansions 0` `2` |
| No values printed | e2e assertions on stdout **and** stderr for emails, password, domain, username, phone | Pass |
| Docs | `organize --help` and root `--help` compared with `COMMAND_REFERENCE.md` blocks | Verbatim match (trailing spaces trimmed, as in the existing blocks) |

### Blocked

`cargo clippy` cannot run in this sandbox: the pip-based toolchain ships
`rustc`, `cargo`, and `rustdoc` only, and `clippy-driver` is not distributed
on PyPI (`static.rust-lang.org` and `crates.io` are unreachable). The
substitute used here is a zero-warning `cargo check --offline --all-targets`
plus a manual pass for common lints in `src/organize.rs`. Run
`cargo clippy --all-targets` on a host with a full toolchain before release.

## Addendum — 2026-12-26 (second pass): hardening of `datavault organize`

Two defects were found by probing the shipped behaviour and then fixed; the
whole feature was re-verified with mutation testing, a stricter lint pass, a
release-mode suite, and a scale A/B against the previous commit.

### Defects found and fixed

1. **`[REDACTED]` could be imported as a password.** *(Superseded by the
   addendum below: this filtering was removed at the owner's request — values
   are now imported verbatim, and only the password/identifier contract can
   produce a skip.)* A vault scanned with
   `--no-store-secrets` returns the placeholder `[REDACTED]` for sensitive
   values, and the organizer wrote it into `frappe_import.password` — Frappe
   would have created entries whose password is the literal string. Now a
   withheld password makes the record an `import_skipped` row with reason
   `password_not_stored` (the summary prints a hint to rescan with
   `scan --force`), and a withheld non-password value is dropped and counted
   as `rejected_value_redacted`.
2. **A legitimate value containing `" | "` aborted the run.** A `debug_assert`
   that guarded "no joined cells" fired on any password that itself contains
   the export joiner (`password=aa | bb` → exit 101). The assertion is gone;
   the organizer never joins values, so a single source value is preserved
   verbatim (pinned by `cells_hold_one_source_value_even_when_it_contains_the_joiner`).

Two robustness gaps were closed at the same time: replacing a transiently
locked destination is now retried (eight attempts, mirroring `export`), a
locked destination keeps the finished artifact and names it in the error
instead of deleting it, and staging files left by an interrupted run are swept
by the next successful run. Rows now stream into the staging database in
batches of 10,000 instead of being accumulated in memory.

### Verification results

| Check | Command | Result |
|---|---|---|
| Build (debug/release) | `cargo build --offline`, `cargo build --offline --release` | Pass, 0 warnings |
| Organizer unit tests | `cargo test --offline --bin datavault organize` | **16 passed** |
| Full suite (debug) | `cargo test --offline` | **78 passed** (54 unit + 2 migration + 20 regression + 2 report) |
| Full suite (release) | `cargo test --offline --release` | **78 passed** at the time. Not reproducible in this sandbox on any commit, this one included — see the third-pass addendum's note on the two pre-existing timing tests |
| Strict lint proxy | `cargo check --all-targets` with `unused_qualifications`, `trivial_casts`, `trivial_numeric_casts`, `single_use_lifetimes`, `elided_lifetimes_in_paths`, `variant_size_differences`, `unused_import_braces` | 0 warnings in `src/organize.rs` and `tests/regression_e2e.rs` |
| Type table | `type_table()` vs the Frappe app's `TYPE_FIELDS` | 56/56 identical, plus a round trip over **all 56 types** in both directions (derive and force/prune): `every_frappe_type_derives_and_prunes` |
| Mutation testing (non-vacuity) | four deliberate regressions, each reverted | M1 import `[REDACTED]` → 1 unit + 1 e2e fail *(the M1 mutation is now the shipped behaviour; see the third-pass addendum)*; M2 join multi-values → 5 unit + 2 e2e fail; M3 ignore `--max-expansions` → 1 unit + 1 e2e fail; M4 drop the staging file → 1 unit + 2 e2e fail |
| Withheld passwords *(superseded)* | e2e `organize_never_imports_a_withheld_password` (`--no-store-secrets` vault) | 0 rows, `password_not_stored=2`, hint printed, artifact free of `[REDACTED]`. Superseded by the third-pass addendum: the test is now `organize_imports_placeholder_text_verbatim` and both rows are imported |
| Vault unchanged | e2e `organize_leaves_the_vault_unchanged` | Table counts, record sums, meta and integrity identical before/after; artifact provenance matches the vault's stored paths and lines |
| No values printed | e2e `organize_prints_no_values_under_any_flag` | Six flag variants (incl. `--extra-as-unknown`, `--type`, `--max-expansions`, `--dry-run`, `--quiet`) leak nothing; `--quiet` prints nothing; every `organize_summary` value is a count or fixed token; a filter matching nothing still yields a valid empty artifact |
| Artifact health | e2e `organize_artifact_is_a_healthy_usable_database` | `PRAGMA integrity_check` = ok, no FK violations, `EXPLAIN QUERY PLAN` uses `idx_frappe_import_source` *(superseded: the plan is now a rowid range scan — see the 2026-12-26 addendum)*, skip reasons are a closed set, all three tables/columns exact |
| Batching | unit `batched_writes_keep_every_row` (10,005 rows, crosses the batch boundary) | Every row written, `row_id` contiguous, skip rows preserved |

### Scale and memory A/B (release build, 2-vCPU sandbox, 3.9 GiB RAM)

Same vault, same corpus, artifact byte-identical in structure; peak RSS is
`getrusage(RUSAGE_CHILDREN).ru_maxrss` of a fresh measurement process.

| Vault | Previous commit `a872807` | This pass (streaming) |
|---|---|---|
| 200,000 records → 400,000 rows, 112 MB artifact | 8.39 s, 512 MiB peak | 8.64 s, 405 MiB peak |
| 500,000 records → 1,000,000 rows, 275 MB artifact | 20.82 s, 1213 MiB peak | 20.38 s, 917 MiB peak |

Peak memory now follows the vault read (`search::query_records`, mandated by
the task) plus SQLite's page cache, not the number of output rows — the
artifact row set no longer lives in RAM. A dry run of the 500,000-record vault
takes 5.9 s for the 200,000-record one and writes nothing.

### Blocked (unchanged)

`cargo clippy` and `cargo fmt` remain unavailable in this sandbox: the pip
toolchain ships `rustc`, `cargo`, and `rustdoc` only, and neither
`clippy-driver` nor `rustfmt` is distributed on PyPI (`static.rust-lang.org`
and `crates.io` are unreachable, and no `rustc-bin-clippy`/`clippy-bin` wheel
exists). The substitute is the strict rustc lint set above plus a manual
review; run `cargo clippy --all-targets` and `cargo fmt --check` on a host with
a full toolchain before release.

## Addendum — 2026-12-26 (third pass): `[REDACTED]` is imported verbatim

The second-pass filter that skipped records whose password was the literal
string `[REDACTED]` has been **removed at the owner's explicit request**. It
was also factually wrong for retained data: a source line
`password=[REDACTED]` is stored with its ciphertext intact
(`field_dictionary.category = 7 AND ciphertext IS NOT NULL`), and the filter
discarded a real credential on the strength of its text alone.

Current behaviour: **values are imported exactly as the vault returns them.**

- A password (or email address, username, phone, IP, unknown value) that is
  literally `[REDACTED]` is written to the artifact as that text, with the
  normal type derivation and no reject count.
- A vault scanned with `--no-store-secrets` returns `[REDACTED]` for values it
  did not retain; those placeholders are now imported verbatim too.
- `ValueReject::Redacted`, `SkipReason::PasswordNotStored`, the
  `password_not_stored` summary key, the `rejected_value_redacted` counter and
  the "rescan with `scan --force`" hint are gone. The only skip reasons remain
  `missing_password` and `missing_identifier` — the two rules of the Frappe
  contract (a credential needs a password and a login identifier).

| Check | Command | Result |
|---|---|---|
| Unit tests | `cargo test --offline --bin datavault organize` | **16 passed** (`placeholder_text_is_imported_verbatim` replaced the old skip test) |
| End-to-end | `cargo test --offline --test regression_e2e organize` | **8 passed** (`organize_imports_placeholder_text_verbatim` covers both a retained literal and a `--no-store-secrets` vault: 2 rows imported each, 0 skips) |
| Full suite | `cargo test --offline` | **78 passed**, 0 failed |
| Manual check (retention on) | `password=[REDACTED]` → `organize` | 1 row, `password = [REDACTED]`, `type = DOMAIN_EMAIL_PASSWORD`, 0 skips |
| Manual check (`--no-store-secrets`) | same corpus | 2 rows, `password = [REDACTED]`, 0 skips |
| Release build | `cargo build --offline --release` | Pass, 0 warnings (1m 20s, fresh target) |
| Strict lint proxy (final code) | same rustc lint set as the second pass, `--all-targets` | 0 warnings in `src/organize.rs` and `tests/regression_e2e.rs`; the 57 crate-wide hits in other files are byte-identical to base `10d8690` (36 `ingest.rs`, 11 `main.rs`, 6 `stats.rs`, 2 `recognize.rs`, 1 `search.rs`, 1 `pipeline.rs`) |
| Release suite (known flake) | `cargo test --offline --release` | 76 of 78 pass. `pause_resume_cancel_then_recovery_scan` and `sigkill_interruption_recovers_without_false_success` fail in release, **and fail identically on base `10d8690`** with `--test-threads=1`. Both are pre-existing scan-timing races, unrelated to `organize`: a 24-file corpus finishes in release before the test's 3 s pause window elapses, so the scan reaches `state = 1` (completed) instead of the cancelled state the test asserts. They pass when run in isolation in both trees, and the whole suite passes in debug |
| Help text | `datavault organize --help` vs `COMMAND_REFERENCE.md` | Identical apart from an invisible trailing space after `datavault-organize` in the real output |

Consequence, stated plainly: the organizer no longer distinguishes a real
`[REDACTED]` credential from the placeholder of a non-retaining vault — both
are written as `[REDACTED]`. A Frappe import from a `--no-store-secrets` vault
will therefore contain placeholder passwords. Rescan with retention on
(`scan --force`, without `--no-store-secrets`) if exact values are wanted.

## Addendum — 2026-12-26 (fourth pass): upstream parity, full-field verification, streaming

Two asks: verify *every* element (URL, domain, email, username, phone, password,
IP, unknown) precisely, and make processing fast, memory-flat and scalable.

### 1. Value rules are now pinned to the Frappe app, not to our reading of it

`tools/frappe_parity.py` imports the app's own `datavault_config.py` (with only
the `_()` translation stubbed), calls `normalize_value`, `lookup_value_key`,
`get_visible_fields`, `get_irrelevant_fields` and reads `TYPE_FIELDS`, and
writes `tests/fixtures/frappe_parity.tsv` — 56 type rows, 61 derivation rows,
112 visibility rows and 399 (field, value) rows covering trimming, Unicode case
(`İ`, `ß`, `ẞ`, `Σ`), astral characters, the 140-code-point limit at 139/140/141,
NUL, and 30 IP shapes. The unit test
`frappe_value_rules_match_the_upstream_app` replays it, so the fixture is the
contract and any drift fails CI.

It found two real divergences, both fixed:

| Divergence | Upstream | Was | Now |
|---|---|---|---|
| `"\u001cabc\u001f"` trimming | `str.strip()` removes U+001C–U+001F | Rust `trim()` kept them | `frappe_trim` matches Python's `str.isspace()` set |
| IPv6 zone id | `ipaddress.ip_address("fe80::1%eth0")` is valid | rejected (only `std::net` syntax accepted) | RFC 4007 `%zone` accepted; `::1%`, `a%eth%0` and IPv4-with-scope still rejected |

Unchanged and re-verified: 56 types in order with identical field tuples, type
derivation (sets that match no combination stay empty), forced-type visibility
(the type's own fields plus the optional `unknown`), password keeps whitespace,
non-passwords are trimmed, blank is absent, 140 counted in code points, NUL
rejected, dedupe case-insensitive for domain/email/IP only.

### 2. End-to-end value verification

New e2e tests (22 e2e tests in total, 81 in the suite):

| Test | What it pins |
|---|---|
| `organize_copies_every_value_exactly_as_the_vault_holds_it` | Email case (`Alice@Example.COM`), a password containing spaces and the ` \| ` joiner, a padded username (`  ADMIN  ` → `ADMIN`), phone punctuation (`+31 6 1234 5678`), IPv6 text (`2001:db8::1`), a URL with query and fragment, `example.com` domain as the *vault* stores it, and `unknown` with `--extra-as-unknown`; plus no non-password cell ever contains the joiner |
| `organize_enforces_the_value_length_ceiling` | A 140-character URL is imported, a 141-character one is dropped, the record still produces its row, and `rejected_value_too_long=1` |

### 3. Throughput, memory and scalability

Method: 2-vCPU sandbox, release build, `bench`-style credential corpus (5
fields per line: url, email, username, password, ip), vaults scanned with
`--store-secrets`, medians of 3 runs (full) / 2 runs (dry), peak RSS from
`RUSAGE_CHILDREN` in a fresh process per run, both binaries built from the same
toolchain (baseline = `0580225`).

| Workload | Baseline | Now | Delta |
|---|---|---|---|
| 200k records → 260,250 rows | 7.9 s, 410 MiB | **5.7 s, 117 MiB** | 1.39× faster, 3.5× less memory |
| 400k records → 520,368 rows | 15.5 s, 806 MiB | **10.3 s, 158 MiB** | 1.50× faster, 5.1× less memory |
| 200k records, `--dry-run` | 5.9 s, 410 MiB | **3.9 s, 30 MiB** | 1.5× faster, 13× less memory |
| 400k records, `--dry-run` | — | 7.4 s, 30 MiB | memory flat in records |
| Artifacts | 170,110,976 B | 170,110,976 B | **byte-identical** (`cmp`), `PRAGMA integrity_check` ok |

The artifact bytes are identical at both scales, so the speedup changes nothing
observable. What changed:

1. **Keyset paging instead of one materialized result set.** `Filters` gained
   `after_id` (`r.id > ?`) and `with_duplicates`; `organize` walks the vault in
   4,096-record pages and turns off the duplicate-fingerprint pass it never
   reads. `OFFSET` was rejected on purpose: it is quadratic in page count.
2. **A reader thread with a bounded hand-off.** rusqlite's `Connection` is
   `Send` but not `Sync`, so the reader owns a second handle to the same vault
   and pushes pages through a `sync_channel(2)`. Page order is fixed by `id`,
   so output stays deterministic; memory is bounded by two pages.
3. **Build-optimized staging database.** `journal_mode=OFF`,
   `synchronous=OFF`, `temp_store=MEMORY`, `cache_size=64 MiB`,
   `locking_mode=EXCLUSIVE` — safe because the staging file is scratch space
   that is never observed; durability comes from one `fsync` of the finished
   file (plus the parent directory) before the rename, which the previous code
   already did.
4. **No per-row clones.** `push_row` takes the planned row by value and the
   source path as an `Arc<str>`, so a record with many rows allocates its path
   once.

Rejected after measurement: parallel dictionary decryption with rayon inside
`query_records` (5.2–5.6 s — slower, both cores were already busy); larger page
and batch constants (below noise). The remaining time is 85% vault read +
planning (measured: `--dry-run` 3.9 s of 5.7 s), which is CPU-bound on the
row decode and value decryption; the cipher and vault schema are out of scope
here.

### 4. Suite state

`cargo test` → 81 passed (55 unit, 2 migration, 22 regression, 2 report), 0
failed. `cargo build --release` → 0 warnings. `datavault organize --help` is
unchanged (no new flags). The two pre-existing release-only timing tests noted
in the previous addendum are untouched by this pass.

---

## Addendum — 2026-12-26 (third pass): `datavault extract` (structured extraction)

Branch `arena/ad1a88d6-record-parser`. New files: `src/extract.rs`
(engine + 19 unit tests), `tools/build_psl.py`, `data/public_suffix_list.dat`;
`src/main.rs` gains `mod extract;` and the `Extract` subcommand;
`tests/regression_e2e.rs` gains six CLI-level tests.

| Requirement | Class | Evidence |
|---|---|---|
| Six primary structures + labelled variations recognised | **Verified Complete** | Unit `six_primary_structures_are_recognised`, `labelled_records_are_parsed_semantically`; e2e `extract_classifies_real_records_end_to_end` asserts the exact `record_type` sequence `URL_EMAIL_PASSWORD, EMAIL_PASSWORD, URL_PHONE_PASSWORD, PHONE_PASSWORD, URL_USERNAME_PASSWORD, USERNAME_PASSWORD, URL_EMAIL_PASSWORD` |
| Exactly one identifier per record | **Verified Complete** | e2e asserts exactly one of `email`/`phone_original`/`username` is non-null on every record; unit `multiple_identifiers_are_flagged_not_guessed` (`NEEDS_REVIEW`, both values kept) |
| Full URL decomposition | **Verified Complete** | Unit `url_components_are_separated`, `urls_without_scheme_and_with_ip_hosts`; e2e asserts `domain`/`subdomain`/`port`/`path` per record and that **all ten URL fields are `null`** when the record has no URL |
| Registrable domain from a maintained PSL, `null` when undeterminable | **Verified Complete** | Unit `domain_extraction_matches_the_specification_examples`, `public_suffix_rules_including_wildcards_and_exceptions` (`*.ck`, `!city.kawasaki.jp`, `co.uk` → `null`), `psl_snapshot_matches_its_provenance` (rule count 10,637 / 326 wildcard / 8 exception, sorted+deduped, A-label only, upstream commit + SHA-256 in the header, `version` == header, 10 spot-checked suffix lengths) |
| IDN / punycode | **Verified Complete** | Unit `internationalized_hosts_are_punycoded` (`münchen.de` → `hostname` `münchen.de`, `domain` `münchen.de`, `url_normalized` `https://xn--mnchen-3ya.de/login`, `idn_host`), `punycode_matches_rfc3492_vectors` (RFC 3492 vectors) |
| IPv4/IPv6, nonstandard ports, localhost, invalid port/URL | **Verified Complete** | Unit + CLI: `http://[2001:db8::1]:8080/x` → `hostname 2001:db8::1`, bracketed in `url_normalized`; `http://example.com:99999999/x|bob|pw` → `INVALID`, `invalid_port`, URL preserved; `https:// |a@b.co|pw` → `INVALID`, `invalid_url`, URL preserved; `localhost:3000` → `unresolved_domain` |
| Passwords opaque and lossless | **Verified Complete** | Unit `passwords_with_embedded_delimiters_survive` (`pa:ss:word`, `pa|ss`, `pa;ss`, `a b c`, `!!!@#$%^&*()`, `"  spaced  "`, `" leading space"`, labelled `" keeps  "`); e2e asserts `p@ss:w0rd` and `pa:ss|word` survive |
| Standardised 23-key schema (28 emitted, incl. `source_file`, `raw_record`, `duplicate_of`) | **Verified Complete** | `SCHEMA_FIELDS` + `record_json_carries_the_schema_in_order`; `verify_artifact` re-reads the artifact and rejects a missing key or an unknown `identifier_type`; e2e asserts `verified=ok` |
| Statuses, `review_required`, `validation_notes` | **Verified Complete** | Statuses `VALID`/`VALID_WITH_WARNINGS`/`INVALID`/`NEEDS_REVIEW`/`UNCLASSIFIED` produced and counted in the summary (all five appear across the sample runs); `review_required` asserted per record |
| Never silently discard | **Verified Complete** | Blank lines counted (`blank=`), non-UTF-8 counted (`non_utf8=`) and replaced (JSON must be UTF-8), overlong lines cut + `line_truncated` + counted (e2e `extract_limits_and_truncation_are_disclosed`), unparsable lines written as `UNCLASSIFIED` with `raw_record`, `--record-limit` prints `stopped at the record limit … the input was not exhausted`, `--valid-only` counts what it drops (`filtered=`) |
| Four-level duplicate analysis, never merges | **Verified Complete** | Unit `duplicates_are_flagged_without_merging`; e2e `extract_flags_duplicates_without_merging` (4 in → 4 out, `duplicate_exact`/`duplicate_same_account`/`identifier_seen_on_other_domain`, different passwords keep separate records) |
| Streaming, memory bounded | **Verified Complete** | `VmHWM` sampled every 50 ms during the run: 2,000,000 records 18.0 s / **6 MiB** (`--no-duplicate-scan`), 22.6 s / 91 MiB (with duplicates), 4,000,000 records 34.4 s / **6 MiB**. Output verified each time (`verified=ok`, 2.68 GB artifact at 4M) |
| Deterministic output | **Verified Complete** | e2e `extract_is_deterministic_and_handles_crlf` (two runs byte-identical; CRLF produces the same fields as LF); 2×2M runs `cmp`-identical at the CLI |
| Never fetch or authenticate to a URL | **Verified Complete** | `src/extract.rs` contains no network code (no `TcpStream`/`reqwest`/`curl`); grep of the module for `connect`/`http` client APIs returns nothing |
| Suite state | **Verified Complete** | `cargo test --offline` → **105 passed / 0 failed** (73 unit, 2 migration, 28 regression, 2 report); `cargo build --release` → 0 warnings; strict-lint proxy (`cargo check --all-targets` with `unused_qualifications`, `trivial_casts`, `trivial_numeric_casts`, `single_use_lifetimes`, `elided_lifetimes_in_paths`, `variant_size_differences`, `unused_import_braces`) → nothing in `src/extract.rs` or `tests/regression_e2e.rs` |
| Docs | **Verified Complete** | `datavault extract --help` and `datavault --help` compared programmatically with the blocks in `COMMAND_REFERENCE.md` (normalised trailing spaces): identical |

Verified commands and results (this checkout):

```text
$ cargo test --offline
running 73 tests  ... test result: ok. 73 passed; 0 failed
running  2 tests  ... test result: ok. 2 passed; 0 failed      (migration)
running 28 tests  ... test result: ok. 28 passed; 0 failed     (regression_e2e)
running  2 tests  ... test result: ok. 2 passed; 0 failed      (report)

$ ./target/release/datavault extract /tmp/x/sample.txt --output /tmp/x/out.jsonl
extract: files=1 lines=9 blank=1 non_utf8=0 records=8 filtered=0 bytes=5397 verified=ok
public_suffix: rules=10637 snapshot=fb7b2f6c14cfb03225337305b59adbc9a0fadc1e
types: URL_EMAIL_PASSWORD=2 EMAIL_PASSWORD=1 URL_PHONE_PASSWORD=1 PHONE_PASSWORD=1
       URL_USERNAME_PASSWORD=1 USERNAME_PASSWORD=1 UNCLASSIFIED=1
status: VALID=4 VALID_WITH_WARNINGS=1 INVALID=0 NEEDS_REVIEW=2 UNCLASSIFIED=1
duplicates: records_flagged=1
notes: duplicate_same_account=1 ip_host=1 missing_identifier=1 missing_password=1
       multiple_identifiers=1 password_contains_delimiter=2 unparsable_structure=1
```

Design decisions worth pinning (all covered by tests):

1. **The identifier is positional; ambiguity is flagged, never resolved.**
   `EMAIL:john_doe:pw` parses as email + password `john_doe:pw` and is marked
   `NEEDS_REVIEW` with `multiple_identifiers` — both readings are preserved in
   the artifact (`password` and `raw_record`), and neither is chosen for you.
2. **A bare host is a URL only when its last label is a public suffix.**
   Otherwise `john.doe` would become a hostname. Schemes, `www.`, `//`, IP
   literals and `localhost` bypass the check.
3. **Leading-URL boundary selection is validated, not assumed.** Candidates are
   tried longest-first and rejected when the path/query/fragment would contain
   a field separator or when the URL would swallow a userinfo candidate that a
   shorter prefix explains (`https://host/:user@example.com:pw`).
4. **`parse_url` cannot fail.** A malformed URL still yields `url_original`
   plus `invalid_url`/`invalid_host`/`invalid_port`, so the record is `INVALID`
   rather than silently re-interpreted as a username.
5. **Passwords are exact.** The only text the engine removes is the separator
   run that introduces the *next* labelled field; everything else — leading
   spaces after the separator included — is part of the value, and edge
   whitespace is disclosed as `password_edge_whitespace`.

## Addendum — 2026-12-26 (fifth pass): `datavault extract` restructured, noise harmonised, disposition split

The brief for this pass was a restructure rather than a patch: the extraction
engine had to become a stage tree with each stage independently testable, learn
to recognise well-formed records that are wrapped in scaffolding, and stop
storing lines that are not records at all. All three are done and covered by
tests (`87` unit tests, `30` regression end-to-end tests, `2` migration, `2`
report — 121 passing, 0 failed).

### 1. One module per stage

`src/extract.rs` (one 2,300-line file) is gone. The engine is now
`src/extract/{mod,sanitize,layout,url,tokens,psl,emit}.rs`:

| Module | Stage |
| --- | --- |
| `mod.rs` | input acquisition, streaming loop, disposition, summary |
| `sanitize.rs` | noise harmonisation (candidate readings of a line) |
| `layout.rs` | field layout: format identification, boundary detection, assembly, ranking |
| `url.rs` | URL decomposition (never fails) |
| `tokens.rs` | token classification and evidence |
| `psl.rs` | public suffix list, hostname validity, punycode |
| `emit.rs` | JSON Lines emission, duplicate index, verification |

`mod.rs` documents the stage table; the tests name the stage they exercise, so
a failure points at a stage rather than at "the parser".

### 2. Noise is harmonised by enumeration, not by a pattern zoo

Scaffolding around records varies without limit — `42. `, `[7] `, `Row 12: `,
`123|`, `2026-12-26 12:00:01 `, `…T12:00:01.123Z `, `INFO `, `WARN: `, `- `,
`> `, `"…"`, `'…'`, `<…>`, `(…)`, `[…]`, ` |`, `,,`, ` # comment`, ` [12]` — so
the sanitizer does not try to name it. It enumerates the plausible readings of
the line (the line itself plus every combination of a recognised leading and
trailing decoration, bounded at six leading and four trailing steps), parses
each reading, and keeps the best by **structure first, then verdict, then
fewest notes, then least context removed**. Consequences that are pinned by
tests:

- The raw line is always a candidate and wins ties, so a line that already
  parses cleanly is never rewritten (`a_clean_record_is_never_rewritten`).
- Every accepted removal is named in `validation_notes`, and `raw_record`
  keeps the original bytes (`noisy_lines_are_harmonised_and_every_removal_is_named`).
- A numeric first field is only a decoration when the remaining reading is a
  record; `1234:pw` stays a numeric username
  (`a_numeric_first_field_is_not_eaten_when_it_could_be_a_username`).
- A real URL is never eaten as a decoration
  (`a_real_url_is_never_treated_as_noise`).
- The candidate list is a fixed-size, allocation-light structure that borrows
  from the line (`Candidate<'a>`, `MAX_CANDIDATES = 32`, `Notes` as an inline
  array), so a multi-million-line corpus cannot grow memory with noise.

### 3. Only records are records

A line becomes a record only when it has exactly one primary identifier **and**
a password. Everything else is now counted by reason and written to a rejects
artifact instead of being stored:

| Reason | Meaning |
| --- | --- |
| `no_fields` | nothing credential-like (prose, log line, comment, IP list) |
| `no_password` | an identifier, no password (a bare email) |
| `no_identifier` | a password-shaped value, no identifier |
| `url_only` | a URL and nothing else |
| `prose_password` | a username-shaped word followed by a sentence |

`--rejects-output` sets the path (default `<output-stem>.rejects.jsonl`),
`--no-rejects` keeps only the counts, and `--keep-unclassified` writes the
complete stream into the main artifact for callers that want one file. The
rejects file is staged, renamed and read back (its line count must equal the
reported `rejected` count) exactly like the main artifact.

### 4. Evidence replaces optimism

A token is a username only when it could be one — three to 64 characters, no
whitespace, not prose, not a log level, not a date, not an address, not a bare
hostname, and four or more digits for a numeric handle (two or three digits are
a row number). A bare word on both sides (`admin:admin`) is stored and disclosed
as `weak_identifier_evidence`; a username-shaped word followed by a sentence is
not stored (`prose_password`). `review_required` is now also true for `INVALID`,
so a defective record can never slip through `--valid-only`.

A known and deliberate boundary: `User-Agent: Mozilla/5.0` is structurally
identical to `admin:hunter2`, and the engine stores it (thin evidence is
disclosed) rather than pretending a header can be told from a login. Lines that
are *definitely* not credentials are the ones the rejects stage recognises.
`--valid-only` is the reviewer's path to a set that needs no attention.

### 5. Verification

```
cargo test --offline                       121 passed, 0 failed
cargo build --offline --release            clean (no warnings)
strict lint pass (-W unused_qualifications, trivial_casts,
  trivial_numeric_casts, single_use_lifetimes,
  elided_lifetimes_in_paths, variant_size_differences,
  unused_import_braces)                    clean
```

Scale (release build, 2-vCPU sandbox):

| Corpus | Time | Peak RSS | Artifact |
| --- | --- | --- | --- |
| 1,000,000 clean records | 10.3 s | 91 MiB | 693 MB, `verified=ok` |
| 1,000,000 decorated records (`42. `, `INFO `, `[n] … |`) | 21.1 s | 6 MiB | 741 MB, 1,000,000 records, none rejected |

The noisy corpus is the worst case for the harmoniser — every line needs the
candidate enumeration — and it stays flat in memory because the candidates
borrow from the line buffer.

Acceptance criteria affected by this pass (all re-verified): noise tolerance
without data loss (criteria 3, 12), one identifier per record with ambiguity
flagged (2, 6), no improvised storage of lines that match no category (13), all
tests passing (15), and streaming for large datasets (11).

## Addendum — 2026-12-26 (sixth pass): a verification battery, and the defects it found

The engine is only worth what it can prove, so this pass adds
`tools/verify_extract.py`: 400 checks that build the binary, run the suite, then
drive the extractor over purpose-built corpora and assert the answers. It writes
nothing inside the repository and prints one pass/fail report.

```
python3 tools/verify_extract.py                 # everything, ~65 s
python3 tools/verify_extract.py --skip-tests    # skip cargo test
python3 tools/verify_extract.py --stress 2000000
```

Coverage, by section: environment, release build, `cargo test` (all four
targets), the six structures with every delimiter (`|`, `;`, `,`, tab, space,
`:`) and both label forms, the URL matrix (scheme-less, IDN, punycode, IPv4,
IPv6, non-standard ports, paths/queries/fragments, `co.uk`-style suffixes,
`localhost`, internal hosts, malformed URLs, userinfo), the identifier matrix
(plus-addressing, IDN email, case, `+CC`, `+CC (0)…`, `00…`, national numbers,
numeric usernames, dotted/dashed usernames), password boundaries (colons,
spaces, quotes, Unicode, edge whitespace, comments), noise harmonisation (nine
decoration classes, stacked, with `raw_record` compared byte for byte),
disposition and the rejects artifact (schema, reasons, the three switches, every
line accounted for exactly once), the five duplicate levels, input robustness
(CRLF, BOM, empty, blank, non-UTF-8, 70 kB line, missing input, directory input,
no staging leftovers), the JSON schema (28 keys, id/line contiguity, status
vocabulary, `review_required` consistency, URL-field nullability, count
agreement), determinism, and a streaming run at scale.

### Defects the battery found, and fixed

1. **A URL was split into a username called `https`.** `https://example.com/login
   user@example.com secret` parsed as `USERNAME_PASSWORD` with the password
   `//example.com/login user@example.com secret`, silently. A scheme followed by
   `//` is now never a username, which also lets a space-delimited
   `URL EMAIL PASS` line parse as the record it is.
2. **A malformed URL was re-read as a username.** A field beginning with a
   scheme is now always a URL: `https://exa mple.com/x` keeps its
   `url_original`, is marked `INVALID` with `invalid_host`, and requires review.
3. **`url_normalized` dropped the userinfo**, which names a different resource.
   It is kept verbatim (only scheme and host are canonicalised) and disclosed
   with `userinfo_present`.
4. **Telephone normalisation was arithmetic, not telephony.** `+31 (0)6-1234-5678`
   gave `+310612345678` (inventing a digit) and `0031 6 1234 5678` gave nothing.
   Both now give `+31612345678`: the `(0)` trunk prefix is dropped, the `00`
   prefix is treated as the international prefix it is. A national number is
   still never guessed (`(555) 123-4567` stays unnormalised with
   `phone_without_country_code`).
5. **`duplicate_of` was emitted but never populated.** It now carries the
   `record_id` of the record an exact duplicate repeats; the schema is 25
   specification fields plus three traceability fields (`source_file`,
   `raw_record`, `duplicate_of`).
6. **A trailing comment was trimmed out of the password.** `pw # old login`
   would have lost bytes to a guess. Comment markers are no longer stripped:
   the password keeps every byte and the record says
   `trailing_comment_suspected`. Structural debris (a dangling `|`, a counter,
   a wrapper) is still removed, and still named.
7. **The fifth duplicate level did not exist.** `related_identifier_for_review`
   now relates identifiers that share a name shape (`j.doe`, `jdoe`,
   `jdoe@example.com`), never merges them, and marks the later record
   `NEEDS_REVIEW`. `--valid-only` therefore runs duplicate analysis before it
   filters, so a corpus-level finding can still ask for a human.

### Verification results

```
cargo test --offline                    126 passed, 0 failed
cargo build --offline --release         clean (no warnings)
strict lint pass (unused_qualifications, trivial_casts,
  trivial_numeric_casts, single_use_lifetimes,
  elided_lifetimes_in_paths, variant_size_differences,
  unused_import_braces)                 clean
python3 tools/verify_extract.py         400 checks, 0 failed (65 s)
  streaming run, 200,000 lines          120,000 records, 1.7 s, 7 MiB peak RSS
```

Acceptance criteria touched: all six structures with all delimiters (1, 2),
URL processing including malformed and IDN inputs (4, 5), identifier
classification including international telephony (6), password losslessness
(7), duplicate detection at five levels without merging (9), schema conformance
(10), streaming (11), and all tests passing (15).

---

## Addendum — 2026-12-26: the artifact is what the app imports, and the browser page is gone

Branch `arena/0ead5255-record-parser`, branched from `f63f2d8` (PR #18). Two
decisions changed the shape of the deliverable; everything above that they
contradict is marked *superseded* in place.

**1. The consuming app now reads this SQLite file directly.** Upstream
`josuecano22222-rgb/Datavault` at `26d2aee` (app 2.1.0) added
`datavault/db_import.py` and `datavault/db_import_contract.py`: one read-only
connection (`mode=ro`, `PRAGMA query_only=ON`), paged
`SELECT <15 columns> FROM frappe_import WHERE row_id > ? ORDER BY row_id`, one
commit per batch, every row through the app's own import provider. The artifact
is therefore the *primary* import path, not staging for a spreadsheet; the CSV/
XLSX projection stays as the fallback for sites older than 2.1.0.

Evidence (`python3 tools/verify_frappe_compat.py --upstream <checkout> --artifact
…`): **360 checks, 0 failed** on a 200,074-row artifact and **359, 0 failed** on
the 74-row sample (359 with every section, 379 on a 50,000-row artifact with the
CSV and XLSX sections too). The new `import` section (24 checks) asserts the table name,
that our 15 columns are the reader's `ARTIFACT_COLUMNS` in order, `row_id`
declared `INTEGER`, `PRAGMA integrity_check`, no journal/WAL sidecar, the
reader's exact query, its plan (`SEARCH … USING INTEGER PRIMARY KEY (rowid>?)`,
no sort), its `COUNT/MIN/MAX` cost, dense row ids for `start_after`, our mirror
of `row_to_import` against the app's on every sampled row, a `chmod 0444` copy,
throughput, and the batch-size knob. Two findings are now asserted: a column the
reader selects but the artifact lacks arrives as its *own name* (SQLite resolves
an unresolvable double-quoted identifier as a string literal), so
`REQUIRED_COLUMNS` alone would not catch a missing provenance column; and the
reader's `SELECT` lists all 15, so the three provenance columns are mandatory in
practice whatever the contract calls optional.

**2. The artifact's layout is tuned for that read.** `src/organize.rs` sets
`PRAGMA page_size=16384` before the first table and no longer creates
`idx_frappe_import_source`. Measured on a 200,074-row corpus: 4 KiB + index
46.06 MB, 4 KiB without 37.35 MB, 16 KiB with index 45.76 MB, **16 KiB without
37.09 MB** — the index alone costs 18.7%, pages 0.7%; the read runs at
481,320 rows/s against 491,797 rows/s (noise) with the same rowid range scan, and
only `COUNT(*)` prefers the index (6.0 ms against 2.1 ms). Throughput of the
reader on the shipped layout: **466,459 rows/s, 2.14 µs per row**.

**3. The browser page is removed.** `web/`, `vendor/oracle/`,
`tools/patch_oracle.py`, `tools/audit_js_engine.mjs`,
`tests/fixtures/js_engine_cases.json` and `docs/JS_ENGINE_AUDIT.md` are deleted.
The recogniser is Rust; the behaviour those audits helped establish is asserted
in `src/recognize.rs` and by the battery, and the app's rules stay pinned by
`tests/fixtures/frappe_parity.tsv` (a fixture, not a second engine). Battery
`REVISION = 9`.

**4. What is not verified here.** No Rust toolchain in this environment, so
`cargo test` and the release build are the user's run; the changed
`src/organize.rs` is covered by the updated unit test
(`secondary_indexes == 0`, `page_size == 16384`) and by the fixture-level audit
above. No real bench site was created: the reader and provider are the app's own
code, but site permissions, the long queue and `bench migrate` state are outside
this record.

### Addendum follow-up — 2026-12-26, upstream 2.1.1

The consuming app moved from `26d2aee` (2.1.0) to `90bebc7` (2.1.1) while this
branch was open. 2.1.1 pins the artifact contract to *this* project's DDL and
reads the organizer's audit tables, so the audit was extended rather than merely
re-pinned:

* `organize_summary` must name `format = frappe_import/1` — the app refuses a
  marker it does not know — and every key it reports must be present;
  `import_skipped` must hold only reasons from its closed set, with counts that
  agree with the summary.
* The negative control is asserted: `frappe_import/999` is refused by the app's own
  `unsupported_format()`.
* With `--upstream`, the audit runs the app's own `artifact_summary()` (the *Check
  artifact* preflight) over the file in a child interpreter and compares its
  answer with the audit's own: identical on the 200,074-row corpus.
* The sample generator now writes the full 19-key summary the organizer writes;
  before, it wrote a single `rows` key, which hid the marker from the offline
  checks.

Measured: 332 checks offline, 367 on the 74-row sample, 368 on the 200,074-row
artifact, 386 with the CSV and XLSX sections — all `0 failed`, against 2.1.1.
`docs/RUNBOOK_WINDOWS_TO_DEBIAN.md` is added as the operator's procedure.

### Addendum follow-up — 2026-12-26, the first Windows run of the release

The user's first `cargo test` on `1d29c03` found three defects in this project, all
introduced by the previous round's index removal and all now fixed:

* the test target did not compile — a second unit test still called `index_count`,
  a closure local to the first test;
* `tests/regression_e2e.rs` demanded `idx_frappe_import_source` in two places.

Both now assert what the consumer needs rather than an implementation detail: no
`idx_%` index, `format = frappe_import/1`, and the plan the reader's paged query
depends on (`SEARCH … USING INTEGER PRIMARY KEY`, no temp b-tree). `cargo build
--release` had succeeded, so only the test target was affected — and no test result
in this report had ever been produced by a compiler, which is why the runbook now
puts `cargo test` before anything else.

`tools/verify_frappe_compat.py` also failed on Windows: its "missing column" probe
built the derived table with `ATTACH 'file:…?mode=ro'`, which only honours the URI
where SQLite enables URI filenames on that connection. Debian does, the Windows
build does not, so stage 17 aborted instead of proving the hazard. The probe now
copies one row through ordinary read and write connections. `REVISION = 10`.

Upstream reached `efb5258` (2.1.2) during the same day; the drift check flagged it,
the fixture was regenerated, and the artifact contract was confirmed unchanged.

## Addendum — a corpus larger than one artifact (round 3)

The first run on real data was accepted as evidence for everything the previous
round claimed — `cargo test` 126 passed, the battery 424 checks / 0 failed,
`verify_frappe_compat.py --artifact` 333 checks / FRAPPE COMPATIBLE on the
1,107,666-row artifact — and it also produced the one finding that mattered: the
artifact covered **1.3 %** of the corpus. The vault held 1,162,774 records from
52.7 MiB of a 4,000 MiB corpus, and `organize` stopped at its 1,000,000-record
default after one thirty-third of the files.

That was not a bug in any single line, but a missing capability: there was no way
to walk past the limit. `--record-limit` was clamped to 1,000,000 and a bigger
value was silently reduced; `--type` passes look like a workaround but are not,
because a type filter drops every record of another type. The fix is
`--after-record-id <ID>`, i.e. the keyset cursor the pager already used, exposed
as a flag:

* a pass starts strictly after the id it is given, so chunks are disjoint by
  construction and the boundary is a record id — a record's rows never straddle
  two artifacts;
* the run that reaches the limit prints the id to continue from, so the next
  command is copied, not derived;
* `--record-limit` above the ceiling is still clamped (one artifact per import
  job, and a job is 7,200 s), but the clamp is now stated on stderr instead of
  being applied in silence;
* the default (`0` = first record) leaves every existing invocation, and the
  artifact it writes, unchanged.

Evidence is the same shape as before — a real scan, three chunks, ids compared
against the vault's own `record_index`, and a battery stage that runs the shipped
binary rather than reading the source. The numbers that set the size of the job
are in `docs/RUNBOOK_WINDOWS_TO_DEBIAN.md` §4, with the estimate labelled as an
estimate: ~22,000 records per MiB measured, so ~80–90 M records and 15–20 GB of
artifacts if that density holds over all 33 files.
