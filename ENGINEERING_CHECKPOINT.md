# DataVault engineering checkpoint (durable recovery state)

Updated: 2026-12-16 (session on branch `arena/5e34b5b6-record-parser`)

## Recovered state at session start

- Repo: single commit `61e0bd3 update datavault` on `main`; branch
  `arena/5e34b5b6-record-parser` branched from it. Working tree was clean.
- No checkpoint/progress document existed in the repo. No cargo/rustc was
  installed; `static.rust-lang.org`, `crates.io`/`index.crates.io` and
  `deb.debian.org` are blocked by the sandbox egress policy. Allowed hosts:
  github.com, codeload.github.com, api.github.com, registry.npmjs.org,
  pypi.org, files.pythonhosted.org.
- Toolchain obtained from PyPI `rustc-bin==1.100.1` (+driver/llvm) into
  `/tmp/rustenv` (outside the repo). Linking needs
  `RUSTFLAGS="-C linker=cc -C link-self-contained=no -C link-arg=-fuse-ld=bfd"`.
- Crate dependencies will be vendored from GitHub source repos at the locked
  versions (see `/tmp/vendor.py`, vendor dir `/tmp/vendor`, CARGO_HOME
  `/tmp/cargohome`) because crates.io is unreachable from this sandbox.
  The delivered repo keeps the standard registry Cargo.toml/Cargo.lock.

## Confirmed defects found by inspection (Cycle 1/2)

1. **Missing `migrations/` directory (compile blocker).** `src/db.rs` does
   `include_str!("../migrations/001_init.sql")` (plus 002/003/004), but the
   directory does not exist in git. HEAD cannot compile at all.
   Fix: reconstruct migrations from every SQL statement in `src/*.rs`
   (001 = fresh-install v4 schema, since `init_schema` sets version 4
   directly on fresh DBs; 002/003/004 are idempotent upgrade steps that
   pair with the existing `migrate_v3`/`migrate_v4` Rust rebuilds).
2. **Pipeline lock-order hazards in `src/pipeline.rs` / `src/ingest.rs`:**
   - `ControlState::refresh()` holds the control mutex while locking the DB
     connection mutex and querying (C -> D ordering).
   - `Progress::print()` holds the progress mutex while locking the DB
     connection (`write_job_metrics`, P -> D).
   - The worker error path in `ingest::run_scan` holds errors mutex ->
     DB lock -> failed mutex -> progress mutex (E -> D -> F -> P): an AB-BA
     cycle against P -> D can deadlock a scan with any failed file.
   These explain hangs (shutdown join never returns) and lost work.
   Fix: strict global lock ordering, never hold one lock while acquiring
   another where avoidable; in particular refresh must snapshot state
   without holding the control lock across the DB query, progress printing
   must not lock the DB while holding the progress lock, and the error
   path must drop guards between acquisitions.
3. **Silent job loss on pause/cancel in pipeline workers:** a job already
   received from the channel is dropped without recording when
   `wait_if_paused` errors, and workers `break` leaving queued jobs to be
   discarded by the producer's failed `send`. Fix: account every received
   job exactly once (processed / failed-recorded / returned-to-pending),
   and make the producer stop only after workers signal they will not
   consume more; final job state must reflect partial completion.
4. **Job state `files_seen` only written at the very end**; a killed scan
   leaves files_seen=0 and files_done stale. Progress metrics write only
   files_done/records_done. Fix: write files_seen when the job starts
   (after change detection) and keep counters checkpointed during the run.
5. `ControlState::refresh` ignores states 1/2/5 (terminal), so a job whose
   row was externally finalized keeps stale pause/cancel flags; also
   `wait_if_paused` busy-loops on a 250 ms condvar timeout with no
   `notify` anywhere (works, but only by polling). Keep polling design
   (cross-process) but handle terminal states explicitly.

## Not yet verified (needs reproduction after build works)

- Root cause of the historical "206 files discovered, 0 indexed" report.
  Hypotheses H1 (all files classified unchanged), H2 (cancel flag stuck),
  H3 (all workers errored in `put_content`), H4 (main-thread validation
  `files_seen == 0` after an early-return path) are **unverified**.
  Plan: stage tracing via `DATAVAULT_TRACE=1`, reproduce with 20-file and
  206-file corpora, record counts at discover/change-detect/queue/worker/
  aggregate stages, then fix only the evidenced cause.

## Baseline facts

- CLI: scan, search, export, stats, verify, resume, backup, restore,
  optimize, config, dedup, compress, index, classify, import, jobs, control.
- DB tables (from code): meta, content_objects, archive_blocks,
  source_files, classification_dictionary, field_dictionary, record_index,
  processing_jobs, processing_errors, storage_statistics (+ legacy
  record_fields, duplicate_groups dropped by migrations).
- Job states: 0 running, 1 done, 2 interrupted, 3 paused,
  4 cancel_requested, 5 cancelled.
- scan flags include -j/--threads, --queue-capacity, --retry-limit,
  --shutdown-timeout-ms, --max-memory-mb, --batch-size.

## Next actions (in order)

1. Write migrations/001..004.
2. Vendor crates from GitHub; `cargo check --offline` (vendored).
3. Reproduce zero-indexing with stage traces (20 + 206 files).
4. Fix pipeline lock ordering + accounting; re-verify.
5. Add regression tests (discovery counts, pipeline accounting,
   pause/cancel/shutdown, duplicate prevention).
6. Performance pass + benchmarks on generated corpora.
7. Docs (README update), final report, clean-extraction build check.

## Update 2026-12-16 (session 2): cancel path fixed and verified

Root causes found by controlled reproduction (`/tmp/ctl`, 206x3000-line
corpus, `-j 2 --queue-capacity 4`) and fixed in `src/pipeline.rs` /
`src/ingest.rs`:

1. **Producer deadlock on cancel (the hang).** The producing thread kept an
   `Arc<Mutex<Receiver>>` clone alive while blocked in `sync_channel::send`
   on a full queue. When all workers exited after cancellation, the channel
   never disconnected, so `send` blocked forever: scan hung,
   `pipeline_producer` trace never printed, job stuck in state 4
   (`cancel_requested`) forever. Fix: `drop(receiver)` in the producer
   before the submit loop, plus a `discarded` counter so every received-
   then-abandoned job is accounted.
2. **Lock-order inversion (AB-BA deadlock contributor).**
   `ControlState::refresh` held the control mutex across a DB query
   (control -> database) while `Progress::print` held the progress mutex
   while taking the database lock (progress -> database), and the worker
   error path nested errors -> database -> failed -> progress. Any
   combination could interlock. Fixes: refresh snapshots under lock,
   queries outside it; `Progress` now renders snapshots under lock and
   emits (stderr + DB write) after dropping it (`emit_progress`); the
   worker error path takes each lock sequentially. All poisoned-mutex
   `.lock().expect(...)` sites in these paths now use
   `unwrap_or_else(|e| e.into_inner())`.
3. **Mid-file cancel misclassified as file error.** `JobCancelled` from
   `process_one_file` was recorded as a per-file `processing_errors` row
   and the file marked failed. Fix: when `control.is_cancelled()`, the
   worker aborts silently for that file (trace
   `worker_aborted_cancelled`); partial rows keep status=2 and are
   reprocessed by the next scan. Verified: 0 spurious errors.
4. **`files_seen` only written at finalize.** Live `jobs` showed
   `files=6/0` during runs and killed scans left `files_seen=0`. Fix:
   checkpoint `files_seen` right after change detection (and control is
   now honoured during the hashing pass too, with the DB lock taken only
   briefly per file instead of across the whole loop).
5. **`record_fields` reprocess bug (pre-existing, found via recovery test).**
   Schema v3 drops the `record_fields` table (fields are packed into
   `record_index.field_data`), but `process_one_file` still executed
   `DELETE FROM record_fields ...` when reprocessing a known file, so
   every reprocess failed with "no such table: record_fields". Fix:
   removed the stale DELETE (deleting the record rows removes their
   packed fields).

Verified results (fixed build):
- Full run on `/tmp/ctl` corpus: 206/206 indexed, 618,000 records, 206
  content objects, 0 errors, job state=done, ~1m49s at `-j 2`.
- Pause -> resume -> cancel on same corpus: scan exits promptly (exit 0),
  job finalizes state=5 (cancelled), `files_seen=206`; trace accounting is
  exact (submitted=19, received=15, handed to workers=15, left in
  queue=4, remaining 187 never submitted; 13 files done, 2 aborted
  mid-file, 0 errors recorded).
- Follow-up scan after cancel: reprocesses exactly the missed files, ends
  206 ok / 618,000 records / 0 duplicates (checked `(source_id,line_no)`
  uniqueness) / job state=done on the completing run.
- `cargo test --offline`: 10/10 pass. `jobs`/`stats`/`verify` smoke on
  `/tmp/repro` vault: integrity ok, 20/20 content objects verified.
- Plain bounded scans (20-file, 206-file) still reproduce correctly.

Still unverified: the ORIGINAL "206 discovered, 0 indexed on first scan"
report. Plain scans at that size work today; contributing defects above
(missing migrations at HEAD = build failure; cancel-path hang; stale
`record_fields` DELETE on reprocess) are fixed, but do not claim the
original first-scan-zero root cause is proven. `DATAVAULT_TRACE=1` stage
tracing remains in `ingest.rs`/`pipeline.rs` for any recurrence.

Remaining work (from Next actions): regression tests for pipeline
accounting/pause-cancel (5), performance pass (6), docs/final report/
clean-extraction check (7). Also still unread: `export.rs`, `recognize.rs`
(grep: no SQL in them).

## Update 2026-12-16 (session 3): post-commit verification begins

### Stage 1 — initial state (recorded before any changes)
- Repo: branch `arena/5e34b5b6-record-parser`, remote
  `https://github.com/RussellTCrivello/record_parser.git`.
- Snapshot quirk found: session restart left local HEAD at `61e0bd3` with
  session-2 work as uncommitted/untracked files. Remote branch ref is
  `5e9c86c4c7207ed150a8cee875e56df3bae24b34` (session-2 commit, pushed).
- Verified byte-identity: `git diff 5e9c86c -- src Cargo.toml Cargo.lock
  README.md` empty; hash-object of all 5 formerly-untracked files
  (checkpoint + migrations 001-004) matches their blobs in `5e9c86c`.
- Aligned local ref WITHOUT touching working files:
  `git update-ref refs/heads/arena/5e34b5b6-record-parser 5e9c86c...` +
  `git read-tree HEAD`. Result: HEAD=5e9c86c, `git status` clean.
  No reset/clean/force-checkout used; `5e9c86c` not amended.
- No PR to be opened this session until evidence supports readiness.
- Next task: Stage 2 — permanent regression tests (pipeline accounting,
  pause/resume, cancellation, shutdown, recovery).

## Update 2026-12-16 (session 3): Stage 2 regression suite complete

### Environment rebuild (/tmp wiped between sessions)
Toolchain + vendor + test corpora lived in /tmp and were lost. Rebuilt:
- Rust 1.100.1 via PyPI `rustc-bin==1.100.1` -> /tmp/rustenv (same route).
- All 71 locked crates re-vendored from GitHub codeload -> /tmp/vendor
  (script /tmp/vendor.py, cache /tmp/tarballs). Provenance changes vs
  session 2 (upstream restructures since): rusqlite now at
  rusqlite/rusqlite (tags v0.28.0, sys0.25.2); clap_lex from clap monorepo
  subdir @v3.2.25; fallible-streaming-iterator at
  sfackler/fallible-streaming-iterator; same-file at BurntSushi/same-file;
  version_check at SergioBenitez/version_check; rayon-core tag
  rayon-core-v1.12.1; vcpkg tag vcpkg-rs-0.2.15; serde extracted from
  subdir (repo root is a virtual workspace manifest).
- regex 1.7.3 + regex-syntax 0.6.29: BurntSushi/regex has NO tags and its
  master was reset to a 2017 commit (2026 restructure), so 2022 sources
  are unavailable upstream. Vendored instead from msft-mirror-aosp
  (AOSP) exact "Upgrade to X" commits: regex@13807824140b (1.7.3),
  regex-syntax@713de16f11e3 (0.6.29), minus AOSP-only files, keeping the
  cargo-normalized (as-published) Cargo.toml. Flagged for Stage 4 audit.
- Windows stubs unchanged (windows-sys 0.61.2, windows-link 0.2.1,
  hermit-abi 0.1.19); real winapi* crates vendored.
- Offline `cargo check` passes again. Committed Cargo.lock kept at v3
  with hermit-abi->libc edge (cargo 1.100 rewrites it locally to v4 +
  stub graph; restore hunks before committing, never cargo after).

### Code changes for testability/control coverage
- `pipeline::run` now returns `PipelineStats {submitted_total, submitted,
  received, discarded}` (+ handed_to_worker/left_in_queue/never_submitted).
  Accounting identities are asserted exactly by tests.
- `walk::discover` takes `Option<&ControlState>` and polls it between
  roots and every 256 entries; cancel returns the partial file list.
- `run_scan` reordered: DB/job-row/ControlState are created BEFORE
  discovery (previously after), with a pre-discovery gate and a
  discovery-cancel finalize via new `cancelled_before_processing` helper
  (state=5, truthful partial files_seen). Hashing-cancel path reuses it.

### Tests added (all passing; 23 total with pre-existing 10)
Unit (`src/pipeline.rs`, 8): full-completion exact accounting; empty job
list; zero-workers default; cancel-before-start (empty queue); cancel with
FULL queue unblocks producer (the original hang regression -- bounded
15-20s waits turn any future hang into a failure); cancel with buffered
queue; pause-then-resume no loss (frozen counter sampled twice); cancel
while paused. All pipeline collects use recv_timeout so hangs fail fast.
E2E (`tests/regression_e2e.rs`, 5; dev-dep rusqlite, same locked version):
pause->resume->cancel->recovery full cycle with exact DB assertions
(state 5, files_seen, 0 errors, status0==files_done, recovery to
24 files/72000 records/0 dups/integrity ok); cancel at earliest moment
(job row just created; state 5, partial denominator, then full scan);
pause at earliest moment then resume to exact completion; repeated scans
(unchanged skip; changed-file reprocess replaces records -- permanent
record_fields regression); SIGKILL mid-scan (no false success:
finished_at NULL, state != done; rescan recovers exactly).
`cargo test --offline`: 18 unit + 5 e2e pass (~36s wall).

### Honest limitations of Stage 2 coverage
- Pause during discovery vs during hashing are not externally
  distinguishable (both precede processing; no per-stage counter in DB).
  Covered at the seam: control is now polled inside the walk (code) and
  e2e pauses/cancels at the earliest observable moment. A dedicated
  walk-level unit test with a fake control was not added (ControlState
  needs a DB; polling logic is 6 lines and exercised e2e).
- "Cancellation during database operations" is covered indirectly:
  mid-file cancel in e2e lands during processing, which includes DB
  batch transactions; there is no hook to cancel at a precise SQL
  statement boundary, and none was invented.
- Shared 400ms control-refresh throttle contract (documented in test):
  after cancel lands, at most one extra job per worker may start before
  the flag is observed; accounting identities always hold exactly.
- E2E timing uses poll/settle windows sized for a loaded debug build;
  on a very slow machine settle windows (1.5-3s) could flake -- deadlines
  for progress are 60-300s, stability samples are the only tight bounds.

### Next task
Stage 3 — migration audit: fresh-init vs upgrade paths for every schema
version, idempotency, indexes/FKs/transactions, non-destructiveness.

## Update 2026-12-16 (session 3): Stage 3 migration audit — map done, execution next

### Upgrade machinery (src/db.rs, read in full)
- `init_schema`: no `record_index` -> execute 001 (all CREATE TABLE/INDEX
  IF NOT EXISTS), set schema_version=4. Else read meta schema_version
  (missing/unparseable -> 1): `<3` runs 002+003 then `migrate_v3`
  (single tx; adds class_id/category_mask/field_data behind
  column_exists; dictionary-encodes classification/tags if present;
  packs record_fields into field_data if present, then drops it; drops
  duplicate_groups; drops classification/tags columns; VACUUM after
  commit). `<4` runs `migrate_v4` (004 indexes in autocommit; FK OFF;
  one tx of guarded table rebuilds dropping created_at / modified_ns /
  ref_count / field_count+delimiter_id; commit; FK ON; VACUUM).
- `ensure_indexes` (9 indexes, IF NOT EXISTS) runs on EVERY open --
  read commands (jobs/stats) therefore also write if indexes are missing.
- 001 final schema (10 tables) vs source SQL cross-checked: every
  CREATE in src is in db.rs (above) or stats.rs scratch-copy DROP INDEX
  by idx_% prefix. 002's dropped-index names are reconstructions guarded
  by IF EXISTS (unknowable for real v1 DBs; harmless if wrong).

### Defect candidates to prove/disprove with fixtures (Stage 3 execution)
1. `storage_statistics` is created ONLY by 001 (fresh). Upgrade paths
   (002/003/004, migrate_v3/v4) never create it -- an upgraded pre-v4 DB
   that lacks it would fail `stats --persist`. Same question for
   `archive_blocks`/`processing_errors` on hypothetical v1 shapes.
2. migrate_v3 ADD COLUMN class_id ... DEFAULT 0: rows in a DB that has
   the packed columns but no text `classification` keep class_id=0,
   which references no dictionary row (latent FK violation; SQLite does
   not validate pre-existing rows on ADD COLUMN). Check with
   PRAGMA foreign_key_check after upgrade.
3. migrate_v3 classification loop SELECTs `tags` guarded only by the
   `classification` column check -- a shape with classification but no
   tags would abort the migration (tx rollback = safe, but open fails).
4. Downgrade/inconsistency: meta says 4 but tables are v1-shaped -> no
   migration runs; later SQL errors surface far from the cause.

### Stage 3 test matrix (execute next turn before any fix)
Fixtures via python sqlite3, each opened with the real binary
(`datavault --vault DIR stats` opens + migrates):
  (a) empty DB file; (b) meta-only DB; (c) v1-shaped DB WITH data
  (classification/tags text, record_fields + field_dictionary rows,
  duplicate_groups, created_at/modified_ns/ref_count/field_count/de-
  limiter_id columns present, archive_blocks/processing_errors/
  storage_statistics absent); (d) v2-shaped (version=2, packed columns
  present, class_id=0 rows); (e) v3-shaped (version=3); (f) v4-shaped
  with schema_version row deleted; (g) fresh vault via scan (control).
Assertions per fixture: opens OK or fails loudly (never silently
half-migrates), schema_version=4 after, row counts preserved,
integrity_check=ok, foreign_key_check=0 (or candidate #2 evidenced),
final sqlite_master schema IDENTICAL across all paths incl. fresh (001),
second open idempotent (schema dump byte-identical), `stats --persist`
works post-upgrade (candidate #1), `verify` runs, and a search/classify
smoke on upgraded data. Fix only what fixtures prove broken (likely:
add IF NOT EXISTS creates to 004 for missing tables; check class_id=0
handling), each fix re-verified by the same fixture.
Uncertainty to document in final report: exact v1/v2 shapes are
reconstructed from migration-code expectations, not from surviving
originals -- compatibility is verified against those expectations.

### Next task
Stage 3 fixture execution + any proven migration fixes, then Stage 4
dependency audit (incl. regex/regex-syntax AOSP provenance + stub
policy), Stage 5 source review (export.rs/recognize.rs/README -- still
unread), Stage 6 benchmarks, Stage 7 clean extraction, Stage 8 report.

## Update 2026-12-16 (session 4): Stage 3 complete; Stage 4 audit done

### Stage 3 — migration verification (fixtures in /tmp/stage3.py)
Fixtures: fresh(binary-created ref), v1-shaped (text classifications,
record_fields, legacy cols; archive_blocks/processing_errors/
storage_statistics/classification_dictionary absent), v2-shaped (packed,
class_id=0 rows, no storage_statistics), v3-shaped, v4-without-version-row,
meta-only, empty-file. Each: binary open (migrate) -> schema_version,
counts, integrity_check, foreign_key_check, schema-vs-fresh diff,
`stats --persist`, archive-mode scan, `verify`, second-open idempotency.

BOTH candidates PROVEN (pre-fix):
- A (worse than suspected): v1 fixture failed to OPEN ("no such table:
  main.archive_blocks" from 004's index creation -- the upgrade path
  never created archive_blocks/processing_errors/storage_statistics).
  v2 fixture opened but `stats --persist` failed ("no such table:
  storage_statistics").
- B: v2 fixture foreign_key_check = exactly the 2 class_id=0 rows.
Fixes (only where proven):
- migrations/004: CREATE TABLE IF NOT EXISTS for the full v4 table set
  before index creation (no-op on complete DBs; makes any subset-shaped
  historical DB upgrade-safe).
- db::migrate_v4: backfill dangling class_id to ('unknown','') sentinel,
  inserted only when an orphan exists (single conditional INSERT +
  UPDATE inside the rebuild transaction; covers v1/v2 via v3 chain and
  v3 directly).
Post-fix: ALL fixtures open=0 version=4 persist=0 scan=0 idempotent,
fk=0, schema-vs-fresh diffs=0 (tables+columns+FKs+indexes+uniques).
verify_rc=3 on data fixtures is EXPECTED (fixture rows reference
nonexistent on-disk files; verify reports them; integrity ok).
Spot-checks: v1 records packed (field_data len>0, masks set), class_ids
correct, custom meta preserved, record_fields/duplicate_groups dropped,
legacy columns gone; v2 orphans -> sentinel id. Clean-path upgrades gain
no sentinel row.
Permanent tests: tests/migration_e2e.rs (2 tests: v1 upgrade+preserve+
persist+scan+idempotent+schema==fresh; v2 orphan backfill + persist).
Full suite: 18 unit + 5 e2e + 2 migration = 25 pass.
Uncertainty (unchanged): v1/v2 shapes are reconstructions from the
migration code's guards -- there are no surviving originals. 002's
dropped-index names remain guesses (IF EXISTS; harmless). What is
VERIFIED is behaviour against every shape the code anticipates, plus
schema convergence to the fresh v4 set from all of them.

### Stage 4 — dependency provenance / offline reproducibility
- Vendor audit (scripted vs Cargo.lock): 71/71 dirs; every manifest
  name+version matches lock; every .cargo-checksum.json package field
  matches lock checksum; 0 problems. No `workspace = true` leftovers in
  any vendored manifest (crossbeam inlining verified); 0 symlinks remain
  in /tmp/vendor (materialization verified).
- Clean-target offline check PASSES (CARGO_TARGET_DIR fresh: deps compile
  from vendor sources alone) -- no reliance on prior build artifacts.
- Provenance exceptions (must not silently substitute): regex 1.7.3 +
  regex-syntax 0.6.29 from msft-mirror-aosp commits 13807824../713de16f..
  (upstream tags removed in 2026 restructure; AOSP-imported pristine
  crate trees, AOSP-only files stripped, as-published normalized
  Cargo.toml kept). Untagged releases at exact commits: heck 0.4.1,
  allocator-api2 0.2.22, lazy_static 1.5.1, zip 0.6.6, winapi-*gnu 0.4.0
  (winapi-rs fa4e2c5 subdirs). Renamed repos resolved (rusqlite org,
  clap monorepo subdirs, sfackler/fallible-streaming-iterator,
  BurntSushi/same-file, SergioBenitez/version_check, rayon-core-v* tag,
  vcpkg-rs-* tag).
- STUBS (resolution-only, Linux graph): windows-sys 0.61.2,
  windows-link 0.2.1, hermit-abi 0.1.19 -- empty libs with the features/
  deps dependents request. NEVER valid for a Windows build.
- Windows offline build: BLOCKED in this sandbox. Probe:
  `cargo check --offline --target x86_64-pc-windows-msvc` ->
  E0463 "can't find crate for core ... target may not be installed";
  only x86_64-unknown-linux-gnu std is present and the windows std
  component cannot be fetched (static.rust-lang.org unreachable).
  Real winapi/winapi-util/winapi-*-gnu crates ARE vendored; a genuine
  Windows vendor set must replace the 3 stubs with real windows-sys
  0.61.2 (+windows-link) and hermit-abi 0.1.19.

### Stage 5 — source review + README vs implementation audit
Read in full: export.rs, recognize.rs (both previously unread), README.
Cross-checked claims with grep/static evidence. Fixes (all evidenced):
- DEFECT (exit-code collision): a scan cancelled before any file was seen
  finalized files_seen=0, and src/main.rs treated files_seen==0 as a
  zero-match error -> exit 2 "no input files matched" for a user-requested
  cancellation. Fix: ScanSummary.cancelled (set on the early-cancel
  finalize and final_state==5 in run_scan); main scan+import zero-match
  branches now require !cancelled. New e2e zero_match_scan_exits_2 pins
  the genuine zero-match contract (exit 2, message, finalized job row
  files_seen=0 state=1); existing cancel_during_early_phases pins exit 0
  for cancelled scans.
- DEFECT (recognizer JSON decoding): parse_json_string pushed raw bytes
  as chars (`b[i] as char`), mangling every multi-byte UTF-8 sequence, and
  mapped \uXXXX escapes to literal "uXXXX". Fix: decode full UTF-8 chars
  (valid_up_to-guided, safe from_utf8 only -- no unsafe added) and decode
  \uXXXX incl. surrogate pairs; malformed escapes -> U+FFFD without failing
  the record. New unit test json_string_decoding_utf8_and_unicode_escapes.
- README corrections: (1) Windows build status -- prior text claimed
  release compilation "verified" from supplied logs; those logs are NOT
  in the repo (only record_parser.exe is) and offline Windows build is
  Blocked (Stage 4). Both statements now say so explicitly, including the
  resolution-only stub caveat. (2) Zero-file exit code now documents the
  cancelled exception (exit 0, job recorded cancelled).
- VERIFIED accurate (no change): backup is checkpoint+file copy, README
  already says "file-level snapshot, not the SQLite Online Backup API"
  (db.rs:472-484 confirms fs::copy of db/key/archive). Rayon pool in
  content search (search.rs ThreadPoolBuilder + par_iter). 64 KiB archive
  blocks (archive.rs BLOCK_SIZE = 64*1024). Progress emits per insert
  batch (9 emit sites in ingest.rs). --sink/--status-filter are real CLI
  aliases (main.rs:136,166,170). RNG fallback documented insecure in
  util.rs, matching README. Export semantics (export.rs): wide dynamic
  columns by category occurrence (_2/_3 suffixes), sensitive categories
  always [REDACTED], CSV UTF-8 BOM, hand-written XLSX (zip + inlineStr,
  sheet splitting by rows), retention pruning only when days>0 -- all as
  README describes. Reference-exe claims re-verified statically (not
  executed): strings contain rusqlite-0.32.1, rayon-1.12, csv-1.4,
  clap_builder-4, flate2-1.1, rust_xlsxwriter-0.79, parsed_records with
  raw_line -- README version claims (0.32.1/1.12.0/1.4.0/0.79.4/4.6.7/
  1.1.11) consistent with embedded crate-dir paths.
- Noted, no change (heuristic by design, warnings/alternatives recorded):
  contextual password inference (620 conf) in analyze(); recognizer is a
  best-effort tokenizer for hostile text. Export materializes the full
  result set in memory (rows Vec) -- known scalability trait, README does
  not claim streaming export.
- Unverified README claims carried to Stage 8: "compiled with Rust 1.63
  during development" (only 1.100 available here; pinned deps are of
  1.63-compatible vintage); historical measured-storage numbers (corpora
  from earlier sessions; Stage 6 produces fresh numbers).
- Suite: 19 unit + 2 migration + 6 regression e2e = 27 passed.
  Cargo.lock churn hunks restored to committed form pre-commit.

### Stage 6 — performance / reliability benchmarks (release binary)
Harness /tmp/bench6/bench6.py; corpora generated once (timestamp,IP,user,
action lines). Every run: exit code, summary-line counts, DB record count
checked against summary. ALL runs exact (db_records == summary records;
repeat scan adds 0); 0 retries, 0 errors in every run.
- Small (64 files / 35,200 records): -j1 2,016ms; -j4 1,582ms. Modes:
  archive DB 8,265,728 B; hybrid 8,269,824 B (payloads external, ~equal).
  NOTE: default scan mode is archive (summary mode=archive with no flag).
- Medium (206 files / 61,800 records): -j1 3,938ms; -j2 --queue-capacity 4
  3,294ms; -j4 --queue-capacity 128 3,116ms; default flags 3,183ms.
  Scaling sublinear past 2 workers (j1->j2 +16%, j2->j4 +5%) -- consistent
  with the serialized shared-connection write design. Queue capacity
  4 vs 128 showed no material difference at these sizes.
- Medium REPEAT (unchanged, -j4): 75ms, skipped_unchanged=206 -- ~42x
  faster than full scan; zero new records/content.
- Large (100 files / 300,000 records): -j4 15,970-16,142ms (~18.8k
  rec/s), DB 70,524,928 B; peak RSS 72.1 MiB (RU_MAXRSS of child).
- --max-memory-mb 64 (-j4, medium): exact completion 3,249ms, exit 0.
- Reliability spot-check: verify --integrity on the 300k vault PASS
  (integrity ok, FK violations 0, 300,000 field refs checked / 0 failed,
  100 content objects verified). stats --storage-breakdown consistent
  (DB 67.29 MiB incl. WAL at measure time; indexes 32.38 MiB measured).
- DECISION (writer coalescing): NOT changed. Observed j2->j4 headroom is
  ~5% at these scales; that does not prove benefit justifying a redesign
  of the commit path, which would put durability and cancellation
  responsiveness at risk. Revisit only with a workload where -j1->-jN
  scaling is flat AND wall time is dominated by small commits.
- Fresh numbers vs README historical corpora: same ballpark (small
  corpus shape: 64f/35.2k rec now 8.27MB DB archive-mode vs README v3/v4
  5.24MB/4.99MB reference-era figures -- different mode/schema, not a
  regression claim either way; README labels its numbers historical).

### Stage 7 — clean-extraction verification
- `git archive HEAD` (2f1ed0e) to /tmp/clean7/tree; FRESH CARGO_HOME
  (config -> vendored sources /tmp/vendor, offline=true) and FRESH
  CARGO_TARGET_DIR. `cargo build --release --offline` PASSED from
  committed source alone (52s, zero warnings). No reliance on the main
  checkout's target/ or cargo home.
- Functional smoke (/tmp/clean7/smoke7.py) against the clean-built
  binary -- 15/16 legs PASS outright:
  Leg A (medium 206f/61.8k): scan exact; metadata search; export CSV
  (BOM present, 5.96MB) and XLSX (valid zip with worksheet, 2.10MB);
  repeat scan skipped_unchanged=206 records=0; verify PASS; backup ->
  restore into new vault -> verify PASS.
  Leg B (large 100f/300k): job row appears; pause freezes counters
  (state=3, files_done/records_done stable across polls); resume;
  cancel -> exit 0, job state=5 finished, 0 spurious processing_errors;
  recovery scan exact (300,000 records, 0 dup groups); verify PASS.
- A3 anomaly RESOLVED (not a defect): content-pattern search on the
  path-free ARCHIVE vault returned 0 matches. README limitation is real:
  "Archive-only full-text search is not implemented" -- with no stored
  source paths there is nothing to grep. Re-verified correct behaviour
  on a reference + --keep-source-paths vault: `search --pattern user42`
  returns the matching lines (password-classified field redacted).

### Stage 8 — acceptance report COMPLETE (all stages done)
ACCEPTANCE_REPORT.md committed: every requirement classified
(Verified Complete / Verified Incomplete / Unverified / Blocked) with
location, command, result, evidence, limitations.
- Verified Complete: state preservation; regression suite (27 tests:
  19 unit + 2 migration + 6 e2e, 0 warnings); migration audit (2 proven
  defects fixed, fixtures converge to fresh v4); Linux vendoring 71/71 +
  offline build; source/README audit (2 defects fixed, claims verified);
  benchmarks performed (coalescing investigated, not adopted on evidence);
  clean extraction (offline build + full functional smoke).
- Verified Incomplete (documented): archive-only content search,
  PostgreSQL, full rg.exe compatibility, negative small-corpus savings.
- Unverified: original 206-file incident root cause (never reproduced;
  tracing retained -- NOT claimed solved); Rust 1.63 compilation;
  Windows runtime.
- Blocked: genuine Windows offline build (no Windows std in sandbox;
  3 resolution-only vendor stubs) -- unblock needs a Windows host with
  MSVC std + real windows-sys/windows-link/hermit-abi crates.
- Final suite state: cargo test --offline = 27 passed. HEAD history
  linear from 61e0bd3; 5e9c86c intact. No PR opened (awaiting user
  authorization); report recommends the branch is PR-ready from the
  code side, with the environmental blockers above stated precisely.

### Pre-PR independent audit (after Stage 8, before any PR)
- Remote verified: HEAD == origin/arena/5e34b5b6-record-parser ==
  c8827a6 (expected); tree clean at audit start.
- Complete diff 61e0bd3..HEAD reviewed file-by-file (16 files,
  +2851/-132): Cargo.toml (test-only rusqlite dev-dep), migrations
  001-004, db.rs (ensure_indexes, guarded v3 columns, v4 sentinel),
  walk.rs (control polling), pipeline.rs (snapshot refresh, stats,
  drop(receiver)), ingest.rs (snapshot progress, early-cancel finalize,
  brief hashing locks, record_fields fix, cancelled flag), main.rs
  (2 zero-match guards), recognize.rs (JSON decoder + test), tests,
  README (3 corrected lines), checkpoint, ACCEPTANCE_REPORT.
  No production-behavior surprises beyond the documented fixes.
- Independent reruns: cargo test --offline = 27/27 pass (19+2+6,
  0 warnings); FRESH-target offline release build PASS (52.8s);
  /tmp/stage3.py 6/6 fixtures green (open/ver4/persist/scan/idempotent,
  FK=0, schema diffs=0, integrity ok; verify_rc=3 on data fixtures =
  expected dangling /data refs); fresh-vault CLI verify PASS +
  PRAGMA foreign_key_check empty; Stage 6 spot-rerun corroborates
  recorded numbers (medium j1 4,223ms vs recorded 3,938ms -- same
  ballpark under different load; exact counts; sublinear scaling
  reproduced).
- Stub safety (audit item 6): repo tracks NO vendor dir, NO .cargo
  config, NO path= overrides -- production builds resolve real crates
  from crates.io normally. `cargo tree --target x86_64-unknown-linux-gnu`
  contains zero windows-sys/hermit-abi/windows-link entries; reverse-dep
  queries on the Linux graph print nothing; fresh-target build compiled
  no stub artifacts. The 3 resolution-only stubs exist solely in this
  sandbox's /tmp/vendor, referenced only by the uncommitted sandbox
  CARGO_HOME config. They cannot silently enter a supported build.
- Hygiene (audit item 7): tracked tree contains no target/, vaults,
  keys, logs, or outputs; record_parser.exe pre-exists in baseline
  61e0bd3 (not added by this work); secret-pattern scan of the full
  diff = clean; `grep -rn unsafe src/ tests/` = none.
- Audit hardening applied: tests/migration_e2e.rs now also asserts
  explicit index-set equality (name, tbl_name) between upgraded and
  fresh schemas -- previously asserted there were tables +
  record_index columns only, with full schema diffs living solely in
  the ephemeral /tmp harness. Reran: 2 passed. (Test-only change; the
  acceptance report's convergence claim is unchanged and now durable.)
- Observation, no fix (pre-existing, loud-not-silent): a DB-write
  failure on the hash-error INSERT inside run_scan's change-detection
  loop aborts the scan via `?`, leaving the job in state 0
  (running/interrupted, finished_at NULL) -- recoverable by rescan
  (resume() selects state != 1), and the CLI reports the error. Not a
  regression introduced by this branch (same propagation pattern as
  baseline).
- Acceptance-report accuracy (audit item 8): classifications hold up
  against fresh evidence; benchmark figures are honest single-run
  measurements (corroborated within load variance); Unverified/Blocked
  items remain exactly as stated.
- VERDICT: PASS. PR description prepared for the user; PR NOT opened
  (awaiting explicit authorization).

### Post-PR update — sensitive-value retention reversed (user direction)
PR #1 opened on user authorization. User then directed: passwords must be
kept EXACTLY (case-sensitive, special characters) -- the prior default
(hash-only storage + always-[REDACTED] output) discarded the exact value
from the vault (originals untouched throughout). Changes:
- Default flipped: sensitive values retained encrypted at rest
  (ScanConfig default true; scan/classify resolve
  `store_secrets || !no_store_secrets` with new --no-store-secrets opt-out;
  import inherits the default). Meta seed + per-scan meta now '1'.
- Exact display: search::query_records takes the vault key and decrypts
  dictionary rows for display (hash-only legacy rows stay [REDACTED]);
  export category cells redact only under --redact (was: sensitive always
  redacted, contradicting its own --redact flag semantics); content
  search no longer replaces sensitive values (line verbatim).
- Backfill: upsert_field is now an INSERT ... ON CONFLICT DO UPDATE with
  COALESCE fills, so reprocessing/reclassifying a legacy hash-only row
  populates display/encryption without disturbing retained rows.
- ALSO FIXED (found by the new full-suite run): ControlState refresh
  stamped its 400ms throttle at query START, so pollers arriving during
  an in-flight refresh early-returned stale state (producer could submit
  after cancel recorded; flaky cancel_before_start_empty_queue under
  parallel load). Throttle now stamps at APPLY time; pollers during an
  in-flight refresh query themselves. Test assertions unchanged (exact);
  pipeline suite 9/9 stress runs pass. Production impact: cancel/pause
  observability latency tightened to the documented bound.
- New e2e password_preserved_exactly (case/specials exact in DB/export/
  search/content-search; --no-store-secrets and --redact legs; legacy
  backfill leg). Manual smoke verified the same legs beforehand.
- README Security/export/storage sections rewritten to the new default.
- Suite: 19 unit + 2 migration + 7 regression e2e = 28 passed.
  (Env note: /tmp wiped again at session start; toolchain + 71-crate
  vendor rebuilt from GitHub per locked versions, incl. dtolnay/* repo
  remaps and smallvec/smallvec, BurntSushi/rust-csv renames.)

### Next task
PR #1 open for user Windows local testing (genuine Windows build +
runtime smoke still pending on their machine). Remaining Unverified/
Blocked items unchanged: Windows offline build/runtime, Rust 1.63,
original-incident root cause.

### Update 2026-12-16 (later session): PR #1 merged; user Windows verification PASS

- PR #1 MERGED by user (merge commit `adfd5c8` on `main`).
- User built and tested on genuine Windows twice: PASS, 28/28 suite
  (real `windows-sys 0.61.2` graph -- not the sandbox stubs). The
  "Windows runtime Unverified" and "Windows offline build Blocked"
  items from Stage 8 are CLOSED for the user's environment (a Windows
  build with network/crates.io access + MSVC std works); the sandbox
  offline cross-build remains impossible here and is irrelevant.
- One warning on their build (`unused_mut` in
  ControlState::refresh snapshot block) -- removed, committed/pushed
  `1b92aba`, 0 warnings.

### Update 2026-12-16 (later session): scan speed controls + export consolidation

User direction: (a) adjustable worker count + max-processing-speed control
for scans; (b) exports must have exactly ONE column per category (no
`url_2`, `url_3`, ... overflow columns).

#### Bottleneck found (inspection, then confirmed by benchmarks)
`archive::put_content` ran the WHOLE body -- file hash, candidate read/compare,
block compression, `.blk` temp write -- under the single global DB mutex.
Default scans are Archive mode (`apply_path_policy` upgrades reference-only
when paths are dropped), so the path was always hot; parallelism past ~2 was
flat (baseline 300k corpus: j1=50.78s, j2=36.95s, j4=38.57s hybrid).
Also confirmed: `export.rs` emitted `cat_2`, `cat_3`... columns per
category occurrence.

#### Changes (commit `2b7ccb7`, 7 files +786/-208)
- `src/archive.rs`: split `put_content` into lock-free `prepare_blocks`
  (hash/read/compress/write temp `.blk`) + short locked SQL commit
  (`put_content_parallel`), with a race loop (re-fetch candidates and
  retry if another worker inserted the same content first; discard temp).
  New content's `.blk` is published by atomic rename; the temp is discarded
  when the content already exists (dedup preserved exactly).
- `src/ingest.rs`: `DictCache` skips repeat field-dictionary SQL after first
  encounter per (category,value-hash) per worker (first encounter still runs
  the real upsert, so encrypted-value backfill semantics are preserved);
  `upsert_field` collapsed to a single `INSERT ... ON CONFLICT ... RETURNING
  id`; aggregate token-bucket `RateLimiter` (<=50ms sleep slices,
  cancellable) behind new `ScanConfig.rate_limit_per_sec` (0 = unlimited).
- `src/main.rs`: scan `import` share `-j/--threads N` (visible alias
  `--workers`); new `--rate-limit <N>` (records/sec, 0 = unlimited; rejected
  with `import`, which has no such flag by design -- import uses defaults).
- `src/pipeline.rs`: workers `0` now means ALL cores
  (`available_parallelism`, fallback 4; explicit values clamped to 1024).
- `src/export.rs`: exactly one column per category present in the result
  (requested `cat_N` folds to base `cat`, deduped); cell = values in row
  order with exact duplicates removed, joined `" | "`; user-requested
  column order preserved; `--redact` applies per value.
- Tests: 2 new e2e -- `export_single_column_per_category`,
  `rate_limit_caps_throughput` (4000 rec @ 1000/s asserts >=1.5s wall).
- Pre-existing bug fixed in passing: duplicate EMPTY files in archive mode
  errored "No such file or directory" (baseline reproduced it -- not a
  regression from this work). `equals_candidate` now treats two 0-byte
  candidates as byte-equal (`reference_path==""` no longer falls through
  to `files_equal("")`); verify PASS afterwards.

#### Evidence (release binary, 2-core sandbox, 300,000-record corpus)
- Baseline: hybrid j1=50.78 j2=36.95 j4=38.57s; reference j1=46.73 j2=38.44
  j4=37.64s. New: hybrid j1=40.06 j2=31.06 j4=31.09s; reference j2=30.37s
  (~16-19% faster j1/j2; main wins = real multicore scaling where j4 was
  previously flat/worse, + all-cores default).
- Equivalence gauntlet vs baseline binary on identical corpora: PASS --
  `content_objects` (100 rows), `archive_blocks` (500), `.blk` bytes,
  `source_files` identical; `field_dictionary` per-category counts and
  display multisets equal (per-row `value_hash` is keyed per-vault, so
  cross-vault raw hash comparison is meaningless); CSV values equal under
  the consolidation rule (base cell = old `url` + `url_2`... joined
  `" | "`, deduped); header unique, no `_N` columns; XLSX single column.
- Race stress: 60 identical files x 2000 lines converge to ref_count=60,
  `verify` PASS. Cancel remains prompt. Default-workers run exact.
- Rate limit measured: 10k records @1000/s = 9.2s, @200/s = 49.1s,
  unlimited = 0.7s; record counts exact in all cases.
- Full suite: 30/30 PASS (19 unit + 2 migration + 9 e2e), 0 warnings.

#### Design notes / honest limits
- Rate limiting throttles record processing (token per record, aggregate
  across workers); discovery/hashing of unchanged files is not throttled
  (there is nothing to throttle -- no records are produced). On a fully
  unchanged corpus `--rate-limit` has no observable effect.
- Writer coalescing (larger commit batches) was re-investigated and again
  NOT adopted: after the lock-free preparation the remaining lock hold is
  short SQL only; coalescing would trade cancellation responsiveness and
  durability granularity for unmeasured gain.

### Update 2026-12-16 (later session): complete command reference documentation

`COMMAND_REFERENCE.md` (1157 lines) added and linked from README:
every command's VERBATIM `--help` text (captured from the built release
binary, verified byte-identical for root and all 17 subcommands) plus a
per-setting table (syntax, default, effect) sourced from the code --
including globals (`--vault` resolution order, `DATAVAULT_HOME`,
`DATAVAULT_TRACE`), exit codes (0 ok / 1 runtime / 2 usage / 3 verify
FAIL), storage modes + path-policy upgrade, the 18 field categories,
job states, vault meta keys, per-command behaviour side effects
(search filter semantics and output formats, stats JSON keys, verify
exit-code triggers, backup/restore file semantics, `--integrity` being
a no-op, `--compact` == `--vacuum`, `classify --limit` head-of-table
window), and a vault-layout appendix. Two documentation errors caught
and fixed during verification: there is NO `--category` alias for
`--type` (clap rejects it -- only `--type` exists), and
`datavault help --help` is a clap error (the `help` subcommand prints
root help and takes an optional subcommand name).

### Current state / open items
- Branch `arena/59d58ca1-record-parser`: HEAD = `2b7ccb7` (speed/export)
  + docs commit on top; pushed. `main` = `adfd5c8` (PR #1 merge).
- Suite: 30/30 PASS locally. User-side Windows build of THIS branch not
  yet run (previous Windows PASS was pre-speed/export code) -- recommend
  a Windows rebuild + `cargo test` + quick scan/export/rate-limit smoke.
- Unverified (unchanged): original "206 discovered, 0 indexed" incident
  root cause (never reproduced; `DATAVAULT_TRACE=1` retained); Rust 1.63
  compilation.
- Documented incomplete (unchanged): archive-only full-text content
  search (no stored paths to grep -- use `--keep-source-paths` + reference
  mode); PostgreSQL; full rg.exe compatibility; export materialises the
  full result set in memory.

### Update 2026-12-16 (later session): v1.0.0 release

- User updated their Windows clone to `cdc5cae` (discarded their local
  duplicate of the `1b92aba` one-liner, then checkout+pull): release
  build compiled, **30/30 tests pass on genuine Windows**, `--version`
  clean, `scan --help` shows `--workers` alias + `--rate-limit`.
  The speed/export branch is now Windows-verified end to end.
- Version bumped 0.1.0 -> 1.0.0 (Cargo.toml; Cargo.lock root-package
  entry only, header restored to v3). COMMAND_REFERENCE.md version
  strings updated; root/version help blocks re-verified byte-identical
  against the rebuilt binary.
- DOC BUG FOUND + fixed during release checks: the `help` section's
  code fence was never closed (a splice-script error when the section
  was corrected in the docs session), so the Settings table and
  Appendix header rendered inside the code block. Fence pairing scan
  now: 44 fences alternating, 22 text blocks, root help verbatim x2.
  (Present in committed 33dcc56; fixed pre-release.)
- Release process: PR from arena/59d58ca1-record-parser to main,
  merge commit, tag `v1.0.0` on the merge commit, GitHub Release with
  Linux x86_64 binary asset. Suite re-verified pre-commit: 30/30.

### Update 2026-12-19 (performance session): toolchain rebuilt, perf pass verified

- Toolchain recipe re-validated end to end (sandbox has no rustc; apt broken;
  static.rust-lang.org / crates.io blocked): `pip download rustc-bin==1.100.1
  rustc-bin-driver==1.100.1 rustc-bin-llvm==1.100.1 --no-deps` → extract to
  `/tmp/rustenv` (layout `rust/bin/{cargo,rustc,rustdoc}` + `rust/lib/
  librustc_driver-*.so`), `chmod +x rust/bin/*`, then per shell:
  `export PATH=/tmp/rustenv/rust/bin:$PATH CARGO_HOME=/tmp/cargohome`
  `RUSTFLAGS="-C linker=cc -C link-self-contained=no -C link-arg=-fuse-ld=bfd"`.
  `/tmp/cargohome/config.toml` maps crates-io → `directory = "/tmp/vendor"`
  (71 crates vendored from GitHub tarballs; `/tmp/vendor.py` is the fetcher —
  EXPLICIT repo map, by-date fallback iterating branches for backport lines
  like allocator-api2 `rust_1.89_patch_for_0.2`, every `.cargo-checksum.json`
  carries `"package": <lock sha256>`).
- Cargo.lock: **walkdir + same-file removed by hand** (custom BFS walk in
  walk.rs replaced walkdir; manifest dep dropped too). Hand-edit is the
  intended state — cargo never rewrote the lock this session (still v3).
  If cargo ever rewrites it (v4/stub graph), `git checkout -- Cargo.lock`
  before committing and re-apply the walkdir/same-file/edge prune by hand.
- Warning-free: `cargo check --offline` 0 warnings (removed dead `is_hidden`,
  superseded `put_content`, and the `ident`/`hex`/`opaque` regex fields —
  ASCII fast paths are behavior-identical for those classes).
- `cargo test --offline`: **30/30** (19 unit + 2 migration + 9 regression),
  0 warnings. Bug found & fixed during suite: query_records needed_ids used
  tuple index 7 (norm_fp) instead of 6 (field_data) — export lost all field
  values; pinned by export tests.
- Perf work (see README "Performance"): rayon discovery/hashing/analysis,
  put_content_parallel for migrate, parallel verify, chunked+grouped metadata
  search decrypt, rayon content search, parallel export rendering, WAL/NORMAL
  pragmas + RAM-scaled cache, thread-local SHA-256, line/regex fast paths,
  LTO release profile, parallel stats index probes. Benchmarked vs unmodified
  worktree at same commit: fresh scan −22..−39%, content search −45%, verify
  −36%, metadata search window 6.1×, exports byte-identical content.
- Known remaining: GPU unused; `Arc<Mutex<Connection>>` main-path
  serialization kept (storage model intact); stats probes IO-bound on slow
  disks (parallel helps on NVMe).

## Update 2026-12-19: intra-file parallel analysis (chunked pass)

- **Feature:** `ScanConfig.chunk_bytes` (env `DATAVAULT_CHUNK_BYTES`, default
  33554432, `0` disables) read inside `ScanConfig::default`, so
  `build_scan_config`/resume/import inherit it with no CLI or help-text
  change (19/19 embedded `--help` blocks stay byte-identical;
  POWERSHELL_REFERENCE untouched). `process_file` branches:
  `serial_line_pass` (the original loop, verbatim) vs `chunked_line_pass`
  when `file_size > chunk_bytes`.
- **Design:** `find_chunk_ranges` does one sequential pre-pass (4 MiB
  buffer), splitting after an LF once `after - chunk_start >= target`, and
  computes per-range `first_line`/`expected_lines` from LF counts so line
  numbers reproduce serial `read_until` counting exactly (empty lines and an
  unterminated final line included). Each range runs `analyze_chunk` on a
  rayon worker (seek + `take(end-start)`, same trim/utf8-lossy/empty-skip/
  oversized gate/analysis as serial); batches flow over `sync_channel(8)` to
  a single assembler (`insert_chunk_stream`) in arrival order — the same
  run-to-run nondeterminism cross-file insertion already has — with
  `wait_if_paused`, rate limiting, and `insert_batch` reused unchanged.
  Memory is bounded (8 in-flight batches + one per worker). Progress bytes
  sum to the file size; `line_count` comes from the pre-pass.
- **Bug caught by the parity test:** `analyze_chunk` initially never sent
  the final partial batch (< `batch_size` drafts per chunk were dropped —
  3,928 of 51,428 records on the test corpus). Fixed by flushing the
  remainder before `Done`, mirroring the serial tail flush.
- **Verification:** `cargo check --offline` 0 warnings; `cargo test
  --offline` **31/31** (19 unit + 2 migration + 10 regression; new
  `chunked_analysis_parity_with_serial` scans a 60k-line/3.6 MB mixed file
  — text, binary junk, empties, CRLF, UTF-8, duplicates — with
  `DATAVAULT_CHUNK_BYTES=65536` (~55 chunks) vs `0` and asserts exact
  `line_count`, equal record counts, byte-identical sorted exports modulo
  record_id, and verify PASS on both vaults).
- **Benchmark (release, 2-vCPU sandbox):** single dense 512 MB file
  (4,678,441 lines): serial (`=0`) 328 s vs chunked (32 MiB, 16 ranges)
  254 s (−23%); SQL `EXCEPT` in both directions over
  (line, offset, length, exact_fp, norm_fp, classification, confidence,
  status): 0 differing rows; jobs `records_done` equal.
- **Environment rebuild:** `/tmp` was wiped mid-task; toolchain restored via
  pip wheels (rustc/cargo 1.100.1) and all **69** Cargo.lock registry crates
  re-vendored from codeload (crates.io API blocked). The validated recipe —
  wheels, unzip layout, `CARGO_HOME` source-replacement config, RUSTFLAGS,
  and the offline cargo commands — is committed as `BUILD_RECIPE.md`.
