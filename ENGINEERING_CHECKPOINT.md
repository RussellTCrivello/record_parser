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
