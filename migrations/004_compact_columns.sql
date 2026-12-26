-- v3 -> v4: compact columns.
-- The actual column drops (content_objects.created_at,
-- source_files.modified_ns, field_dictionary.ref_count,
-- record_index.field_count / delimiter_id) are performed by the guarded
-- table rebuilds in db::migrate_v4, which only rewrite a table when the
-- legacy column is present. This file pre-creates the final index set;
-- db::migrate_v4 / db::ensure_indexes re-create indexes after any rebuild
-- that dropped its table (and therefore its indexes).
--
-- IF NOT EXISTS keeps this safe when run repeatedly or on v4-shaped tables.
--
-- The CREATE TABLE statements below are deliberate (Stage 3 finding):
-- the upgrade path previously assumed every table 004 indexes -- and
-- every table the application writes to -- already existed. A v1-shaped
-- database without archive_blocks failed to open at all ("no such
-- table: main.archive_blocks" from the index creation below), and one
-- without storage_statistics migrated but then failed `stats --persist`.
-- Creating the full v4 table set here is a no-op on complete databases
-- and makes any subset-shaped historical database upgrade-safe. Tables
-- that already exist keep their historical shape; db::migrate_v4's
-- guarded rebuilds compact them afterwards.

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS content_objects (
    id              INTEGER PRIMARY KEY,
    fingerprint     BLOB NOT NULL,
    size_bytes      INTEGER NOT NULL,
    compressed_bytes INTEGER NOT NULL DEFAULT 0,
    block_count     INTEGER NOT NULL DEFAULT 0,
    codec           INTEGER NOT NULL DEFAULT 0,
    reference_path  TEXT NOT NULL,
    ref_count       INTEGER NOT NULL DEFAULT 0,
    verified        INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS archive_blocks (
    id          INTEGER PRIMARY KEY,
    content_id  INTEGER NOT NULL REFERENCES content_objects(id),
    ordinal     INTEGER NOT NULL,
    raw_offset  INTEGER NOT NULL,
    raw_len     INTEGER NOT NULL,
    comp_offset INTEGER NOT NULL,
    comp_len    INTEGER NOT NULL,
    checksum    BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS source_files (
    id          INTEGER PRIMARY KEY,
    path        TEXT NOT NULL UNIQUE,
    fingerprint BLOB NOT NULL,
    size_bytes  INTEGER NOT NULL,
    line_count  INTEGER NOT NULL DEFAULT 0,
    mode        INTEGER NOT NULL DEFAULT 0,
    content_id  INTEGER REFERENCES content_objects(id),
    indexed_at  INTEGER NOT NULL,
    status      INTEGER NOT NULL DEFAULT 0,
    job_id      INTEGER
);

CREATE TABLE IF NOT EXISTS classification_dictionary (
    id             INTEGER PRIMARY KEY,
    classification TEXT NOT NULL,
    tags           TEXT NOT NULL,
    UNIQUE (classification, tags)
);

CREATE TABLE IF NOT EXISTS field_dictionary (
    id         INTEGER PRIMARY KEY,
    category   INTEGER NOT NULL,
    value_hash BLOB NOT NULL,
    display    TEXT,
    nonce      BLOB,
    ciphertext BLOB,
    tag        BLOB,
    UNIQUE (category, value_hash)
);

CREATE TABLE IF NOT EXISTS record_index (
    id            INTEGER PRIMARY KEY,
    source_id     INTEGER NOT NULL REFERENCES source_files(id),
    line_no       INTEGER,
    byte_offset   INTEGER NOT NULL,
    length        INTEGER NOT NULL,
    exact_fp      BLOB NOT NULL,
    norm_fp       BLOB NOT NULL,
    class_id      INTEGER NOT NULL REFERENCES classification_dictionary(id),
    category_mask INTEGER NOT NULL DEFAULT 0,
    field_data    BLOB NOT NULL DEFAULT x'',
    confidence    INTEGER NOT NULL,
    status        INTEGER NOT NULL DEFAULT 0,
    content_id    INTEGER
);

CREATE TABLE IF NOT EXISTS processing_jobs (
    id           INTEGER PRIMARY KEY,
    kind         TEXT NOT NULL,
    root         TEXT,
    mode         INTEGER,
    started_at   INTEGER NOT NULL,
    finished_at  INTEGER,
    state        INTEGER NOT NULL DEFAULT 0,
    files_seen   INTEGER NOT NULL DEFAULT 0,
    files_done   INTEGER NOT NULL DEFAULT 0,
    records_done INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS processing_errors (
    id         INTEGER PRIMARY KEY,
    job_id     INTEGER,
    path       TEXT,
    line_no    INTEGER,
    error_kind TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS storage_statistics (
    id                INTEGER PRIMARY KEY,
    captured_at       INTEGER NOT NULL,
    mode              INTEGER NOT NULL DEFAULT 0,
    input_bytes       INTEGER NOT NULL,
    db_bytes          INTEGER NOT NULL,
    archive_bytes     INTEGER NOT NULL,
    export_bytes      INTEGER NOT NULL,
    unique_files      INTEGER NOT NULL,
    unique_records    INTEGER NOT NULL,
    dedup_bytes_saved INTEGER NOT NULL,
    net_savings       INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ri_source ON record_index(source_id);
CREATE INDEX IF NOT EXISTS idx_ri_exact ON record_index(exact_fp);
CREATE INDEX IF NOT EXISTS idx_ri_norm ON record_index(norm_fp);
CREATE INDEX IF NOT EXISTS idx_ri_class ON record_index(class_id);
-- Partial index: only rows that are not ok. Keeps `search --status error`
-- off a full scan while a healthy vault stores almost no entries for it.
CREATE INDEX IF NOT EXISTS idx_ri_status ON record_index(id) WHERE status <> 0;
CREATE INDEX IF NOT EXISTS idx_cd_classification ON classification_dictionary(classification);
CREATE INDEX IF NOT EXISTS idx_sf_fingerprint ON source_files(fingerprint);
CREATE INDEX IF NOT EXISTS idx_co_fingerprint ON content_objects(fingerprint);
CREATE INDEX IF NOT EXISTS idx_ab_content ON archive_blocks(content_id, ordinal);
CREATE INDEX IF NOT EXISTS idx_pe_job ON processing_errors(job_id);
