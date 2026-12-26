-- DataVault schema, version 5 (current).
--
-- Fresh databases are created directly at this shape (db::init_schema sets
-- schema_version = 5 after executing this file). Databases created by older
-- builds are upgraded through 002/003/004 plus the table rebuilds in
-- db::migrate_v3 / db::migrate_v4.
--
-- Column inventory is derived from every SQL statement in src/*.rs:
--   meta                    vault key/value configuration
--   content_objects         deduplicated payloads (one row per unique file)
--   archive_blocks          64 KiB compressed blocks of stored payloads
--   source_files            one row per ingested path (or HMAC path id)
--   classification_dictionary  (classification, tags) -> id
--   field_dictionary        (category, value_hash) -> display/encrypted value
--   record_index            one row per recognised line, fields packed in
--                           field_data (see util::pack_fields)
--   processing_jobs         persistent scan job lifecycle + counters
--   processing_errors       per-file failure record (never silent)
--   storage_statistics      snapshots written by `stats --persist`
--   report_statistics       canonical JSON snapshots written by `report --persist`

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

CREATE TABLE IF NOT EXISTS report_statistics (
    id          INTEGER PRIMARY KEY,
    captured_at INTEGER NOT NULL,
    payload     TEXT NOT NULL
);

-- Indexes. Names use the idx_ prefix because stats.rs accounts index bytes
-- by dropping idx_% indexes on a scratch copy.
CREATE INDEX IF NOT EXISTS idx_ri_source ON record_index(source_id);
CREATE INDEX IF NOT EXISTS idx_ri_exact ON record_index(exact_fp);
CREATE INDEX IF NOT EXISTS idx_ri_norm ON record_index(norm_fp);
CREATE INDEX IF NOT EXISTS idx_ri_class ON record_index(class_id);
CREATE INDEX IF NOT EXISTS idx_cd_classification ON classification_dictionary(classification);
CREATE INDEX IF NOT EXISTS idx_sf_fingerprint ON source_files(fingerprint);
CREATE INDEX IF NOT EXISTS idx_co_fingerprint ON content_objects(fingerprint);
CREATE INDEX IF NOT EXISTS idx_ab_content ON archive_blocks(content_id, ordinal);
CREATE INDEX IF NOT EXISTS idx_pe_job ON processing_errors(job_id);
