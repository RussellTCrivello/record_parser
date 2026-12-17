-- v2 -> v3: packed record fields.
-- Creates the dictionary tables used by the packed field_data encoding.
-- The record_index columns (class_id, category_mask, field_data) are added
-- by db::migrate_v3 behind column_exists checks, because plain
-- ALTER TABLE ... ADD COLUMN fails when a column is already present and the
-- pre-v3 column inventory varies between early builds.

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
    ref_count  INTEGER NOT NULL DEFAULT 0,
    UNIQUE (category, value_hash)
);
