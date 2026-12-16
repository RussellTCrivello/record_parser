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

CREATE INDEX IF NOT EXISTS idx_ri_source ON record_index(source_id);
CREATE INDEX IF NOT EXISTS idx_ri_exact ON record_index(exact_fp);
CREATE INDEX IF NOT EXISTS idx_ri_norm ON record_index(norm_fp);
CREATE INDEX IF NOT EXISTS idx_ri_class ON record_index(class_id);
CREATE INDEX IF NOT EXISTS idx_cd_classification ON classification_dictionary(classification);
CREATE INDEX IF NOT EXISTS idx_sf_fingerprint ON source_files(fingerprint);
CREATE INDEX IF NOT EXISTS idx_co_fingerprint ON content_objects(fingerprint);
CREATE INDEX IF NOT EXISTS idx_ab_content ON archive_blocks(content_id, ordinal);
CREATE INDEX IF NOT EXISTS idx_pe_job ON processing_errors(job_id);
