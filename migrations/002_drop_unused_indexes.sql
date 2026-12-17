-- v1 -> v2: drop indexes that query plans do not use.
-- IF EXISTS keeps this safe on databases that never had them (the final
-- index set is (re)created by 004 and by db::ensure_indexes on open).

DROP INDEX IF EXISTS idx_ri_content;
DROP INDEX IF EXISTS idx_ri_confidence;
DROP INDEX IF EXISTS idx_ri_status;
DROP INDEX IF EXISTS idx_ri_exact_fp;
DROP INDEX IF EXISTS idx_ri_norm_fp;
DROP INDEX IF EXISTS idx_sf_content;
DROP INDEX IF EXISTS idx_sf_mode;
DROP INDEX IF EXISTS idx_co_size;
DROP INDEX IF EXISTS idx_fd_category;
DROP INDEX IF EXISTS idx_jobs_state;
