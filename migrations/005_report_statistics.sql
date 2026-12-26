-- v4 -> v5: persistent analytics report snapshots.
--
-- The payload is always canonical JSON produced by `datavault report`, even
-- when the command displays Markdown, text, or tidy CSV. Keeping the complete
-- snapshot preserves detail sections without adding a second normalized
-- analytics schema or any new runtime dependency.

CREATE TABLE IF NOT EXISTS report_statistics (
    id         INTEGER PRIMARY KEY,
    captured_at INTEGER NOT NULL,
    payload    TEXT NOT NULL
);
