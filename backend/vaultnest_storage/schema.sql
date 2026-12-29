CREATE TABLE IF NOT EXISTS files (
    file_id     TEXT PRIMARY KEY CHECK (length(file_id) = 32 AND file_id NOT GLOB '*[^0-9a-f]*'),
    stored_size INTEGER NOT NULL CHECK (stored_size > 0),
    sha256      TEXT NOT NULL CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
    meta_size   INTEGER NOT NULL CHECK (meta_size > 0),
    meta_sha256 TEXT NOT NULL CHECK (length(meta_sha256) = 64 AND meta_sha256 NOT GLOB '*[^0-9a-f]*'),
    uploaded_at TEXT NOT NULL
) STRICT;