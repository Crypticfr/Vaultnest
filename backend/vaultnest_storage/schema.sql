CREATE TABLE IF NOT EXISTS users (
    user_id                TEXT PRIMARY KEY CHECK (length(user_id) = 32 AND user_id NOT GLOB '*[^0-9a-f]*'),
    username               TEXT NOT NULL UNIQUE CHECK (length(username) BETWEEN 3 AND 64 AND username NOT GLOB '*[^a-z0-9._-]*'),
    auth_verifier          TEXT NOT NULL,
    kdf_algorithm          TEXT NOT NULL CHECK (kdf_algorithm = 'argon2id13'),
    kdf_opslimit           INTEGER NOT NULL CHECK (kdf_opslimit BETWEEN 2 AND 16),
    kdf_memlimit           INTEGER NOT NULL CHECK (kdf_memlimit BETWEEN 67108864 AND 1073741824),
    kdf_salt               TEXT NOT NULL,
    pw_wrapped_master_key  TEXT NOT NULL,
    rec_wrapped_master_key TEXT NOT NULL,
    quota_bytes            INTEGER NOT NULL CHECK (quota_bytes > 0),
    index_version          INTEGER NOT NULL DEFAULT 0 CHECK (index_version >= 0),
    created_at             TEXT NOT NULL,
    updated_at             TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY CHECK (length(token_hash) = 64 AND token_hash NOT GLOB '*[^0-9a-f]*'),
    user_id    TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS files (
    file_id     TEXT PRIMARY KEY CHECK (length(file_id) = 32 AND file_id NOT GLOB '*[^0-9a-f]*'),
    owner_id    TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    stored_size INTEGER NOT NULL CHECK (stored_size > 0),
    sha256      TEXT NOT NULL CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
    meta_size   INTEGER NOT NULL CHECK (meta_size > 0),
    meta_sha256 TEXT NOT NULL CHECK (length(meta_sha256) = 64 AND meta_sha256 NOT GLOB '*[^0-9a-f]*'),
    uploaded_at TEXT NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_files_owner_uploaded ON files(owner_id, uploaded_at);

CREATE TABLE IF NOT EXISTS server_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;


CREATE INDEX IF NOT EXISTS idx_files_owner_uploaded ON files(owner_id, uploaded_at);

CREATE TABLE IF NOT EXISTS server_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;