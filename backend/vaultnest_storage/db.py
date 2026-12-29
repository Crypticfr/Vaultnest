"""SQLite metadata database helpers for users, sessions, and file records."""

from __future__ import annotations

import os
import re
import secrets
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

SCHEMA = Path(__file__).with_name("schema.sql")
# Read once at import time so init_db() does not re-read schema.sql from disk.
SCHEMA_SQL = SCHEMA.read_text(encoding="utf-8")
SCHEMA_VERSION = 2
_HEX_ID_RE = re.compile(r"^[0-9a-f]{32}\Z")

_AUTH_TABLES_SQL = """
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

CREATE TABLE IF NOT EXISTS server_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;
"""


class MigrationError(RuntimeError):
    """Raised when a database cannot be safely migrated to SCHEMA_VERSION."""


def _ensure_private_file(path: Path) -> None:
    """Create a regular file with 0600 permissions (refusing symlinks) or chmod it."""
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)


def _chmod_sidecars(storage_dir: Path) -> None:
    """Restrict WAL/SHM sidecar files if SQLite created them under a looser umask."""
    for suffix in ("-wal", "-shm"):
        sidecar = storage_dir / f"vaultnest.db{suffix}"
        if sidecar.exists():
            os.chmod(sidecar, 0o600)


def _set_user_version(conn: sqlite3.Connection, version: int) -> None:
    conn.execute(f"PRAGMA user_version = {int(version)}")
    conn.commit()


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
        (name,),
    ).fetchone()
    return row is not None


def _table_columns(conn: sqlite3.Connection, name: str) -> set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({name})").fetchall()}


def _migrate_v1_files_table(
    conn: sqlite3.Connection,
    *,
    legacy_owner_id: str | None,
) -> None:
    """Upgrade a pre-versioned v1 files table (no owner_id) to v2."""
    row_count = int(conn.execute("SELECT COUNT(*) FROM files").fetchone()[0])
    if row_count == 0:
        conn.execute("DROP TABLE files")
        conn.executescript(SCHEMA_SQL)
        _set_user_version(conn, SCHEMA_VERSION)
        return

    if legacy_owner_id is None:
        raise MigrationError(
            f"Legacy database contains {row_count} file record(s) without an owner_id. "
            "Re-run migration with an explicit --owner <user-id>."
        )
    if not _HEX_ID_RE.match(legacy_owner_id):
        raise MigrationError(
            "legacy_owner_id must be 32 lowercase hexadecimal characters."
        )

    # Ensure auth/meta tables exist so we can verify the target owner before
    # altering the legacy files table.
    conn.executescript(_AUTH_TABLES_SQL)
    owner_exists = conn.execute(
        "SELECT 1 FROM users WHERE user_id = ?",
        (legacy_owner_id,),
    ).fetchone()
    if owner_exists is None:
        raise MigrationError(
            f"Owner account {legacy_owner_id} does not exist in users; "
            "create the account before migrating legacy file records."
        )

    # SQLite forbids toggling foreign_keys inside an open transaction.
    conn.execute("PRAGMA foreign_keys = OFF;")
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                """
                CREATE TABLE files_new (
                    file_id     TEXT PRIMARY KEY CHECK (length(file_id) = 32 AND file_id NOT GLOB '*[^0-9a-f]*'),
                    owner_id    TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
                    stored_size INTEGER NOT NULL CHECK (stored_size > 0),
                    sha256      TEXT NOT NULL CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
                    meta_size   INTEGER NOT NULL CHECK (meta_size > 0),
                    meta_sha256 TEXT NOT NULL CHECK (length(meta_sha256) = 64 AND meta_sha256 NOT GLOB '*[^0-9a-f]*'),
                    uploaded_at TEXT NOT NULL
                ) STRICT
                """
            )
            conn.execute(
                """
                INSERT INTO files_new (
                    file_id, owner_id, stored_size, sha256, meta_size, meta_sha256, uploaded_at
                )
                SELECT file_id, ?, stored_size, sha256, meta_size, meta_sha256, uploaded_at
                FROM files
                """,
                (legacy_owner_id,),
            )
            conn.execute("DROP TABLE files")
            conn.execute("ALTER TABLE files_new RENAME TO files")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_files_owner_uploaded "
                "ON files(owner_id, uploaded_at)"
            )
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            conn.commit()
        except BaseException:
            if conn.in_transaction:
                conn.rollback()
            raise
    finally:
        conn.execute("PRAGMA foreign_keys = ON;")

    violations = conn.execute("PRAGMA foreign_key_check").fetchall()
    if violations:
        raise MigrationError(f"Foreign key check failed after migration: {violations}")


def _init_or_migrate(
    conn: sqlite3.Connection,
    *,
    legacy_owner_id: str | None,
) -> None:
    """Create schema or migrate an existing database up to SCHEMA_VERSION."""
    version = int(conn.execute("PRAGMA user_version").fetchone()[0])
    if version == SCHEMA_VERSION:
        return
    if version > SCHEMA_VERSION:
        raise MigrationError(
            f"Database schema version {version} is newer than supported version {SCHEMA_VERSION}."
        )
    if version != 0:
        raise MigrationError(f"Unsupported database schema version: {version}.")

    if not _table_exists(conn, "files"):
        conn.executescript(SCHEMA_SQL)
        _set_user_version(conn, SCHEMA_VERSION)
        return

    columns = _table_columns(conn, "files")
    if "owner_id" not in columns:
        _migrate_v1_files_table(conn, legacy_owner_id=legacy_owner_id)
        return

    # Pre-versioned v2 database (files already includes owner_id).
    conn.executescript(SCHEMA_SQL)
    violations = conn.execute("PRAGMA foreign_key_check").fetchall()
    if violations:
        raise MigrationError(f"Foreign key check failed on existing database: {violations}")
    _set_user_version(conn, SCHEMA_VERSION)


def init_db(storage_dir: Path, *, legacy_owner_id: str | None = None) -> Path:
    """Initialize storage_dir and vaultnest.db, apply WAL + 0600 mode, and migrate schema.

    Call once at application startup or CLI migration rather than on every
    per-request connection.
    """
    storage_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    db_path = storage_dir / "vaultnest.db"
    # Pre-create with 0600 so the DB is never world-readable even briefly.
    _ensure_private_file(db_path)
    conn = sqlite3.connect(db_path, timeout=5.0)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        # WAL allows concurrent reads during writes; FULL preserves crash durability.
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        _init_or_migrate(conn, legacy_owner_id=legacy_owner_id)
        _chmod_sidecars(storage_dir)
    finally:
        conn.close()
    return db_path


def connect(storage_dir: Path) -> sqlite3.Connection:
    """Open an already-initialized database without re-running DDL or chmod checks.

    Uses SQLite URI mode=rw so an uninitialized path fails cleanly instead of
    silently creating an empty world-readable file.
    """
    db_path = Path(os.path.abspath(storage_dir / "vaultnest.db"))
    conn = sqlite3.connect(f"{db_path.as_uri()}?mode=rw", uri=True, timeout=5.0)
    try:
        conn.row_factory = sqlite3.Row  # lets you write row["file_id"]
        # Foreign keys and synchronous durability are per-connection settings.
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA synchronous=FULL;")
        return conn
    except BaseException:
        conn.close()
        raise


@contextmanager
def write_transaction(conn: sqlite3.Connection) -> Iterator[None]:
    """Run an atomic SQLite write transaction using BEGIN IMMEDIATE.

    Serializes concurrent writers (such as quota checks + inserts across
    different file IDs) inside SQLite with no Python busy-waiting.
    """
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
    except BaseException:
        if conn.in_transaction:
            conn.rollback()
        raise
    else:
        conn.commit()


def get_or_create_server_secret(conn: sqlite3.Connection, key: str) -> bytes:
    """Fetch a persisted random 32-byte server secret, generating it once if absent."""
    row = conn.execute("SELECT value FROM server_meta WHERE key = ?", (key,)).fetchone()
    if row is not None:
        return bytes.fromhex(row["value"])
    secret_hex = secrets.token_hex(32)
    with conn:
        conn.execute(
            "INSERT OR IGNORE INTO server_meta (key, value) VALUES (?, ?)",
            (key, secret_hex),
        )
    row = conn.execute("SELECT value FROM server_meta WHERE key = ?", (key,)).fetchone()
    assert row is not None
    return bytes.fromhex(row["value"])


def create_user(
    conn: sqlite3.Connection,
    *,
    user_id: str,
    username: str,
    auth_verifier: str,
    kdf_algorithm: str,
    kdf_opslimit: int,
    kdf_memlimit: int,
    kdf_salt: str,
    pw_wrapped_master_key: str,
    rec_wrapped_master_key: str,
    quota_bytes: int,
    created_at: str,
    updated_at: str,
) -> None:
    """Insert a new user record (storing only the Argon2id verifier of authKey)."""
    with conn:
        conn.execute(
            """
            INSERT INTO users (
                user_id, username, auth_verifier,
                kdf_algorithm, kdf_opslimit, kdf_memlimit, kdf_salt,
                pw_wrapped_master_key, rec_wrapped_master_key,
                quota_bytes, index_version, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
            """,
            (
                user_id,
                username,
                auth_verifier,
                kdf_algorithm,
                kdf_opslimit,
                kdf_memlimit,
                kdf_salt,
                pw_wrapped_master_key,
                rec_wrapped_master_key,
                quota_bytes,
                created_at,
                updated_at,
            ),
        )


def find_user_by_username(conn: sqlite3.Connection, username: str) -> sqlite3.Row | None:
    """Return a user row by normalized username, or None."""
    return conn.execute(
        "SELECT * FROM users WHERE username = ?",
        (username,),
    ).fetchone()


def find_user_by_id(conn: sqlite3.Connection, user_id: str) -> sqlite3.Row | None:
    """Return a user row by user_id, or None."""
    return conn.execute(
        "SELECT * FROM users WHERE user_id = ?",
        (user_id,),
    ).fetchone()


def get_user_used_bytes(conn: sqlite3.Connection, user_id: str) -> int:
    """Return total stored bytes (.enc + .meta.json) owned by user_id."""
    row = conn.execute(
        "SELECT COALESCE(SUM(stored_size + meta_size), 0) AS used FROM files WHERE owner_id = ?",
        (user_id,),
    ).fetchone()
    return int(row["used"]) if row is not None else 0


def create_session(
    conn: sqlite3.Connection,
    token_hash: str,
    user_id: str,
    created_at: str,
    expires_at: str,
) -> None:
    """Persist a hashed session token (never the raw bearer/cookie token)."""
    with conn:
        conn.execute(
            """
            INSERT INTO sessions (token_hash, user_id, created_at, expires_at)
            VALUES (?, ?, ?, ?)
            """,
            (token_hash, user_id, created_at, expires_at),
        )


def find_active_session(
    conn: sqlite3.Connection,
    token_hash: str,
    now_iso: str,
) -> sqlite3.Row | None:
    """Look up a non-expired session and its user in a single indexed query."""
    return conn.execute(
        """
        SELECT
            s.token_hash,
            s.expires_at,
            u.user_id,
            u.username,
            u.quota_bytes,
            u.index_version,
            u.kdf_algorithm,
            u.kdf_opslimit,
            u.kdf_memlimit,
            u.kdf_salt,
            u.pw_wrapped_master_key,
            u.rec_wrapped_master_key
        FROM sessions s
        JOIN users u ON u.user_id = s.user_id
        WHERE s.token_hash = ? AND s.expires_at > ?
        """,
        (token_hash, now_iso),
    ).fetchone()


def delete_session(conn: sqlite3.Connection, token_hash: str) -> bool:
    """Delete one session by token hash. Returns True if a session existed."""
    with conn:
        cursor = conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
    return cursor.rowcount == 1


def delete_expired_sessions(conn: sqlite3.Connection, now_iso: str) -> int:
    """Lazily remove expired sessions (called during auth writes, no background loop)."""
    with conn:
        cursor = conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now_iso,))
    return cursor.rowcount


def insert_file(
    conn: sqlite3.Connection,
    file_id: str,
    owner_id: str,
    stored_size: int,
    sha256: str,
    meta_size: int,
    meta_sha256: str,
    uploaded_at: str,
    *,
    autocommit: bool = True,
) -> None:
    """Add one file's record owned by owner_id.

    Pass autocommit=False when running inside write_transaction(conn) so the
    caller's BEGIN IMMEDIATE transaction commits or rolls back atomically.
    """
    sql = """
        INSERT INTO files (
            file_id, owner_id, stored_size, sha256, meta_size, meta_sha256, uploaded_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
    """
    params = (file_id, owner_id, stored_size, sha256, meta_size, meta_sha256, uploaded_at)
    if autocommit:
        with conn:  # saves on success, undoes on error
            conn.execute(sql, params)
    else:
        conn.execute(sql, params)


def list_files(
    conn: sqlite3.Connection,
    owner_id: str | None = None,
) -> list[sqlite3.Row]:
    """Return file records oldest first, optionally scoped to owner_id."""
    if owner_id is not None:
        return conn.execute(
            "SELECT * FROM files WHERE owner_id = ? ORDER BY uploaded_at, file_id",
            (owner_id,),
        ).fetchall()
    return conn.execute("SELECT * FROM files ORDER BY uploaded_at, file_id").fetchall()


def find_file(
    conn: sqlite3.Connection,
    file_id: str,
    owner_id: str | None = None,
) -> sqlite3.Row | None:
    """Return one record (optionally scoped to owner_id), or None if absent."""
    if owner_id is not None:
        return conn.execute(
            "SELECT * FROM files WHERE file_id = ? AND owner_id = ?",
            (file_id, owner_id),
        ).fetchone()
    return conn.execute(
        "SELECT * FROM files WHERE file_id = ?",
        (file_id,),
    ).fetchone()


def delete_file(
    conn: sqlite3.Connection,
    file_id: str,
    owner_id: str | None = None,
) -> bool:
    """Delete one record (optionally scoped to owner_id). Returns False if nothing matched."""
    with conn:
        if owner_id is not None:
            cursor = conn.execute(
                "DELETE FROM files WHERE file_id = ? AND owner_id = ?",
                (file_id, owner_id),
            )
        else:
            cursor = conn.execute("DELETE FROM files WHERE file_id = ?", (file_id,))
    return cursor.rowcount == 1
