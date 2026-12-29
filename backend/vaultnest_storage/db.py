"""SQLite metadata database helpers for users, sessions, and file records."""

from __future__ import annotations

import os
import secrets
import sqlite3
from pathlib import Path

SCHEMA = Path(__file__).with_name("schema.sql")
# Read once at import time so connect() does not re-read schema.sql from disk.
SCHEMA_SQL = SCHEMA.read_text(encoding="utf-8")


def _ensure_private_file(path: Path) -> None:
    """Create a regular file with 0600 permissions (refusing symlinks) or chmod it."""
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)


def connect(storage_dir: Path) -> sqlite3.Connection:
    """Open the database, creating it and its tables if needed."""
    storage_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    db_path = storage_dir / "vaultnest.db"
    # Pre-create with 0600 so the DB is never world-readable even briefly.
    _ensure_private_file(db_path)
    # timeout waits in SQLite when another process/bucket commits concurrently.
    conn = sqlite3.connect(db_path, timeout=5.0)
    try:
        conn.row_factory = sqlite3.Row  # lets you write row["file_id"]
        # Foreign keys default to OFF per SQLite connection; always enforce them.
        conn.execute("PRAGMA foreign_keys = ON;")
        # WAL allows concurrent reads during writes; FULL preserves crash durability.
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        conn.executescript(SCHEMA_SQL)
        # Restrict WAL/SHM sidecar files if SQLite created them under a looser umask.
        for suffix in ("-wal", "-shm"):
            sidecar = storage_dir / f"vaultnest.db{suffix}"
            if sidecar.exists():
                os.chmod(sidecar, 0o600)
        return conn
    except BaseException:
        conn.close()
        raise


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
) -> None:
    """Add one file's record owned by owner_id."""
    with conn:  # saves on success, undoes on error
        conn.execute(
            """
            INSERT INTO files (
                file_id, owner_id, stored_size, sha256, meta_size, meta_sha256, uploaded_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (file_id, owner_id, stored_size, sha256, meta_size, meta_sha256, uploaded_at),
        )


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
