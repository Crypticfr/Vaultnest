"""Connect to the SQLite metadata database."""
import os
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
    """Open the database, creating it and its table if needed."""
    storage_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    db_path = storage_dir / "vaultnest.db"
    # Pre-create with 0600 so the DB is never world-readable even briefly.
    _ensure_private_file(db_path)
    # timeout waits in SQLite when another process/bucket commits concurrently.
    conn = sqlite3.connect(db_path, timeout=5.0)
    try:
        conn.row_factory = sqlite3.Row  # lets you write row["file_id"]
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


def insert_file(conn: sqlite3.Connection, file_id: str, stored_size: int,
                sha256: str, meta_size: int, meta_sha256: str,
                uploaded_at: str) -> None:
    """Add one file's record."""
    with conn:  # saves on success, undoes on error
        conn.execute(
            """
            INSERT INTO files (
                file_id, stored_size, sha256, meta_size, meta_sha256, uploaded_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (file_id, stored_size, sha256, meta_size, meta_sha256, uploaded_at),
        )

def list_files(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    """Return every file record, oldest first."""
    return conn.execute("SELECT * FROM files ORDER BY uploaded_at").fetchall()


def find_file(conn: sqlite3.Connection, file_id: str) -> sqlite3.Row | None:
    """Return one record, or None if it doesn't exist."""
    return conn.execute(
        "SELECT * FROM files WHERE file_id = ?", (file_id,)
    ).fetchone()


def delete_file(conn: sqlite3.Connection, file_id: str) -> bool:
    """Delete one record. Return False if there was nothing to delete."""
    with conn:
        cursor = conn.execute("DELETE FROM files WHERE file_id = ?", (file_id,))
    return cursor.rowcount == 1