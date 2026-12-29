"""Connect to the SQLite metadata database."""
import sqlite3
from pathlib import Path

SCHEMA = Path(__file__).with_name("schema.sql")


def connect(storage_dir: Path) -> sqlite3.Connection:
    """Open the database, creating it and its table if needed."""
    storage_dir.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(storage_dir / "vaultnest.db")
    conn.row_factory = sqlite3.Row  # lets you write row["file_id"]
    conn.executescript(SCHEMA.read_text())
    return conn

def insert_file(conn: sqlite3.Connection, file_id: str, stored_size: int,
                sha256: str, meta_size: int, meta_sha256: str,
                uploaded_at: str) -> None:
    """Add one file's record."""
    with conn:  # saves on success, undoes on error
        conn.execute(
            "INSERT INTO files VALUES (?, ?, ?, ?, ?, ?)",  # 1. put the placeholders here
            (file_id, stored_size, sha256, meta_size, meta_sha256, uploaded_at),                             # 2. put the six values here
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