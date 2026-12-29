"""Core VaultNest opaque blob storage operations (no CLI, no decryption).

Designed to be imported directly by a future FastAPI layer or called from cli.py.
Requires Python 3.11+.
"""

from __future__ import annotations

import errno
import fcntl
import hashlib
import hmac
import logging
import os
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO, Literal

from . import db

from .atomic import (
    BUFFER_SIZE,
    StorageError,
    cleanup_temp_file,
    copy_and_hash_stream,
    create_temp_file,
    fsync_dir,
    open_regular_file_readonly,
    publish_new_file_no_overwrite,
    read_exact_into,
    read_regular_file_bounded,
    unlink_if_exists,
    write_all,
    write_new_bytes_atomic,
)
from .validation import (
    CONTAINER_HEADER_BYTES,
    MAX_META_BYTES,
    MAX_SERVER_RECORD_BYTES,
    SHA256_REGEX,
    ServerRecord,
    validate_client_metadata,
    validate_container_header,
    validate_file_id,
    validate_server_record,
)

DEFAULT_STORAGE_DIR = Path("storage")
RECORD_SUFFIX = ".server.json"
META_SUFFIX = ".meta.json"
ENC_SUFFIX = ".enc"

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class StoragePaths:
    """Filesystem locations inside a VaultNest storage root."""

    root_dir: Path
    files_dir: Path
    records_dir: Path
    locks_dir: Path


@dataclass(frozen=True)
class GetResult:
    """Metadata returned after verified retrieval of .enc and .meta.json files."""

    file_id: str
    enc_path: Path
    meta_path: Path
    stored_size: int
    sha256: str
    meta_size: int
    meta_sha256: str


@dataclass(frozen=True)
class DeleteResult:
    """Summary of what delete_file removed for a given file ID."""

    file_id: str
    removed_record: bool
    removed_meta: bool
    removed_enc: bool

    @property
    def was_incomplete(self) -> bool:
        """True when leftover files were removed without an accompanying server record."""
        return (not self.removed_record) and (self.removed_meta or self.removed_enc)


@dataclass(frozen=True)
class RecordError:
    """Details for an invalid or unreadable entry skipped while scanning records/."""

    name: str
    code: str
    message: str


@dataclass(frozen=True)
class ImportResult:
    """Summary returned by import_legacy_records()."""

    imported: int
    skipped_duplicates: int
    errors: list[RecordError]


def get_storage_paths(storage_dir: str | Path = DEFAULT_STORAGE_DIR) -> StoragePaths:
    """Resolve storage subdirectories under storage_dir."""
    root = Path(storage_dir)
    return StoragePaths(
        root_dir=root,
        files_dir=root / "files",
        records_dir=root / "records",
        locks_dir=root / ".locks",
    )


def ensure_storage_dirs(paths: StoragePaths) -> None:
    """Create storage root, files/, records/, and .locks/ with owner-only permissions (0700)."""
    paths.root_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    paths.files_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    paths.records_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    paths.locks_dir.mkdir(parents=True, exist_ok=True, mode=0o700)


@contextmanager
def file_id_lock(paths: StoragePaths, file_id: str) -> Iterator[None]:
    """Acquire an exclusive cross-process, thread-safe flock for file_id's bucket.

    Uses fcntl.flock() on a freshly opened fd rather than lockf() so closing
    one thread's fd never drops another thread's lock inside the same process.
    Lock files are NEVER unlinked, eliminating the POSIX unlink/inode race while
    capping disk usage at 256 zero-byte files. Blocks inside the kernel with no
    busy-waiting or polling.
    """
    valid_id = validate_file_id(file_id)
    paths.locks_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock_path = paths.locks_dir / f"{valid_id[:2]}.lock"
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(lock_path, flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise StorageError(
                "INVALID_FILE",
                f"Lock file must not be a symlink: {lock_path}",
            ) from None
        raise StorageError("IO_ERROR", f"Cannot open lock file: {exc}") from exc

    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
    finally:
        os.close(fd)


def _enc_path(paths: StoragePaths, file_id: str) -> Path:
    return paths.files_dir / f"{validate_file_id(file_id)}{ENC_SUFFIX}"


def _meta_path(paths: StoragePaths, file_id: str) -> Path:
    return paths.files_dir / f"{validate_file_id(file_id)}{META_SUFFIX}"


def _utc_now_iso() -> str:
    """Return a UTC ISO-8601 timestamp ending in 'Z'."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _raise_existing_entry_error(
    paths: StoragePaths,
    file_id: str,
    conn: sqlite3.Connection | None = None,
) -> None:
    """Distinguish between a committed duplicate and leftover incomplete files."""
    if conn is not None:
        if db.find_file(conn, file_id) is not None:
            raise StorageError(
                "DUPLICATE_FILE",
                f"File ID {file_id} is already stored; refusing to overwrite.",
            )
    elif (paths.root_dir / "vaultnest.db").exists():
        with closing(db.connect(paths.root_dir)) as check_conn:
            if db.find_file(check_conn, file_id) is not None:
                raise StorageError(
                    "DUPLICATE_FILE",
                    f"File ID {file_id} is already stored; refusing to overwrite.",
                )
    if _enc_path(paths, file_id).exists() or _meta_path(paths, file_id).exists():
        raise StorageError(
            "INCOMPLETE_ENTRY",
            f"Incomplete entry for file ID {file_id}: leftover files exist without a "
            f"server record. Run delete {file_id} to clean up before re-adding.",
        )


def _verify_commit_state(
    conn: sqlite3.Connection,
    storage_dir: Path,
    file_id: str,
    owner_id: str,
) -> Literal["CONFIRMED_COMMITTED", "CONFIRMED_NOT_COMMITTED", "UNKNOWN"]:
    """Determine whether file_id is committed after an uncertain failure.

    Checks the original connection first, then opens a fresh read connection
    (only on the failure path) if the original connection is closed or broken.
    Never treats a failed lookup as 'not committed' — returns UNKNOWN so the
    caller preserves published files rather than risking irreversible data loss.
    """
    try:
        exists = db.find_file(conn, file_id, owner_id=owner_id) is not None
        return "CONFIRMED_COMMITTED" if exists else "CONFIRMED_NOT_COMMITTED"
    except sqlite3.Error:
        pass

    try:
        with closing(db.connect(storage_dir)) as fresh_conn:
            exists = db.find_file(fresh_conn, file_id, owner_id=owner_id) is not None
            return "CONFIRMED_COMMITTED" if exists else "CONFIRMED_NOT_COMMITTED"
    except (sqlite3.Error, OSError) as exc:
        logger.critical(
            "Commit state UNKNOWN for file_id=%s (owner_id=%s): "
            "cannot verify SQLite record after publishing files (%s). "
            "Preserving published files to prevent data loss.",
            file_id,
            owner_id,
            type(exc).__name__,
        )
        return "UNKNOWN"


def _rollback_published(paths: list[Path]) -> None:
    """Best-effort rollback of files published during the current failed call.

    Files are unlinked in reverse publish order and each affected parent
    directory is fsynced once.
    """
    synced_dirs: set[Path] = set()
    for file_path in reversed(paths):
        try:
            removed = unlink_if_exists(file_path, sync_dir=False)
            if removed:
                synced_dirs.add(file_path.parent)
        except OSError:
            pass
    for directory in synced_dirs:
        try:
            fsync_dir(directory)
        except OSError:
            pass


def commit_staged_enc(
    tmp_enc_path: Path,
    stored_size: int,
    enc_sha256: str,
    meta_bytes: bytes,
    storage_dir: str | Path = DEFAULT_STORAGE_DIR,
    *,
    owner_id: str,
) -> ServerRecord:
    """Atomically commit an already-synced temp .enc file (in files/) with meta_bytes.

    Used by add_file_stream() and by the streaming multipart upload handler so
    uploads are written to disk only once. Commit order is
    .enc -> .meta.json -> SQLite row, with BaseException rollback.
    """
    valid_owner = validate_file_id(owner_id)
    paths = get_storage_paths(storage_dir)
    file_id = validate_client_metadata(meta_bytes)
    meta_size = len(meta_bytes)
    meta_sha256 = hashlib.sha256(meta_bytes).hexdigest()

    dest_enc = _enc_path(paths, file_id)
    dest_meta = _meta_path(paths, file_id)

    published: list[Path] = []
    enc_handed_off = False
    committed = False
    try:
        # Hold the per-file-ID bucket lock across duplicate re-check, quota check,
        # publish, DB insert, and any rollback so a concurrent delete cannot interleave.
        with file_id_lock(paths, file_id):
            if not _db_path(paths).exists():
                raise StorageError("FILE_NOT_FOUND", "Owner account not found.")
            with closing(db.connect(paths.root_dir)) as conn:
                try:
                    # Serialize quota check + publish + INSERT across ALL file IDs
                    # inside a short SQLite BEGIN IMMEDIATE write transaction so
                    # concurrent uploads for different files cannot exceed quota.
                    # This transaction is never held during network streaming.
                    try:
                        with db.write_transaction(conn):
                            _raise_existing_entry_error(paths, file_id, conn=conn)

                            owner_row = db.find_user_by_id(conn, valid_owner)
                            if owner_row is None:
                                raise StorageError("FILE_NOT_FOUND", "Owner account not found.")

                            used_bytes = db.get_user_used_bytes(conn, valid_owner)
                            if used_bytes + stored_size + meta_size > int(owner_row["quota_bytes"]):
                                raise StorageError(
                                    "QUOTA_EXCEEDED",
                                    "Upload would exceed account storage quota.",
                                )

                            try:
                                publish_new_file_no_overwrite(
                                    tmp_enc_path, dest_enc, sync_dir=False
                                )
                            except StorageError as exc:
                                if exc.code == "FILE_EXISTS":
                                    _raise_existing_entry_error(paths, file_id, conn=conn)
                                raise
                            enc_handed_off = True
                            published.append(dest_enc)

                            # Write the client's exact .meta.json bytes (never re-serialized) so
                            # formatting, key order, and opaque fields remain bit-for-bit intact.
                            try:
                                write_new_bytes_atomic(dest_meta, meta_bytes, sync_dir=False)
                            except StorageError as exc:
                                if exc.code == "FILE_EXISTS":
                                    _raise_existing_entry_error(paths, file_id, conn=conn)
                                raise
                            published.append(dest_meta)

                            # One fsync covers both newly published entries in files/ before COMMIT.
                            fsync_dir(paths.files_dir)

                            record = ServerRecord(
                                file_id=file_id,
                                stored_size=stored_size,
                                sha256=enc_sha256,
                                meta_size=meta_size,
                                meta_sha256=meta_sha256,
                                uploaded_at=_utc_now_iso(),
                            )

                            # Insert inside the same BEGIN IMMEDIATE transaction and commit
                            # LAST so readers never see a DB row before both files exist.
                            try:
                                db.insert_file(
                                    conn,
                                    record.file_id,
                                    valid_owner,
                                    record.stored_size,
                                    record.sha256,
                                    record.meta_size,
                                    record.meta_sha256,
                                    record.uploaded_at,
                                    autocommit=False,
                                )
                            except sqlite3.IntegrityError as exc:
                                if db.find_file(conn, file_id) is not None:
                                    raise StorageError(
                                        "DUPLICATE_FILE",
                                        f"File ID {file_id} is already stored; refusing to overwrite.",
                                    ) from None
                                raise StorageError(
                                    "CORRUPT_RECORD",
                                    f"Database rejected record for file ID {file_id}: {exc}",
                                ) from exc
                    except sqlite3.OperationalError as exc:
                        msg = str(exc).lower()
                        if "locked" in msg or "busy" in msg:
                            raise StorageError(
                                "DB_BUSY",
                                "Database is temporarily busy; please retry.",
                            ) from exc
                        raise

                    # Mark committed immediately so an exception occurring after a
                    # successful DB commit never deletes the already-committed files.
                    committed = True
                    return record
                except BaseException:
                    # write_transaction already rolled back any uncommitted DB insert.
                    # Keep file_id_lock held through verification, temp cleanup, and
                    # rollback. Only unlink published files when rollback is CONFIRMED;
                    # preserve them on CONFIRMED_COMMITTED or UNKNOWN to avoid data loss.
                    if not committed:
                        if not enc_handed_off:
                            cleanup_temp_file(tmp_enc_path)
                        if published:
                            state = _verify_commit_state(
                                conn, paths.root_dir, file_id, valid_owner
                            )
                            if state == "CONFIRMED_NOT_COMMITTED":
                                _rollback_published(published)
                    raise
    except BaseException:
        # Handles errors before entering the lock (e.g., lock open failure).
        if not committed and not enc_handed_off:
            cleanup_temp_file(tmp_enc_path)
        raise


def add_file_stream(
    enc_stream: BinaryIO,
    meta_bytes: bytes,
    storage_dir: str | Path = DEFAULT_STORAGE_DIR,
    *,
    owner_id: str,
) -> ServerRecord:
    """Store an encrypted .enc binary stream and verbatim .meta.json bytes.

    Streams in a single pass with a reused 1 MiB buffer while computing SHA-256
    and validating the 25-byte container header. Avoids writing an extra temp
    copy when the caller already holds an open binary file object.
    """
    valid_owner = validate_file_id(owner_id)
    paths = get_storage_paths(storage_dir)
    file_id = validate_client_metadata(meta_bytes)

    # Fast-fail UX check before touching disk; race safety is enforced by os.link().
    _raise_existing_entry_error(paths, file_id)
    ensure_storage_dirs(paths)

    buf = bytearray(BUFFER_SIZE)
    view = memoryview(buf)
    enc_hasher = hashlib.sha256()

    tmp_enc_path: Path | None = None
    tmp_enc_handle: BinaryIO | None = None
    handed_off = False

    try:
        # Read and validate the 25-byte container header using the reused buffer
        # so the first bytes are never read twice.
        header_len = read_exact_into(enc_stream, view[:CONTAINER_HEADER_BYTES])
        validate_container_header(view[:header_len], file_id)

        tmp_enc_path, tmp_enc_handle = create_temp_file(paths.files_dir)

        header_view = view[:header_len]
        enc_hasher.update(header_view)
        write_all(tmp_enc_handle, header_view)

        remaining_bytes = copy_and_hash_stream(
            enc_stream, tmp_enc_handle, buf, view, enc_hasher
        )
        stored_size = header_len + remaining_bytes
        enc_sha256 = enc_hasher.hexdigest()

        tmp_enc_handle.flush()
        os.fsync(tmp_enc_handle.fileno())
        tmp_enc_handle.close()
        tmp_enc_handle = None

        handed_off = True
        return commit_staged_enc(
            tmp_enc_path,
            stored_size,
            enc_sha256,
            meta_bytes,
            storage_dir=storage_dir,
            owner_id=valid_owner,
        )
    except BaseException:
        if not handed_off and tmp_enc_path is not None:
            cleanup_temp_file(tmp_enc_path, tmp_enc_handle)
        raise


def add_file(
    enc_source: str | Path,
    meta_source: str | Path,
    storage_dir: str | Path = DEFAULT_STORAGE_DIR,
    *,
    owner_id: str,
) -> ServerRecord:
    """Store an encrypted .enc blob and verbatim .meta.json under the client's fileId.

    Commit order is .enc -> .meta.json -> SQLite row so an interrupted or
    failed add never appears in list_files(). On failure, temporary files and
    any files already published by this call are rolled back.
    """
    enc_src = Path(enc_source)
    meta_src = Path(meta_source)

    # Read client metadata with a strict 64 KiB cap before parsing JSON.
    meta_bytes = read_regular_file_bounded(meta_src, MAX_META_BYTES, "metadata file")
    with open_regular_file_readonly(enc_src, "encrypted file") as src_handle:
        return add_file_stream(
            src_handle, meta_bytes, storage_dir=storage_dir, owner_id=owner_id
        )


def _db_path(paths: StoragePaths) -> Path:
    return paths.root_dir / "vaultnest.db"


def _row_to_server_record(
    row: sqlite3.Row,
    expected_file_id: str | None = None,
) -> ServerRecord:
    """Convert and validate a SQLite files row into a ServerRecord.

    Re-validates fields in Python to catch corrupted DB files or databases
    created before the lowercase-hex CHECK constraints were added.
    """
    file_id = row["file_id"]
    if not isinstance(file_id, str):
        raise StorageError("CORRUPT_RECORD", "Database row has invalid fileId.")
    file_id = validate_file_id(file_id)
    if expected_file_id is not None and file_id != expected_file_id:
        raise StorageError(
            "CORRUPT_RECORD",
            f"Database row fileId ({file_id}) does not match {expected_file_id}.",
        )

    stored_size = row["stored_size"]
    if type(stored_size) is not int or stored_size < 0:
        raise StorageError("CORRUPT_RECORD", f"Invalid storedSize for {file_id}.")

    sha256 = row["sha256"]
    if not isinstance(sha256, str) or not SHA256_REGEX.match(sha256):
        raise StorageError("CORRUPT_RECORD", f"Invalid sha256 for {file_id}.")

    meta_size = row["meta_size"]
    if type(meta_size) is not int or meta_size < 0 or meta_size > MAX_META_BYTES:
        raise StorageError("CORRUPT_RECORD", f"Invalid metaSize for {file_id}.")

    meta_sha256 = row["meta_sha256"]
    if not isinstance(meta_sha256, str) or not SHA256_REGEX.match(meta_sha256):
        raise StorageError("CORRUPT_RECORD", f"Invalid metaSha256 for {file_id}.")

    uploaded_at = row["uploaded_at"]
    if not isinstance(uploaded_at, str) or not uploaded_at:
        raise StorageError("CORRUPT_RECORD", f"Invalid uploadedAt for {file_id}.")

    return ServerRecord(
        file_id=file_id,
        stored_size=stored_size,
        sha256=sha256,
        meta_size=meta_size,
        meta_sha256=meta_sha256,
        uploaded_at=uploaded_at,
    )


def scan_files(
    storage_dir: str | Path = DEFAULT_STORAGE_DIR,
    *,
    owner_id: str | None = None,
) -> tuple[list[ServerRecord], list[RecordError]]:
    """Query SQLite returning (valid_records, errors) without letting one bad row abort.

    If vaultnest.db does not exist yet, returns ([], []) without creating it.
    Uncommitted leftover files in files/ without a DB row never appear here.
    """
    valid_owner = validate_file_id(owner_id) if owner_id is not None else None
    paths = get_storage_paths(storage_dir)
    if not _db_path(paths).exists():
        return [], []

    records: list[ServerRecord] = []
    errors: list[RecordError] = []
    try:
        with closing(db.connect(paths.root_dir)) as conn:
            rows = db.list_files(conn, owner_id=valid_owner)
    except sqlite3.DatabaseError as exc:
        raise StorageError("CORRUPT_RECORD", f"Cannot read metadata database: {exc}") from exc

    for row in rows:
        raw_id = row["file_id"] if "file_id" in row.keys() else "<unknown>"
        try:
            records.append(_row_to_server_record(row))
        except StorageError as exc:
            errors.append(RecordError(name=str(raw_id), code=exc.code, message=exc.message))

    # db.list_files() already returns rows ordered by (uploaded_at, file_id).
    errors.sort(key=lambda err: err.name)
    return records, errors


def list_files(
    storage_dir: str | Path = DEFAULT_STORAGE_DIR,
    *,
    owner_id: str | None = None,
) -> list[ServerRecord]:
    """Return all valid committed server records sorted by upload time then file ID.

    Invalid rows in SQLite are skipped so one bad row cannot break the listing.
    Call scan_files() to also inspect skipped rows.
    """
    records, _ = scan_files(storage_dir, owner_id=owner_id)
    return records


def load_record_and_paths(
    file_id: str,
    storage_dir: str | Path = DEFAULT_STORAGE_DIR,
    *,
    owner_id: str | None = None,
) -> tuple[ServerRecord, Path, Path]:
    """Validate file_id, load its SQLite record, and return (record, enc_path, meta_path).

    When owner_id is set, files owned by another user and unowned leftovers both
    raise FILE_NOT_FOUND so callers cannot probe whether another user's ID exists.
    """
    valid_id = validate_file_id(file_id)
    valid_owner = validate_file_id(owner_id) if owner_id is not None else None
    paths = get_storage_paths(storage_dir)

    stored_meta = _meta_path(paths, valid_id)
    stored_enc = _enc_path(paths, valid_id)

    row: sqlite3.Row | None = None
    if _db_path(paths).exists():
        try:
            with closing(db.connect(paths.root_dir)) as conn:
                row = db.find_file(conn, valid_id, owner_id=valid_owner)
        except sqlite3.DatabaseError as exc:
            raise StorageError(
                "CORRUPT_RECORD",
                f"Cannot read metadata database for file ID {valid_id}: {exc}",
            ) from exc

    if row is None:
        if valid_owner is None and (stored_enc.exists() or stored_meta.exists()):
            raise StorageError(
                "INCOMPLETE_ENTRY",
                f"Incomplete entry for file ID {valid_id}: leftover files exist "
                f"without a server record. Run delete {valid_id} to clean up.",
            )
        raise StorageError(
            "FILE_NOT_FOUND",
            f"No stored file found for file ID {valid_id}.",
        )

    record = _row_to_server_record(row, expected_file_id=valid_id)
    return record, stored_enc, stored_meta


def _read_verified_metadata_bytes(record: ServerRecord, stored_meta: Path) -> bytes:
    """Read stored .meta.json (<= 64 KiB) and verify size, SHA-256, and v1 schema."""
    try:
        meta_bytes = read_regular_file_bounded(
            stored_meta, MAX_META_BYTES, f"stored metadata for {record.file_id}"
        )
    except StorageError as exc:
        if exc.code == "FILE_NOT_FOUND":
            raise StorageError(
                "CORRUPTED_METADATA",
                f"Stored metadata is missing for committed file ID {record.file_id}.",
            ) from None
        raise

    actual_meta_sha256 = hashlib.sha256(meta_bytes).hexdigest()
    if len(meta_bytes) != record.meta_size or not hmac.compare_digest(
        actual_meta_sha256, record.meta_sha256
    ):
        raise StorageError(
            "CORRUPTED_METADATA",
            f"Integrity check failed for metadata of file ID {record.file_id} "
            f"(expected size {record.meta_size} / sha256 {record.meta_sha256}, "
            f"got size {len(meta_bytes)} / sha256 {actual_meta_sha256}).",
        )
    validate_client_metadata(meta_bytes, expected_file_id=record.file_id)
    return meta_bytes


def read_verified_metadata(
    file_id: str,
    storage_dir: str | Path = DEFAULT_STORAGE_DIR,
    *,
    owner_id: str | None = None,
) -> tuple[ServerRecord, bytes]:
    """Load the server record and return verified verbatim .meta.json bytes."""
    record, _, stored_meta = load_record_and_paths(
        file_id, storage_dir, owner_id=owner_id
    )
    return record, _read_verified_metadata_bytes(record, stored_meta)


def open_verified_enc_file(record: ServerRecord, enc_path: Path) -> BinaryIO:
    """Open a committed .enc file read-only before starting a streaming response.

    Maps a missing committed blob to CORRUPTED_FILE so callers can return an
    error status before sending HTTP response headers.
    """
    try:
        return open_regular_file_readonly(
            enc_path, f"stored encrypted file for {record.file_id}"
        )
    except StorageError as exc:
        if exc.code == "FILE_NOT_FOUND":
            raise StorageError(
                "CORRUPTED_FILE",
                f"Stored encrypted file is missing for committed file ID {record.file_id}.",
            ) from None
        raise


def iter_verified_enc_chunks(
    record: ServerRecord,
    src_handle: BinaryIO,
    *,
    chunk_size: int = BUFFER_SIZE,
    close_handle: bool = True,
) -> Iterator[bytes]:
    """Stream .enc chunks while hashing in one pass, holding back the final chunk.

    Verifies exact stored_size and SHA-256 before yielding the last chunk so a
    corrupted download aborts without ever delivering a complete-looking body.
    Also aborts early if the file grows past record.stored_size.
    """
    buf = bytearray(chunk_size)
    view = memoryview(buf)
    hasher = hashlib.sha256()
    total_bytes = 0
    pending: bytes | None = None

    try:
        while True:
            bytes_read = src_handle.readinto(buf)
            if not bytes_read:
                actual_sha256 = hasher.hexdigest()
                if total_bytes != record.stored_size or not hmac.compare_digest(
                    actual_sha256, record.sha256
                ):
                    raise StorageError(
                        "CORRUPTED_FILE",
                        f"Integrity check failed for encrypted file ID {record.file_id} "
                        f"(expected size {record.stored_size} / sha256 {record.sha256}, "
                        f"got size {total_bytes} / sha256 {actual_sha256}).",
                    )
                if pending is not None:
                    yield pending
                return

            if pending is not None:
                yield pending

            total_bytes += bytes_read
            if total_bytes > record.stored_size:
                raise StorageError(
                    "CORRUPTED_FILE",
                    f"Encrypted file ID {record.file_id} exceeds recorded size "
                    f"{record.stored_size}.",
                )
            chunk_view = view[:bytes_read]
            hasher.update(chunk_view)
            # Copy only the current chunk so the reused buffer can be refilled
            # safely while the ASGI server writes the yielded bytes asynchronously.
            pending = bytes(chunk_view)
    finally:
        if close_handle:
            try:
                src_handle.close()
            except OSError:
                pass


def get_file(
    file_id: str,
    out_dir: str | Path,
    storage_dir: str | Path = DEFAULT_STORAGE_DIR,
    *,
    owner_id: str | None = None,
) -> GetResult:
    """Retrieve and verify <fileId>.enc and <fileId>.meta.json into out_dir.

    Verifies exact byte size and SHA-256 of both .meta.json and .enc before
    publishing either file. Never overwrites existing output files and leaves
    no partial output on any error.
    """
    record, stored_enc, stored_meta = load_record_and_paths(
        file_id, storage_dir, owner_id=owner_id
    )
    valid_id = record.file_id

    target_dir = Path(out_dir)
    if target_dir.exists() and not target_dir.is_dir():
        raise StorageError(
            "INVALID_OUTPUT_DIR",
            f"Output path is not a directory: {target_dir}",
        )
    target_dir.mkdir(parents=True, exist_ok=True)

    dest_enc = target_dir / f"{valid_id}{ENC_SUFFIX}"
    dest_meta = target_dir / f"{valid_id}{META_SUFFIX}"

    # Fast-fail check; atomic race safety is enforced by os.link() below.
    if dest_enc.exists():
        raise StorageError(
            "FILE_EXISTS",
            f"Refusing to overwrite existing output file: {dest_enc}",
        )
    if dest_meta.exists():
        raise StorageError(
            "FILE_EXISTS",
            f"Refusing to overwrite existing output file: {dest_meta}",
        )

    # Read and verify stored metadata (capped at 64 KiB). Losing or corrupting
    # the wrapped file key makes the file permanently unrecoverable.
    meta_bytes = _read_verified_metadata_bytes(record, stored_meta)
    actual_meta_sha256 = record.meta_sha256

    buf = bytearray(BUFFER_SIZE)
    view = memoryview(buf)
    enc_hasher = hashlib.sha256()

    tmp_enc_path: Path | None = None
    tmp_enc_handle = None
    tmp_meta_path: Path | None = None
    tmp_meta_handle = None
    published: list[Path] = []

    try:
        src_handle = open_verified_enc_file(record, stored_enc)

        with src_handle:
            tmp_enc_path, tmp_enc_handle = create_temp_file(target_dir)
            copied_size = copy_and_hash_stream(
                src_handle, tmp_enc_handle, buf, view, enc_hasher
            )
            actual_enc_sha256 = enc_hasher.hexdigest()

            if copied_size != record.stored_size or not hmac.compare_digest(
                actual_enc_sha256, record.sha256
            ):
                raise StorageError(
                    "CORRUPTED_FILE",
                    f"Integrity check failed for encrypted file ID {valid_id} "
                    f"(expected size {record.stored_size} / sha256 {record.sha256}, "
                    f"got size {copied_size} / sha256 {actual_enc_sha256}).",
                )

            tmp_enc_handle.flush()
            os.fsync(tmp_enc_handle.fileno())
            tmp_enc_handle.close()
            tmp_enc_handle = None

        # Stage metadata temp file before publishing either output so a write
        # error while staging metadata never leaves a stray .enc output.
        tmp_meta_path, tmp_meta_handle = create_temp_file(target_dir)
        write_all(tmp_meta_handle, meta_bytes)
        tmp_meta_handle.flush()
        os.fsync(tmp_meta_handle.fileno())
        tmp_meta_handle.close()
        tmp_meta_handle = None

        publish_new_file_no_overwrite(tmp_enc_path, dest_enc, sync_dir=False)
        tmp_enc_path = None
        published.append(dest_enc)

        publish_new_file_no_overwrite(tmp_meta_path, dest_meta, sync_dir=False)
        tmp_meta_path = None
        published.append(dest_meta)

        # Single fsync covers both newly published output files in target_dir.
        fsync_dir(target_dir)

        return GetResult(
            file_id=valid_id,
            enc_path=dest_enc,
            meta_path=dest_meta,
            stored_size=copied_size,
            sha256=actual_enc_sha256,
            meta_size=len(meta_bytes),
            meta_sha256=actual_meta_sha256,
        )
    except BaseException:
        # Catch BaseException so SystemExit from CLI signal handlers and
        # KeyboardInterrupt still remove temp files and roll back outputs.
        if tmp_enc_path is not None:
            cleanup_temp_file(tmp_enc_path, tmp_enc_handle)
        if tmp_meta_path is not None:
            cleanup_temp_file(tmp_meta_path, tmp_meta_handle)
        if published:
            _rollback_published(published)
        raise


def delete_file(
    file_id: str,
    storage_dir: str | Path = DEFAULT_STORAGE_DIR,
    *,
    owner_id: str | None = None,
) -> DeleteResult:
    """Remove stored files for file_id, including leftover incomplete entries (admin mode).

    When owner_id is provided, only files owned by owner_id may be deleted;
    other users' files and unowned leftovers raise FILE_NOT_FOUND.
    Deletes in reverse commit order (SQLite row -> .meta.json -> .enc).
    """
    valid_id = validate_file_id(file_id)
    valid_owner = validate_file_id(owner_id) if owner_id is not None else None
    paths = get_storage_paths(storage_dir)

    meta_file = _meta_path(paths, valid_id)
    enc_file = _enc_path(paths, valid_id)
    db_exists = _db_path(paths).exists()

    # Avoid creating .locks/ or vaultnest.db when deleting a non-existent ID on
    # an uninitialized dir; if anything exists, file_id_lock creates .locks/.
    if not paths.locks_dir.exists() and not (
        db_exists or meta_file.exists() or enc_file.exists()
    ):
        raise StorageError(
            "FILE_NOT_FOUND",
            f"No stored or incomplete entry found for file ID {valid_id}.",
        )

    with file_id_lock(paths, valid_id):
        removed_record = False
        if _db_path(paths).exists():
            try:
                with closing(db.connect(paths.root_dir)) as conn:
                    removed_record = db.delete_file(conn, valid_id, owner_id=valid_owner)
            except sqlite3.DatabaseError as exc:
                raise StorageError(
                    "CORRUPT_RECORD",
                    f"Cannot delete record from metadata database: {exc}",
                ) from exc

        # In user-scoped mode, never unlink disk files unless that user owned the DB row.
        if valid_owner is not None and not removed_record:
            raise StorageError(
                "FILE_NOT_FOUND",
                f"No stored file found for file ID {valid_id}.",
            )

        removed_meta = unlink_if_exists(meta_file, sync_dir=False)
        removed_enc = unlink_if_exists(enc_file, sync_dir=False)
        if removed_meta or removed_enc:
            fsync_dir(paths.files_dir)

    if not (removed_record or removed_meta or removed_enc):
        raise StorageError(
            "FILE_NOT_FOUND",
            f"No stored or incomplete entry found for file ID {valid_id}.",
        )

    return DeleteResult(
        file_id=valid_id,
        removed_record=removed_record,
        removed_meta=removed_meta,
        removed_enc=removed_enc,
    )


def _hash_enc_file_streaming(enc_path: Path, buf: bytearray, view: memoryview, expected_file_id: str) -> tuple[int, str]:
    """Stream .enc once to verify regular-file header and compute (size, sha256)."""
    hasher = hashlib.sha256()
    with open_regular_file_readonly(enc_path, f"encrypted file for {expected_file_id}") as handle:
        header_len = read_exact_into(handle, view[:CONTAINER_HEADER_BYTES])
        validate_container_header(view[:header_len], expected_file_id)
        hasher.update(view[:header_len])
        total = header_len
        while True:
            n = handle.readinto(buf)
            if not n:
                break
            hasher.update(view[:n])
            total += n
    return total, hasher.hexdigest()


def import_legacy_records(
    storage_dir: str | Path = DEFAULT_STORAGE_DIR,
    *,
    owner_id: str,
) -> ImportResult:
    """Import legacy records/*.server.json entries into SQLite for owner_id.

    Verifies each record, .meta.json, and .enc (size + SHA-256 + header) and
    enforces owner quota atomically via BEGIN IMMEDIATE. Never deletes the
    original .server.json files so callers can verify before cleaning up.
    """
    valid_owner = validate_file_id(owner_id)
    paths = get_storage_paths(storage_dir)
    if not _db_path(paths).exists():
        raise StorageError("FILE_NOT_FOUND", "Database is not initialized; run migrate/init first.")

    with closing(db.connect(paths.root_dir)) as conn:
        if db.find_user_by_id(conn, valid_owner) is None:
            raise StorageError("FILE_NOT_FOUND", f"Owner account {valid_owner} not found.")

        if not paths.records_dir.exists():
            return ImportResult(imported=0, skipped_duplicates=0, errors=[])

        imported = 0
        skipped_duplicates = 0
        errors: list[RecordError] = []
        buf = bytearray(BUFFER_SIZE)
        view = memoryview(buf)

        with os.scandir(paths.records_dir) as it:
            entries = sorted(
                (entry for entry in it if entry.name.endswith(RECORD_SUFFIX)),
                key=lambda e: e.name,
            )

        for entry in entries:
            stem = entry.name[: -len(RECORD_SUFFIX)]
            try:
                file_id = validate_file_id(stem)
                raw_record = read_regular_file_bounded(
                    Path(entry.path), MAX_SERVER_RECORD_BYTES, f"legacy record {entry.name}"
                )
                record = validate_server_record(raw_record, expected_file_id=file_id)

                # Verify stored .meta.json and .enc integrity before importing.
                _read_verified_metadata_bytes(record, _meta_path(paths, file_id))
                actual_size, actual_sha256 = _hash_enc_file_streaming(
                    _enc_path(paths, file_id), buf, view, file_id
                )
                if actual_size != record.stored_size or not hmac.compare_digest(
                    actual_sha256, record.sha256
                ):
                    raise StorageError(
                        "CORRUPTED_FILE",
                        f"Integrity check failed for encrypted file ID {file_id}.",
                    )

                with file_id_lock(paths, file_id):
                    with db.write_transaction(conn):
                        if db.find_file(conn, file_id) is not None:
                            skipped_duplicates += 1
                            continue
                        owner_row = db.find_user_by_id(conn, valid_owner)
                        if owner_row is None:
                            raise StorageError("FILE_NOT_FOUND", "Owner account not found.")
                        used_bytes = db.get_user_used_bytes(conn, valid_owner)
                        if used_bytes + record.stored_size + record.meta_size > int(
                            owner_row["quota_bytes"]
                        ):
                            raise StorageError(
                                "QUOTA_EXCEEDED",
                                f"Importing {file_id} would exceed account storage quota.",
                            )
                        db.insert_file(
                            conn,
                            record.file_id,
                            valid_owner,
                            record.stored_size,
                            record.sha256,
                            record.meta_size,
                            record.meta_sha256,
                            record.uploaded_at,
                            autocommit=False,
                        )
                imported += 1
            except StorageError as exc:
                errors.append(RecordError(name=entry.name, code=exc.code, message=exc.message))

    errors.sort(key=lambda err: err.name)
    return ImportResult(imported=imported, skipped_duplicates=skipped_duplicates, errors=errors)
