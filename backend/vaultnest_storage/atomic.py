"""Atomic file operations, directory fsync, streaming copy-and-hash, and temp-file tracking.

Design notes:
- Requires Python 3.10+.
- Signal handlers are intentionally NOT installed here because frameworks like
  Uvicorn manage process signals themselves. Callers such as cli.py should
  register SIGINT/SIGTERM handlers that invoke cleanup_active_temp_files().
- Brand-new files are published with os.link(tmp, dest) followed by
  os.unlink(tmp) so two concurrent writers can never overwrite each other
  (unlike check-then-rename). Refuses to fall back to overwriting os.replace().
- Parent directories are fsynced after publishing or removing files so
  directory entry updates survive power loss on POSIX filesystems.
"""

from __future__ import annotations

import errno
import hashlib
import os
import secrets
import stat
import threading
from pathlib import Path
from typing import BinaryIO

BUFFER_SIZE = 1024 * 1024  # 1 MiB reusable streaming buffer


class StorageError(Exception):
    """Structured error raised for invalid, missing, duplicate, or corrupted storage state."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


# Thread-safe, re-entrant registry: callers running sync storage functions in a
# worker threadpool (e.g., FastAPI) need thread safety, and a CLI signal handler
# calling cleanup_active_temp_files() can interrupt the same thread while it
# already holds this lock inside register/unregister. A plain Lock would deadlock.
_active_temp_files_lock = threading.RLock()
_active_temp_files: set[Path] = set()


def register_temp_file(tmp_path: Path) -> None:
    """Track an active temporary file so CLI signal handlers can remove it."""
    with _active_temp_files_lock:
        _active_temp_files.add(tmp_path)


def unregister_temp_file(tmp_path: Path) -> None:
    """Stop tracking a temporary file after publish or cleanup."""
    with _active_temp_files_lock:
        _active_temp_files.discard(tmp_path)


def cleanup_active_temp_files() -> None:
    """Best-effort removal of all tracked temporary files.

    Intended to be called from CLI SIGINT/SIGTERM handlers. SIGKILL, hard OS
    crashes, and sudden power loss cannot be intercepted in user space and may
    still leave stale .<random>.tmp files behind.
    """
    with _active_temp_files_lock:
        pending = list(_active_temp_files)
        _active_temp_files.clear()

    for tmp_path in pending:
        try:
            os.unlink(tmp_path)
        except OSError:
            # Best-effort cleanup during shutdown; ignore missing/unremovable files.
            pass


def fsync_dir(dir_path: Path) -> None:
    """Flush directory entry metadata to stable storage.

    On POSIX filesystems, fsyncing a file flushes its contents and inode, not
    the directory entry created by link() or removed by unlink(). Calling
    fsync on the parent directory makes adds and deletes durable across crashes.
    """
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    dir_fd = os.open(dir_path, flags)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def create_temp_file(target_dir: Path) -> tuple[Path, BinaryIO]:
    """Create an exclusively owned 0600 temp file in target_dir.

    Keeping the temp file in the destination directory guarantees os.link()
    stays on the same filesystem and fails atomically on collisions.
    """
    tmp_path = target_dir / f".{secrets.token_hex(16)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(tmp_path, flags, 0o600)
    try:
        handle = os.fdopen(fd, "wb")
    except Exception:
        os.close(fd)
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    register_temp_file(tmp_path)
    return tmp_path, handle


def cleanup_temp_file(tmp_path: Path, handle: BinaryIO | None = None) -> None:
    """Safely close (if open) and remove a temporary file without masking errors."""
    if handle is not None:
        try:
            handle.close()
        except OSError:
            pass
    try:
        os.unlink(tmp_path)
    except FileNotFoundError:
        pass
    except OSError:
        # Avoid masking the primary error that triggered cleanup.
        pass
    finally:
        unregister_temp_file(tmp_path)


def unlink_if_exists(file_path: Path, *, sync_dir: bool = True) -> bool:
    """Remove file_path if present. Returns True if a file was removed."""
    try:
        os.unlink(file_path)
    except FileNotFoundError:
        return False
    if sync_dir:
        fsync_dir(file_path.parent)
    return True


def publish_new_file_no_overwrite(
    tmp_path: Path,
    dest_path: Path,
    *,
    sync_dir: bool = True,
) -> None:
    """Publish tmp_path to dest_path without ever overwriting an existing file.

    Uses os.link(tmp_path, dest_path) + os.unlink(tmp_path). On POSIX, link()
    fails atomically with EEXIST if dest_path already exists, eliminating the
    TOCTOU race present in check-then-rename.
    """
    try:
        os.link(tmp_path, dest_path)
    except FileExistsError:
        raise StorageError(
            "FILE_EXISTS",
            f"Refusing to overwrite existing file: {dest_path}",
        ) from None
    except OSError as exc:
        if exc.errno in (errno.ENOTSUP, errno.EOPNOTSUPP, errno.EXDEV, errno.EPERM):
            raise StorageError(
                "HARDLINK_UNSUPPORTED",
                "Filesystem does not support atomic hard-link publishing "
                f"({os.strerror(exc.errno)}); refusing unsafe rename fallback.",
            ) from exc
        raise

    try:
        os.unlink(tmp_path)
    finally:
        unregister_temp_file(tmp_path)

    if sync_dir:
        fsync_dir(dest_path.parent)


def write_all(handle: BinaryIO, data: memoryview | bytes | bytearray) -> None:
    """Write every byte in data to handle, handling short writes without busy-waiting."""
    view = data if isinstance(data, memoryview) else memoryview(data)
    total = len(view)
    offset = 0
    while offset < total:
        written = handle.write(view[offset:])
        if not written:
            raise StorageError("WRITE_FAILED", "File write made zero progress.")
        offset += written


def read_exact_into(handle: BinaryIO, target: memoryview) -> int:
    """Fill target up to len(target) bytes, returning actual bytes read (handles short reads)."""
    total = len(target)
    offset = 0
    while offset < total:
        read_bytes = handle.readinto(target[offset:])
        if not read_bytes:
            break
        offset += read_bytes
    return offset


def copy_and_hash_stream(
    src: BinaryIO,
    dst: BinaryIO,
    buf: bytearray,
    view: memoryview,
    hasher: "hashlib._Hash",
) -> int:
    """Copy remaining bytes from src to dst in chunks while updating hasher.

    Reuses the caller-provided bytearray/memoryview so zero per-chunk buffers
    are allocated and the input file is read only once.
    """
    total_bytes = 0
    while True:
        bytes_read = src.readinto(buf)
        if not bytes_read:
            break
        chunk = view[:bytes_read]
        hasher.update(chunk)
        write_all(dst, chunk)
        total_bytes += bytes_read
    return total_bytes


def open_regular_file_readonly(file_path: Path, label: str) -> BinaryIO:
    """Open an existing regular file read-only while refusing symlinks and special files.

    O_NOFOLLOW prevents following symlinks inside storage or client paths;
    O_NONBLOCK prevents blocking indefinitely if a path unexpectedly names a FIFO.
    """
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(file_path, flags)
    except FileNotFoundError:
        raise StorageError("FILE_NOT_FOUND", f"{label} not found: {file_path}") from None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise StorageError(
                "INVALID_FILE",
                f"{label} must be a regular file, not a symlink: {file_path}",
            ) from None
        raise StorageError("IO_ERROR", f"Cannot open {label}: {file_path} ({exc})") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise StorageError(
                "INVALID_FILE",
                f"{label} is not a regular file: {file_path}",
            )
        return os.fdopen(fd, "rb")
    except Exception:
        os.close(fd)
        raise


def read_regular_file_bounded(
    file_path: Path,
    max_bytes: int,
    label: str,
) -> bytes:
    """Read a regular file up to max_bytes, rejecting oversized files before parsing.

    Checks both fstat size and reads max_bytes + 1 bytes so a file that grows
    concurrently during the read cannot bypass the limit.
    """
    with open_regular_file_readonly(file_path, label) as handle:
        st = os.fstat(handle.fileno())
        if st.st_size > max_bytes:
            raise StorageError(
                "FILE_TOO_LARGE",
                f"{label} exceeds maximum allowed size of {max_bytes} bytes: {file_path}",
            )
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise StorageError(
            "FILE_TOO_LARGE",
            f"{label} exceeds maximum allowed size of {max_bytes} bytes: {file_path}",
        )
    return data


def write_new_bytes_atomic(
    dest_path: Path,
    data: bytes,
    *,
    sync_dir: bool = True,
) -> None:
    """Atomically write a complete new file without overwriting any existing file."""
    tmp_path, handle = create_temp_file(dest_path.parent)
    published = False
    try:
        write_all(handle, data)
        handle.flush()
        os.fsync(handle.fileno())
        handle.close()
        publish_new_file_no_overwrite(tmp_path, dest_path, sync_dir=sync_dir)
        published = True
    finally:
        if not published:
            cleanup_temp_file(tmp_path, handle)
