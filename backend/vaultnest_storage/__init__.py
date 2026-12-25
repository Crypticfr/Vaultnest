"""Public exports for VaultNest's opaque storage layer (Python 3.10+, stdlib only)."""

from .atomic import BUFFER_SIZE, StorageError, cleanup_active_temp_files
from .storage import (
    DEFAULT_STORAGE_DIR,
    DeleteResult,
    GetResult,
    RecordError,
    StoragePaths,
    add_file,
    delete_file,
    get_file,
    get_storage_paths,
    list_files,
    scan_files,
)
from .validation import (
    CHUNK_SIZE,
    CIPHER_NAME,
    CONTAINER_HEADER_BYTES,
    FORMAT_VERSION,
    MAX_META_BYTES,
    ServerRecord,
    validate_file_id,
)

__all__ = [
    "BUFFER_SIZE",
    "CHUNK_SIZE",
    "CIPHER_NAME",
    "CONTAINER_HEADER_BYTES",
    "DEFAULT_STORAGE_DIR",
    "DeleteResult",
    "FORMAT_VERSION",
    "GetResult",
    "MAX_META_BYTES",
    "RecordError",
    "ServerRecord",
    "StorageError",
    "StoragePaths",
    "add_file",
    "cleanup_active_temp_files",
    "delete_file",
    "get_file",
    "get_storage_paths",
    "list_files",
    "scan_files",
    "validate_file_id",
]
