"""Mapping from StorageError codes to HTTP statuses with path-free messages."""

from __future__ import annotations

from fastapi.responses import JSONResponse

from vaultnest_storage import StorageError


class ApiError(Exception):
    """HTTP error carrying a stable machine code and a path-free client message."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


# Fixed client-safe messages prevent leaking server filesystem paths or raw OS errors.
_STORAGE_ERROR_MAP: dict[str, tuple[int, str]] = {
    "INVALID_FILE_ID": (
        400,
        "Invalid file ID. Expected 32 lowercase hexadecimal characters.",
    ),
    "INVALID_FILE": (400, "Invalid file type."),
    "INVALID_JSON": (400, "Invalid UTF-8 or JSON payload."),
    "INVALID_METADATA": (400, "Invalid or unsupported metadata fields."),
    "INVALID_HEADER": (400, "Invalid or truncated encrypted container header."),
    "INVALID_CHUNK_SIZE": (400, "Unsupported chunk size. Format version 1 requires 4 MiB."),
    "FILE_ID_MISMATCH": (400, "File ID does not match across metadata and encrypted file."),
    "INVALID_OUTPUT_DIR": (400, "Invalid output directory."),
    "FILE_NOT_FOUND": (404, "File not found."),
    "DUPLICATE_FILE": (409, "A file with this ID is already stored."),
    "INCOMPLETE_ENTRY": (
        409,
        "Incomplete entry exists for this file ID without a server record. Delete it first.",
    ),
    "FILE_EXISTS": (409, "Destination file already exists."),
    "FILE_TOO_LARGE": (413, "Uploaded metadata exceeds the maximum allowed size."),
    "QUOTA_EXCEEDED": (507, "Upload would exceed account storage quota."),
    "DB_BUSY": (503, "Storage database is temporarily busy; please retry."),
    "CORRUPT_RECORD": (500, "Stored server record is corrupted."),
    "CORRUPTED_METADATA": (500, "Stored metadata is missing or failed integrity verification."),
    "CORRUPTED_FILE": (500, "Stored encrypted file is missing or failed integrity verification."),
    "HARDLINK_UNSUPPORTED": (500, "Storage filesystem does not support atomic publishing."),
    "WRITE_FAILED": (500, "Storage write failed."),
    "IO_ERROR": (500, "Storage I/O error."),
}


def storage_error_to_api_error(exc: StorageError) -> ApiError:
    """Convert a StorageError into a sanitized ApiError without exposing paths."""
    status_code, safe_message = _STORAGE_ERROR_MAP.get(
        exc.code,
        (500, "Internal storage error."),
    )
    return ApiError(status_code=status_code, code=exc.code, message=safe_message)


def error_response(status_code: int, code: str, message: str) -> JSONResponse:
    """Build a uniform JSON error response with nosniff enabled."""
    return JSONResponse(
        status_code=status_code,
        content={"error": {"code": code, "message": message}},
        headers={"X-Content-Type-Options": "nosniff"},
    )
