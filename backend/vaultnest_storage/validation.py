"""Validation helpers for file IDs, opaque metadata JSON, .enc headers, and server records.

The server never decrypts anything. Only non-secret framing fields (fileId,
format version, magic bytes, chunkSize, and structural JSON keys) are checked.
Wrapped keys, encrypted filenames, and chunk payloads remain opaque.
"""

from __future__ import annotations

import json
import re
import struct
from dataclasses import dataclass
from typing import Any

from .atomic import StorageError

FORMAT_VERSION = 1
CHUNK_SIZE = 4 * 1024 * 1024  # 4,194,304 bytes (strictly required in format v1)
CIPHER_NAME = "xchacha20-poly1305-ietf"

CONTAINER_MAGIC = b"VNST"
FILE_ID_BYTES = 16
CONTAINER_HEADER_BYTES = 4 + 1 + FILE_ID_BYTES + 4  # 25 bytes

MAX_META_BYTES = 64 * 1024  # 64 KiB cap before reading or parsing .meta.json
MAX_SERVER_RECORD_BYTES = 16 * 1024  # 16 KiB defensive cap for server records

# Use \Z (not $) because Python's $ also matches right before a trailing newline.
HEX_ID_REGEX = re.compile(r"^[0-9a-f]{32}\Z")
SHA256_REGEX = re.compile(r"^[0-9a-f]{64}\Z")


@dataclass(frozen=True)
class ServerRecord:
    """Server-side integrity and bookkeeping record stored separately from client metadata."""

    file_id: str
    stored_size: int
    sha256: str
    meta_size: int
    meta_sha256: str
    uploaded_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "fileId": self.file_id,
            "storedSize": self.stored_size,
            "sha256": self.sha256,
            "metaSize": self.meta_size,
            "metaSha256": self.meta_sha256,
            "uploadedAt": self.uploaded_at,
        }


def _is_exact_int(value: Any) -> bool:
    """Return True for int values excluding bool (since isinstance(True, int) is True)."""
    return type(value) is int


def _is_wrapped_value(value: Any) -> bool:
    return (
        isinstance(value, dict)
        and isinstance(value.get("nonce"), str)
        and bool(value["nonce"])
        and isinstance(value.get("ciphertext"), str)
        and bool(value["ciphertext"])
    )


def validate_file_id(file_id: str) -> str:
    """Validate that file_id is exactly 32 lowercase hex characters.

    Blocks path traversal (../, slashes, NULs), uppercase duplicates, and
    trailing-newline tricks before any filesystem path is built.
    """
    if not isinstance(file_id, str) or not HEX_ID_REGEX.match(file_id):
        raise StorageError(
            "INVALID_FILE_ID",
            f"Invalid file ID {file_id!r}. Expected 32 lowercase hexadecimal characters.",
        )
    return file_id


def parse_json_object_strict(raw_bytes: bytes, label: str) -> dict[str, Any]:
    """Decode UTF-8 strictly and parse raw_bytes as a JSON object."""
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise StorageError("INVALID_JSON", f"{label} is not valid UTF-8.") from None

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        raise StorageError("INVALID_JSON", f"{label} is not valid JSON.") from None

    if not isinstance(parsed, dict):
        raise StorageError("INVALID_JSON", f"{label} must be a JSON object.")
    return parsed


def validate_client_metadata(meta_bytes: bytes, expected_file_id: str | None = None) -> str:
    """Validate format v1 fields in client .meta.json and return its fileId.

    Only checks public framing fields; encryptedFileKey and encryptedFilename
    contents are treated as opaque strings and are never decoded or modified.
    """
    if len(meta_bytes) > MAX_META_BYTES:
        raise StorageError(
            "FILE_TOO_LARGE",
            f"Metadata exceeds maximum allowed size of {MAX_META_BYTES} bytes.",
        )

    raw = parse_json_object_strict(meta_bytes, "metadata file")

    version = raw.get("version")
    if not _is_exact_int(version) or version != FORMAT_VERSION:
        raise StorageError(
            "INVALID_METADATA",
            f"Unsupported metadata version: {version!r}. Expected {FORMAT_VERSION}.",
        )

    file_id = raw.get("fileId")
    if not isinstance(file_id, str):
        raise StorageError("INVALID_METADATA", "Metadata is missing a valid string fileId.")
    file_id = validate_file_id(file_id)

    if expected_file_id is not None and file_id != expected_file_id:
        raise StorageError(
            "FILE_ID_MISMATCH",
            f"Metadata fileId ({file_id}) does not match expected fileId ({expected_file_id}).",
        )

    cipher = raw.get("cipher")
    if cipher != CIPHER_NAME:
        raise StorageError(
            "INVALID_METADATA",
            f"Unsupported cipher {cipher!r}. Expected {CIPHER_NAME!r}.",
        )

    chunk_size = raw.get("chunkSize")
    if not _is_exact_int(chunk_size) or chunk_size != CHUNK_SIZE:
        raise StorageError(
            "INVALID_CHUNK_SIZE",
            f"Format version {FORMAT_VERSION} accepts only {CHUNK_SIZE}-byte chunks, "
            f"got {chunk_size!r}.",
        )

    created_at = raw.get("createdAt")
    if not isinstance(created_at, str) or not created_at:
        raise StorageError("INVALID_METADATA", "Metadata is missing createdAt.")

    if not _is_wrapped_value(raw.get("encryptedFileKey")):
        raise StorageError(
            "INVALID_METADATA",
            "Metadata is missing valid opaque encryptedFileKey object.",
        )

    if not _is_wrapped_value(raw.get("encryptedFilename")):
        raise StorageError(
            "INVALID_METADATA",
            "Metadata is missing valid opaque encryptedFilename object.",
        )

    return file_id


def validate_container_header(header: bytes | memoryview, expected_file_id: str) -> None:
    """Validate the unencrypted 25-byte header of a .enc binary container.

    Layout: magic(4 "VNST") || version(1) || fileId(16) || chunkSize(4 BE).
    Checking this catches wrong-file pairs, truncated files, and unsupported
    chunk sizes immediately without inspecting encrypted chunk payloads.
    """
    if len(header) != CONTAINER_HEADER_BYTES:
        raise StorageError(
            "INVALID_HEADER",
            f"Encrypted file header is truncated (expected {CONTAINER_HEADER_BYTES} bytes, "
            f"got {len(header)}).",
        )

    magic = bytes(header[0:4])
    if magic != CONTAINER_MAGIC:
        raise StorageError(
            "INVALID_HEADER",
            "Encrypted file has invalid magic bytes (expected VNST container).",
        )

    version = header[4]
    if version != FORMAT_VERSION:
        raise StorageError(
            "INVALID_HEADER",
            f"Unsupported container format version: {version}. Expected {FORMAT_VERSION}.",
        )

    header_file_id = bytes(header[5:21]).hex()
    if header_file_id != expected_file_id:
        raise StorageError(
            "FILE_ID_MISMATCH",
            f"Encrypted file header fileId ({header_file_id}) does not match "
            f"metadata fileId ({expected_file_id}).",
        )

    (chunk_size,) = struct.unpack(">I", header[21:25])
    if chunk_size != CHUNK_SIZE:
        raise StorageError(
            "INVALID_CHUNK_SIZE",
            f"Format version {FORMAT_VERSION} accepts only {CHUNK_SIZE}-byte chunks, "
            f"got {chunk_size}.",
        )


def validate_server_record(raw_bytes: bytes, expected_file_id: str) -> ServerRecord:
    """Parse and validate a server-side record stored in records/<fileId>.server.json."""
    label = f"server record for {expected_file_id}"
    raw = parse_json_object_strict(raw_bytes, label)

    file_id = raw.get("fileId")
    if not isinstance(file_id, str) or file_id != expected_file_id:
        raise StorageError(
            "CORRUPT_RECORD",
            f"{label} has missing or mismatched fileId ({file_id!r}).",
        )

    stored_size = raw.get("storedSize")
    if not _is_exact_int(stored_size) or stored_size < 0:
        raise StorageError("CORRUPT_RECORD", f"{label} has invalid storedSize.")

    sha256 = raw.get("sha256")
    if not isinstance(sha256, str) or not SHA256_REGEX.match(sha256):
        raise StorageError("CORRUPT_RECORD", f"{label} has invalid sha256.")

    meta_size = raw.get("metaSize")
    if not _is_exact_int(meta_size) or meta_size < 0 or meta_size > MAX_META_BYTES:
        raise StorageError("CORRUPT_RECORD", f"{label} has invalid metaSize.")

    meta_sha256 = raw.get("metaSha256")
    if not isinstance(meta_sha256, str) or not SHA256_REGEX.match(meta_sha256):
        raise StorageError("CORRUPT_RECORD", f"{label} has invalid metaSha256.")

    uploaded_at = raw.get("uploadedAt")
    if not isinstance(uploaded_at, str) or not uploaded_at:
        raise StorageError("CORRUPT_RECORD", f"{label} has invalid uploadedAt.")

    return ServerRecord(
        file_id=file_id,
        stored_size=stored_size,
        sha256=sha256,
        meta_size=meta_size,
        meta_sha256=meta_sha256,
        uploaded_at=uploaded_at,
    )
