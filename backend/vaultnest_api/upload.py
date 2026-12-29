"""Single-pass streaming multipart upload directly onto the storage filesystem.

Design notes:
- Uses python-multipart's streaming MultipartParser instead of FastAPI's
  request.form() so uploads never spool to /tmp and are written to disk ONLY
  once (directly into <storage_dir>/files/.<random>.tmp).
- Enforces max_upload_bytes via both Content-Length pre-check and a live raw
  byte counter before writing to disk, covering chunked uploads as well.
- Computes SHA-256 and validates the 25-byte VNST header inline in one pass.
- Cleans up the temp file on any error, limit violation, or client disconnect.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
from pathlib import Path
from typing import BinaryIO

from fastapi import Request
from python_multipart.multipart import MultipartParser, parse_options_header
from python_multipart.exceptions import MultipartParseError

from vaultnest_storage import (
    BUFFER_SIZE,
    CONTAINER_HEADER_BYTES,
    MAX_META_BYTES,
    ServerRecord,
    commit_staged_enc,
    get_storage_paths,
)
from vaultnest_storage.atomic import cleanup_temp_file, create_temp_file, write_all
from vaultnest_storage.storage import _raise_existing_entry_error, ensure_storage_dirs
from vaultnest_storage.validation import validate_client_metadata, validate_container_header

from .errors import ApiError

# Allowance for multipart boundaries, part headers, and up to 64 KiB .meta.json.
MULTIPART_OVERHEAD_BYTES = MAX_META_BYTES + 16 * 1024
MAX_PART_HEADER_BYTES = 16 * 1024
MAX_PARTS = 2
ALLOWED_FIELDS = frozenset({"enc", "meta"})


def _parse_multipart_boundary(content_type: str | None) -> bytes:
    if not content_type:
        raise ApiError(
            400,
            "INVALID_REQUEST",
            "Missing Content-Type header; expected multipart/form-data.",
        )
    ct, options = parse_options_header(content_type.encode("latin-1"))
    if ct.lower() != b"multipart/form-data":
        raise ApiError(
            400,
            "INVALID_REQUEST",
            "Content-Type must be multipart/form-data.",
        )
    boundary = options.get(b"boundary")
    if not boundary:
        raise ApiError(
            400,
            "INVALID_REQUEST",
            "Multipart Content-Type is missing a boundary parameter.",
        )
    return boundary


def _check_content_length_header(request: Request, max_raw_bytes: int) -> None:
    raw = request.headers.get("content-length")
    if raw is None:
        return
    if not raw.isascii() or not raw.isdigit():
        raise ApiError(400, "INVALID_REQUEST", "Invalid Content-Length header.")
    if int(raw) > max_raw_bytes:
        raise ApiError(413, "PAYLOAD_TOO_LARGE", "Upload exceeds maximum allowed size.")


def _sync_and_close(handle: BinaryIO) -> None:
    handle.flush()
    os.fsync(handle.fileno())
    handle.close()


async def handle_streaming_upload(
    request: Request,
    storage_dir: Path,
    max_upload_bytes: int,
    *,
    owner_id: str,
) -> ServerRecord:
    """Parse multipart 'enc' and 'meta' fields in one streaming pass and commit."""
    boundary = _parse_multipart_boundary(request.headers.get("content-type"))
    max_raw_bytes = max_upload_bytes + MULTIPART_OVERHEAD_BYTES
    _check_content_length_header(request, max_raw_bytes)

    paths = get_storage_paths(storage_dir)

    part_count = 0
    current_field: str | None = None
    header_bytes = 0
    header_field_buf = bytearray()
    header_value_buf = bytearray()
    headers: dict[bytes, bytes] = {}

    meta_buf = bytearray()
    meta_bytes: bytes | None = None
    file_id: str | None = None
    seen_meta = False

    seen_enc = False
    enc_done = False
    enc_size = 0
    enc_hasher = hashlib.sha256()
    header_prefix = bytearray()
    header_checked = False

    # Coalesce small network chunks into a single flush buffer to minimise thread hops.
    enc_flush_buf = bytearray()
    needs_existing_check = False
    multipart_finished = False
    tmp_enc_path: Path | None = None
    tmp_enc_handle: BinaryIO | None = None
    handed_off = False
    raw_bytes_seen = 0

    def _on_part_begin() -> None:
        nonlocal part_count, current_field, header_bytes, headers
        part_count += 1
        if part_count > MAX_PARTS:
            raise ApiError(
                400,
                "INVALID_REQUEST",
                "Too many multipart fields; expected only 'enc' and 'meta'.",
            )
        current_field = None
        header_bytes = 0
        header_field_buf.clear()
        header_value_buf.clear()
        headers = {}

    def _on_header_field(data: bytes, start: int, end: int) -> None:
        nonlocal header_bytes
        header_bytes += end - start
        if header_bytes > MAX_PART_HEADER_BYTES:
            raise ApiError(400, "INVALID_REQUEST", "Multipart part headers are too large.")
        header_field_buf.extend(data[start:end])

    def _on_header_value(data: bytes, start: int, end: int) -> None:
        nonlocal header_bytes
        header_bytes += end - start
        if header_bytes > MAX_PART_HEADER_BYTES:
            raise ApiError(400, "INVALID_REQUEST", "Multipart part headers are too large.")
        header_value_buf.extend(data[start:end])

    def _on_header_end() -> None:
        name = bytes(header_field_buf).lower()
        headers[name] = bytes(header_value_buf)
        header_field_buf.clear()
        header_value_buf.clear()

    def _on_headers_finished() -> None:
        nonlocal current_field, seen_enc, seen_meta
        raw_disp = headers.get(b"content-disposition")
        if not raw_disp:
            raise ApiError(
                400, "INVALID_REQUEST", "Multipart part is missing Content-Disposition."
            )
        disp, params = parse_options_header(raw_disp)
        if disp.lower() != b"form-data":
            raise ApiError(
                400, "INVALID_REQUEST", "Multipart part must use form-data disposition."
            )
        raw_name = params.get(b"name")
        if not raw_name:
            raise ApiError(400, "INVALID_REQUEST", "Multipart part is missing a field name.")
        field_name = raw_name.decode("utf-8", errors="strict")
        if field_name not in ALLOWED_FIELDS:
            raise ApiError(
                400,
                "INVALID_REQUEST",
                "Unexpected multipart field; expected only 'enc' and 'meta'.",
            )
        if field_name == "enc":
            if seen_enc:
                raise ApiError(400, "INVALID_REQUEST", "Duplicate 'enc' multipart field.")
            seen_enc = True
        else:
            if seen_meta:
                raise ApiError(400, "INVALID_REQUEST", "Duplicate 'meta' multipart field.")
            seen_meta = True
        current_field = field_name

    def _on_part_data(data: bytes, start: int, end: int) -> None:
        nonlocal enc_size, header_checked
        if current_field == "meta":
            chunk_len = end - start
            if len(meta_buf) + chunk_len > MAX_META_BYTES:
                raise ApiError(
                    413,
                    "FILE_TOO_LARGE",
                    "Uploaded metadata exceeds the maximum allowed size.",
                )
            meta_buf.extend(data[start:end])
        elif current_field == "enc":
            chunk_len = end - start
            if enc_size + chunk_len > max_upload_bytes:
                raise ApiError(
                    413,
                    "PAYLOAD_TOO_LARGE",
                    "Encrypted file exceeds maximum allowed upload size.",
                )
            view = memoryview(data)[start:end]
            enc_size += chunk_len
            enc_hasher.update(view)
            if len(header_prefix) < CONTAINER_HEADER_BYTES:
                need = CONTAINER_HEADER_BYTES - len(header_prefix)
                header_prefix.extend(view[:need])
                if len(header_prefix) == CONTAINER_HEADER_BYTES and file_id is not None:
                    validate_container_header(header_prefix, file_id)
                    header_checked = True
            enc_flush_buf.extend(view)

    def _on_part_end() -> None:
        nonlocal meta_bytes, file_id, enc_done, header_checked, current_field, needs_existing_check
        if current_field == "meta":
            meta_bytes = bytes(meta_buf)
            meta_buf.clear()
            file_id = validate_client_metadata(meta_bytes)
            # Defer SQLite/disk duplicate check to asyncio.to_thread() so we never
            # run blocking I/O inside the event loop callback.
            needs_existing_check = True
            if len(header_prefix) == CONTAINER_HEADER_BYTES and not header_checked:
                validate_container_header(header_prefix, file_id)
                header_checked = True
        elif current_field == "enc":
            enc_done = True
        current_field = None

    def _on_end() -> None:
        nonlocal multipart_finished
        multipart_finished = True

    parser = MultipartParser(
        boundary,
        callbacks={
            "on_part_begin": _on_part_begin,
            "on_header_field": _on_header_field,
            "on_header_value": _on_header_value,
            "on_header_end": _on_header_end,
            "on_headers_finished": _on_headers_finished,
            "on_part_data": _on_part_data,
            "on_part_end": _on_part_end,
            "on_end": _on_end,
        },
    )

    async def _flush_enc_buffer() -> None:
        nonlocal enc_flush_buf, tmp_enc_path, tmp_enc_handle
        if not enc_flush_buf:
            return
        if tmp_enc_path is None:
            await asyncio.to_thread(ensure_storage_dirs, paths)
            tmp_enc_path, tmp_enc_handle = await asyncio.to_thread(
                create_temp_file, paths.files_dir
            )
        # Swap buffers instead of copying with bytes(): the worker thread owns
        # payload exclusively, so even task cancellation cannot cause a data race.
        payload = enc_flush_buf
        enc_flush_buf = bytearray()
        assert tmp_enc_handle is not None
        await asyncio.to_thread(write_all, tmp_enc_handle, payload)

    try:
        async for raw_chunk in request.stream():
            if not raw_chunk:
                continue
            raw_bytes_seen += len(raw_chunk)
            if raw_bytes_seen > max_raw_bytes:
                raise ApiError(
                    413,
                    "PAYLOAD_TOO_LARGE",
                    "Upload exceeds maximum allowed size.",
                )
            # Slice oversized ASGI chunks so enc_flush_buf stays bounded in memory.
            offset = 0
            chunk_total = len(raw_chunk)
            while offset < chunk_total:
                slice_end = min(offset + BUFFER_SIZE, chunk_total)
                parser.write(raw_chunk[offset:slice_end])
                offset = slice_end
                if needs_existing_check and file_id is not None:
                    needs_existing_check = False
                    await asyncio.to_thread(_raise_existing_entry_error, paths, file_id)
                if len(enc_flush_buf) >= BUFFER_SIZE or enc_done:
                    await _flush_enc_buffer()

        parser.finalize()
        if needs_existing_check and file_id is not None:
            needs_existing_check = False
            await asyncio.to_thread(_raise_existing_entry_error, paths, file_id)
        await _flush_enc_buffer()

        if not multipart_finished:
            raise ApiError(
                400,
                "INVALID_MULTIPART",
                "Incomplete or truncated multipart upload body.",
            )

        if not seen_enc or not seen_meta or meta_bytes is None or file_id is None:
            raise ApiError(
                400,
                "INVALID_REQUEST",
                "Both 'enc' and 'meta' multipart file fields are required.",
            )

        validate_container_header(header_prefix, file_id)

        # Guaranteed non-None because validate_container_header requires >= 25 bytes.
        assert tmp_enc_path is not None and tmp_enc_handle is not None
        await asyncio.to_thread(_sync_and_close, tmp_enc_handle)
        tmp_enc_handle = None

        handed_off = True
        return await asyncio.to_thread(
            commit_staged_enc,
            tmp_enc_path,
            enc_size,
            enc_hasher.hexdigest(),
            meta_bytes,
            storage_dir,
            owner_id=owner_id,
        )
    except MultipartParseError:
        raise ApiError(
            400,
            "INVALID_MULTIPART",
            "Malformed multipart upload body.",
        ) from None
    except UnicodeDecodeError:
        raise ApiError(
            400,
            "INVALID_MULTIPART",
            "Multipart field name is not valid UTF-8.",
        ) from None
    finally:
        if not handed_off and tmp_enc_path is not None:
            # Synchronous unlink guarantees cleanup even under task cancellation.
            cleanup_temp_file(tmp_enc_path, tmp_enc_handle)
