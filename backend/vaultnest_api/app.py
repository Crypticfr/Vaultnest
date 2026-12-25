"""FastAPI application factory for the local-only VaultNest opaque storage API.

- No CORS middleware is enabled.
- No signal handlers are installed (Uvicorn manages process signals).
- Blocking file endpoints use normal `def` handlers so FastAPI runs them in
  the worker threadpool without blocking the event loop.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

from vaultnest_storage import (
    StorageError,
    delete_file,
    iter_verified_enc_chunks,
    load_record_and_paths,
    open_verified_enc_file,
    read_verified_metadata,
    scan_files,
)

from .config import ApiSettings
from .errors import ApiError, error_response, storage_error_to_api_error
from .security import LocalSecurityMiddleware
from .upload import handle_streaming_upload

logger = logging.getLogger("vaultnest_api")


def create_app(settings: ApiSettings | None = None) -> FastAPI:
    """Create and configure the VaultNest storage FastAPI app."""
    cfg = settings if settings is not None else ApiSettings.from_env()
    app = FastAPI(
        title="VaultNest Storage API",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = cfg

    # Pure ASGI middleware enforcing loopback Host headers and exact-origin POST/DELETE.
    app.add_middleware(LocalSecurityMiddleware)

    @app.exception_handler(ApiError)
    async def _handle_api_error(_request: Request, exc: ApiError) -> JSONResponse:
        return error_response(exc.status_code, exc.code, exc.message)

    @app.exception_handler(StorageError)
    async def _handle_storage_error(_request: Request, exc: StorageError) -> JSONResponse:
        api_err = storage_error_to_api_error(exc)
        if api_err.status_code >= 500:
            logger.error("Storage error [%s]: %s", exc.code, exc.message)
        return error_response(api_err.status_code, api_err.code, api_err.message)

    @app.exception_handler(Exception)
    async def _handle_unexpected_error(_request: Request, _exc: Exception) -> JSONResponse:
        logger.exception("Unhandled error in storage API")
        return error_response(500, "INTERNAL_ERROR", "Internal server error.")

    @app.post("/files", status_code=201)
    async def upload_file(request: Request) -> JSONResponse:
        # async def only to stream request.stream() directly to disk on the storage
        # drive without /tmp spooling; every blocking disk call runs in asyncio.to_thread.
        record = await handle_streaming_upload(
            request=request,
            storage_dir=cfg.storage_dir,
            max_upload_bytes=cfg.max_upload_bytes,
        )
        return JSONResponse(
            status_code=201,
            content=record.to_dict(),
            headers={"X-Content-Type-Options": "nosniff"},
        )

    @app.get("/files")
    def list_stored_files() -> dict[str, list[dict[str, Any]]]:
        records, errors = scan_files(storage_dir=cfg.storage_dir)
        for err in errors:
            logger.warning(
                "Skipped invalid server record %s [%s]: %s",
                err.name,
                err.code,
                err.message,
            )
        return {"files": [rec.to_dict() for rec in records]}

    @app.get("/files/{file_id}")
    def download_enc_file(file_id: str) -> StreamingResponse:
        # Validate the record and open the file BEFORE returning StreamingResponse
        # so missing or invalid files return a proper HTTP error status.
        record, enc_path, _ = load_record_and_paths(file_id, storage_dir=cfg.storage_dir)
        handle = open_verified_enc_file(record, enc_path)
        return StreamingResponse(
            iter_verified_enc_chunks(record, handle, close_handle=True),
            media_type="application/octet-stream",
            headers={
                "Content-Length": str(record.stored_size),
                "Content-Disposition": f'attachment; filename="{record.file_id}.enc"',
                "X-Content-Type-Options": "nosniff",
            },
        )

    @app.get("/files/{file_id}/meta")
    def download_meta_file(file_id: str) -> Response:
        record, meta_bytes = read_verified_metadata(file_id, storage_dir=cfg.storage_dir)
        return Response(
            content=meta_bytes,
            media_type="application/json",
            headers={
                "Content-Length": str(len(meta_bytes)),
                "Content-Disposition": f'attachment; filename="{record.file_id}.meta.json"',
                "X-Content-Type-Options": "nosniff",
            },
        )

    @app.delete("/files/{file_id}")
    def remove_file(file_id: str) -> dict[str, Any]:
        result = delete_file(file_id, storage_dir=cfg.storage_dir)
        return {
            "fileId": result.file_id,
            "removedRecord": result.removed_record,
            "removedMeta": result.removed_meta,
            "removedEnc": result.removed_enc,
            "wasIncomplete": result.was_incomplete,
        }

    return app
