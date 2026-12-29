"""FastAPI application factory for the VaultNest opaque storage & auth API.

- No CORS middleware is enabled.
- No signal handlers are installed (Uvicorn manages process signals).
- Blocking file and Argon2id work runs in normal `def` handlers (threadpool)
  so the event loop never blocks.
- Every /files route requires a valid session cookie and scopes queries by owner_id.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
from contextlib import closing
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

from vaultnest_storage import (
    StorageError,
    db,
    delete_file,
    iter_verified_enc_chunks,
    load_record_and_paths,
    open_verified_enc_file,
    read_verified_metadata,
    scan_files,
)

from .auth import (
    SESSION_COOKIE_NAME,
    RateLimiter,
    authenticate_request,
    get_login_params,
    login_user,
    logout_session,
    register_user,
)
from .config import ApiSettings
from .errors import ApiError, error_response, storage_error_to_api_error
from .security import LocalSecurityMiddleware
from .upload import handle_streaming_upload

logger = logging.getLogger("vaultnest_api")
MAX_AUTH_JSON_BYTES = 16 * 1024  # 16 KiB cap on auth JSON request bodies


def _client_ip(request: Request) -> str:
    return request.client.host if request.client is not None else "unknown"


def _check_rate_limit(limiter: RateLimiter, key: str) -> None:
    retry_after = limiter.hit(key)
    if retry_after > 0:
        raise ApiError(
            429,
            "RATE_LIMITED",
            f"Too many requests. Try again in {retry_after} second(s).",
        )


async def _read_auth_json(request: Request) -> dict[str, Any]:
    raw_len = request.headers.get("content-length")
    if raw_len is not None and raw_len.isascii() and raw_len.isdigit():
        if int(raw_len) > MAX_AUTH_JSON_BYTES:
            raise ApiError(413, "PAYLOAD_TOO_LARGE", "Auth request body is too large.")
    buf = bytearray()
    async for chunk in request.stream():
        if len(buf) + len(chunk) > MAX_AUTH_JSON_BYTES:
            raise ApiError(413, "PAYLOAD_TOO_LARGE", "Auth request body is too large.")
        buf.extend(chunk)
    try:
        parsed = json.loads(buf.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ApiError(400, "INVALID_JSON", "Request body must be valid UTF-8 JSON.") from None
    if not isinstance(parsed, dict):
        raise ApiError(400, "INVALID_JSON", "Request body must be a JSON object.")
    return parsed


def _set_session_cookie(response: JSONResponse, token: str, cfg: ApiSettings) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=cfg.session_ttl_seconds,
        httponly=True,
        samesite="strict",
        secure=cfg.secure_cookie,
        path="/",
    )


def _clear_session_cookie(response: JSONResponse, cfg: ApiSettings) -> None:
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        httponly=True,
        samesite="strict",
        secure=cfg.secure_cookie,
        path="/",
    )


def create_app(settings: ApiSettings | None = None) -> FastAPI:
    """Create and configure the VaultNest storage FastAPI app."""
    cfg = settings if settings is not None else ApiSettings.from_env()
    # Initialize storage dir, WAL mode, 0600 perms, and schema migrations once at startup.
    db.init_db(cfg.storage_dir)
    app = FastAPI(
        title="VaultNest Storage API",
        version="0.2.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = cfg

    ip_limiter = RateLimiter(max_events=cfg.ip_rate_limit, window_seconds=60.0)
    login_limiter = RateLimiter(max_events=cfg.login_rate_limit, window_seconds=60.0)
    # Caps simultaneous Argon2id operations per Uvicorn worker process so bursts
    # cannot spike RAM (~64 MiB each) or starve file I/O worker threads.
    # Multiple Uvicorn workers each keep an independent semaphore limit.
    auth_semaphore = asyncio.Semaphore(cfg.max_concurrent_auth)
    app.state.auth_semaphore = auth_semaphore

    async def _run_auth_bounded(fn: Any, *args: Any, **kwargs: Any) -> Any:
        """Run blocking Argon2id work under auth_semaphore with exactly-once release.

        Handles all cancellation points without leaking or double-releasing:
        - Cancelled while waiting on acquire(): never acquired, no worker queued.
        - Cancelled while queued (before worker starts): releases immediately and
          marks cancelled_before_start so the worker skips Argon2id when dequeued.
        - Cancelled while running: keeps slot held until the worker's finally runs.
        """
        await auth_semaphore.acquire()
        loop = asyncio.get_running_loop()
        state_lock = threading.Lock()
        state = "queued"  # "queued" -> "started" | "cancelled_before_start"
        released = False

        def _release_once() -> None:
            nonlocal released
            if not released:
                released = True
                auth_semaphore.release()

        def _consume_exception(done_fut: asyncio.Future[Any]) -> None:
            # Prevents "Future exception was never retrieved" if a cancelled caller
            # detached before a running worker raised.
            if not done_fut.cancelled():
                done_fut.exception()

        def _worker() -> Any:
            nonlocal state
            with state_lock:
                if state == "cancelled_before_start":
                    return None
                state = "started"
            try:
                return fn(*args, **kwargs)
            finally:
                try:
                    loop.call_soon_threadsafe(_release_once)
                except RuntimeError:
                    # Event loop already closed during process shutdown.
                    pass

        try:
            fut = loop.run_in_executor(None, _worker)
        except BaseException:
            _release_once()
            raise

        fut.add_done_callback(_consume_exception)
        try:
            return await asyncio.shield(fut)
        except asyncio.CancelledError:
            release_now = False
            with state_lock:
                if state == "queued":
                    state = "cancelled_before_start"
                    release_now = True
            if release_now:
                _release_once()
            raise
        except BaseException:
            # Idempotent: handles worker exceptions cleanly before/with callback.
            _release_once()
            raise

    # Pure ASGI middleware enforcing loopback Host headers and exact-origin POST/DELETE.
    app.add_middleware(LocalSecurityMiddleware)

    @app.exception_handler(ApiError)
    async def _handle_api_error(_request: Request, exc: ApiError) -> JSONResponse:
        return error_response(exc.status_code, exc.code, exc.message)

    @app.exception_handler(StorageError)
    async def _handle_storage_error(_request: Request, exc: StorageError) -> JSONResponse:
        api_err = storage_error_to_api_error(exc)
        if api_err.status_code in (500, 503):
            logger.error("Storage error [%s]: %s", exc.code, exc.message)
        elif api_err.status_code == 507:
            logger.info("Storage quota exceeded [%s]", exc.code)
        return error_response(api_err.status_code, api_err.code, api_err.message)

    @app.exception_handler(Exception)
    async def _handle_unexpected_error(_request: Request, _exc: Exception) -> JSONResponse:
        logger.exception("Unhandled error in storage API")
        return error_response(500, "INTERNAL_ERROR", "Internal server error.")

    # --- Authentication endpoints ---

    @app.post("/auth/register", status_code=201)
    async def auth_register(request: Request) -> JSONResponse:
        if not cfg.allow_signup:
            raise ApiError(403, "SIGNUP_DISABLED", "Account registration is disabled.")
        ip = _client_ip(request)
        _check_rate_limit(ip_limiter, f"reg:{ip}")
        payload = await _read_auth_json(request)
        raw_token, body = await _run_auth_bounded(
            register_user,
            cfg.storage_dir,
            payload,
            default_quota_bytes=cfg.default_quota_bytes,
            session_ttl_seconds=cfg.session_ttl_seconds,
        )
        response = JSONResponse(
            status_code=201,
            content=body,
            headers={"X-Content-Type-Options": "nosniff"},
        )
        _set_session_cookie(response, raw_token, cfg)
        return response

    @app.post("/auth/login/params")
    async def auth_login_params(request: Request) -> JSONResponse:
        ip = _client_ip(request)
        _check_rate_limit(ip_limiter, f"params:{ip}")
        payload = await _read_auth_json(request)
        body = await asyncio.to_thread(get_login_params, cfg.storage_dir, payload)
        return JSONResponse(
            status_code=200,
            content=body,
            headers={"X-Content-Type-Options": "nosniff"},
        )

    @app.post("/auth/login")
    async def auth_login(request: Request) -> JSONResponse:
        ip = _client_ip(request)
        _check_rate_limit(ip_limiter, f"login:{ip}")
        payload = await _read_auth_json(request)
        raw_user = payload.get("username")
        user_key = raw_user.strip().lower() if isinstance(raw_user, str) else ""
        _check_rate_limit(login_limiter, f"{ip}:{user_key}")

        raw_token, body = await _run_auth_bounded(
            login_user,
            cfg.storage_dir,
            payload,
            session_ttl_seconds=cfg.session_ttl_seconds,
        )
        response = JSONResponse(
            status_code=200,
            content=body,
            headers={"X-Content-Type-Options": "nosniff"},
        )
        _set_session_cookie(response, raw_token, cfg)
        return response

    @app.post("/auth/logout")
    def auth_logout(request: Request) -> JSONResponse:
        logout_session(cfg.storage_dir, request.cookies.get(SESSION_COOKIE_NAME))
        response = JSONResponse(
            status_code=200,
            content={"ok": True},
            headers={"X-Content-Type-Options": "nosniff"},
        )
        _clear_session_cookie(response, cfg)
        return response

    @app.get("/auth/me")
    def auth_me(request: Request) -> JSONResponse:
        user = authenticate_request(request, cfg.storage_dir)
        with closing(db.connect(cfg.storage_dir)) as conn:
            used_bytes = db.get_user_used_bytes(conn, user.user_id)
        return JSONResponse(
            status_code=200,
            content={
                "accountId": user.user_id,
                "username": user.username,
                "quotaBytes": user.quota_bytes,
                "usedBytes": used_bytes,
                "indexVersion": user.index_version,
            },
            headers={"X-Content-Type-Options": "nosniff"},
        )

    # --- Authenticated, owner-scoped file endpoints ---

    @app.post("/files", status_code=201)
    async def upload_file(request: Request) -> JSONResponse:
        # Authenticate BEFORE streaming the upload body so unauthenticated
        # callers cannot consume disk or bandwidth.
        user = await asyncio.to_thread(authenticate_request, request, cfg.storage_dir)
        record = await handle_streaming_upload(
            request=request,
            storage_dir=cfg.storage_dir,
            max_upload_bytes=cfg.max_upload_bytes,
            owner_id=user.user_id,
        )
        return JSONResponse(
            status_code=201,
            content=record.to_dict(),
            headers={"X-Content-Type-Options": "nosniff"},
        )

    @app.get("/files")
    def list_stored_files(request: Request) -> dict[str, list[dict[str, Any]]]:
        user = authenticate_request(request, cfg.storage_dir)
        records, errors = scan_files(storage_dir=cfg.storage_dir, owner_id=user.user_id)
        for err in errors:
            logger.warning(
                "Skipped invalid server record %s [%s]: %s",
                err.name,
                err.code,
                err.message,
            )
        return {"files": [rec.to_dict() for rec in records]}

    @app.get("/files/{file_id}")
    def download_enc_file(file_id: str, request: Request) -> StreamingResponse:
        user = authenticate_request(request, cfg.storage_dir)
        # Validate the record and open the file BEFORE returning StreamingResponse
        # so missing or invalid files return a proper HTTP error status.
        record, enc_path, _ = load_record_and_paths(
            file_id, storage_dir=cfg.storage_dir, owner_id=user.user_id
        )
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
    def download_meta_file(file_id: str, request: Request) -> Response:
        user = authenticate_request(request, cfg.storage_dir)
        record, meta_bytes = read_verified_metadata(
            file_id, storage_dir=cfg.storage_dir, owner_id=user.user_id
        )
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
    def remove_file(file_id: str, request: Request) -> dict[str, Any]:
        user = authenticate_request(request, cfg.storage_dir)
        result = delete_file(file_id, storage_dir=cfg.storage_dir, owner_id=user.user_id)
        return {
            "fileId": result.file_id,
            "removedRecord": result.removed_record,
            "removedMeta": result.removed_meta,
            "removedEnc": result.removed_enc,
            "wasIncomplete": result.was_incomplete,
        }

    return app
