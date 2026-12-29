"""Authentication, session management, and rate limiting for VaultNest API.

Security notes:
- The server NEVER receives raw passwords, wrapKey, or masterKey.
- Client authKey (32 bytes) is hashed with salted Argon2id (argon2-cffi) before
  storing; raw authKey is discarded immediately after hashing/verification.
- Session tokens are 256-bit CSPRNG strings; only SHA-256(token) is stored.
- Unknown usernames receive deterministic fake KDF params (HMAC of username
  with a persisted server secret) and undergo a dummy Argon2id verification to
  reduce username-enumeration timing/response leaks.
- Rate limiter uses in-memory sliding windows with lazy pruning (no polling
  or background threads).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import threading
import time
from collections import deque
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import Request

from vaultnest_storage import db, validate_file_id

from .errors import ApiError

SESSION_COOKIE_NAME = "vn_session"
USERNAME_RE = re.compile(r"^[a-z0-9._-]{3,64}\Z")

AUTH_KEY_BYTES = 32
SALT_BYTES = 16
NONCE_BYTES = 24
WRAPPED_KEY_CT_BYTES = 48  # 32B masterKey + 16B Poly1305 tag

MIN_KDF_OPSLIMIT = 2
MAX_KDF_OPSLIMIT = 16
MIN_KDF_MEMLIMIT = 64 * 1024 * 1024   # 64 MiB
MAX_KDF_MEMLIMIT = 1024 * 1024 * 1024 # 1 GiB

# Instantiate once at import time to reuse Argon2id settings across requests.
_HASHER = PasswordHasher()
# Precomputed dummy hash for constant-work verification on unknown usernames.
_DUMMY_VERIFIER = _HASHER.hash(secrets.token_bytes(AUTH_KEY_BYTES))
_FAKE_KDF_SECRET_KEY = "fake_kdf_secret"


@dataclass(frozen=True)
class AuthenticatedUser:
    """User record resolved from a validated session cookie."""

    user_id: str
    username: str
    quota_bytes: int
    index_version: int
    token_hash: str


class RateLimiter:
    """Bounded in-memory sliding-window rate limiter with lazy pruning."""

    def __init__(self, max_events: int, window_seconds: float, max_keys: int = 4096) -> None:
        self._max_events = max_events
        self._window = window_seconds
        self._max_keys = max_keys
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def _prune_bucket(self, bucket: deque[float], cutoff: float) -> None:
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

    def _evict_stale_if_needed(self, cutoff: float) -> None:
        if len(self._buckets) < self._max_keys:
            return
        stale_keys = [
            key for key, dq in self._buckets.items()
            if not dq or dq[-1] <= cutoff
        ]
        for key in stale_keys:
            del self._buckets[key]
        # Hard cap against cardinality floods: drop oldest bucket if still full.
        if len(self._buckets) >= self._max_keys:
            oldest_key = next(iter(self._buckets))
            del self._buckets[oldest_key]

    def hit(self, key: str) -> int:
        """Record an attempt for key. Returns 0 if allowed, else retry-after seconds."""
        now = time.monotonic()
        cutoff = now - self._window
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                self._evict_stale_if_needed(cutoff)
                bucket = deque()
                self._buckets[key] = bucket
            else:
                self._prune_bucket(bucket, cutoff)

            if len(bucket) >= self._max_events:
                retry_after = max(1, int(self._window - (now - bucket[0])) + 1)
                return retry_after

            bucket.append(now)
            return 0


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _to_iso_z(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


def normalize_username(raw: object) -> str:
    """Normalize and strictly validate a lowercase ASCII username."""
    if not isinstance(raw, str):
        raise ApiError(400, "INVALID_USERNAME", "Username must be a string.")
    username = raw.strip().lower()
    if not USERNAME_RE.match(username):
        raise ApiError(
            400,
            "INVALID_USERNAME",
            "Username must be 3-64 characters using only a-z, 0-9, '.', '_', or '-'.",
        )
    return username


def decode_base64_exact(raw: object, expected_len: int, field: str) -> bytes:
    """Strictly decode a base64 string and require an exact decoded byte length."""
    if not isinstance(raw, str) or not raw:
        raise ApiError(400, "INVALID_AUTH_PAYLOAD", f"Field {field!r} must be a base64 string.")
    try:
        decoded = base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError):
        raise ApiError(400, "INVALID_AUTH_PAYLOAD", f"Field {field!r} is not valid base64.") from None
    if len(decoded) != expected_len:
        raise ApiError(
            400,
            "INVALID_AUTH_PAYLOAD",
            f"Field {field!r} must decode to exactly {expected_len} bytes.",
        )
    return decoded


def validate_kdf_params(raw: object) -> dict[str, Any]:
    """Validate KDF bounds (blocks downgrade tampering and DoS values)."""
    if not isinstance(raw, dict):
        raise ApiError(400, "INVALID_KDF_PARAMS", "Field 'kdf' must be an object.")
    if raw.get("algorithm") != "argon2id13":
        raise ApiError(400, "INVALID_KDF_PARAMS", "Unsupported KDF algorithm.")
    opslimit = raw.get("opslimit")
    memlimit = raw.get("memlimit")
    if type(opslimit) is not int or not (MIN_KDF_OPSLIMIT <= opslimit <= MAX_KDF_OPSLIMIT):
        raise ApiError(
            400,
            "INVALID_KDF_PARAMS",
            f"KDF opslimit must be an integer between {MIN_KDF_OPSLIMIT} and {MAX_KDF_OPSLIMIT}.",
        )
    if type(memlimit) is not int or not (MIN_KDF_MEMLIMIT <= memlimit <= MAX_KDF_MEMLIMIT):
        raise ApiError(
            400,
            "INVALID_KDF_PARAMS",
            f"KDF memlimit must be an integer between {MIN_KDF_MEMLIMIT} and {MAX_KDF_MEMLIMIT}.",
        )
    salt_b64 = raw.get("salt")
    decode_base64_exact(salt_b64, SALT_BYTES, "kdf.salt")
    return {
        "algorithm": "argon2id13",
        "opslimit": opslimit,
        "memlimit": memlimit,
        "salt": salt_b64,
    }


def validate_wrapped_key(raw: object, field: str) -> dict[str, str]:
    """Validate an opaque wrapped master key envelope (24B nonce, 48B ciphertext)."""
    if not isinstance(raw, dict):
        raise ApiError(400, "INVALID_AUTH_PAYLOAD", f"Field {field!r} must be an object.")
    nonce = raw.get("nonce")
    ciphertext = raw.get("ciphertext")
    decode_base64_exact(nonce, NONCE_BYTES, f"{field}.nonce")
    decode_base64_exact(ciphertext, WRAPPED_KEY_CT_BYTES, f"{field}.ciphertext")
    return {"nonce": nonce, "ciphertext": ciphertext}


def hash_auth_key(auth_key: bytes) -> str:
    """Hash client authKey with salted Argon2id (never store raw authKey)."""
    return _HASHER.hash(auth_key)


def verify_auth_key(stored_verifier: str, auth_key: bytes) -> bool:
    """Verify client authKey against a stored Argon2id verifier."""
    try:
        return _HASHER.verify(stored_verifier, auth_key)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def hash_session_token(token: str) -> str:
    """Return SHA-256 hex digest of an opaque session token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_session_record(
    conn: sqlite3.Connection,
    user_id: str,
    ttl_seconds: int,
) -> str:
    """Create a random 256-bit session token, store only its SHA-256 hash, return raw token."""
    now = _utc_now()
    now_iso = _to_iso_z(now)
    expires_iso = _to_iso_z(now + timedelta(seconds=ttl_seconds))
    # Lazy cleanup avoids any background timer or polling loop.
    db.delete_expired_sessions(conn, now_iso)
    raw_token = secrets.token_urlsafe(32)
    db.create_session(conn, hash_session_token(raw_token), user_id, now_iso, expires_iso)
    return raw_token


def build_fake_login_params(conn: sqlite3.Connection, username: str) -> dict[str, Any]:
    """Generate deterministic fake KDF params so unknown usernames mimic real ones."""
    secret = db.get_or_create_server_secret(conn, _FAKE_KDF_SECRET_KEY)
    digest = hmac.new(secret, username.encode("utf-8"), hashlib.sha256).digest()
    fake_account_id = digest[:16].hex()
    fake_salt = base64.b64encode(digest[16:32]).decode("ascii")
    return {
        "accountId": fake_account_id,
        "kdf": {
            "algorithm": "argon2id13",
            "opslimit": MIN_KDF_OPSLIMIT,
            "memlimit": MIN_KDF_MEMLIMIT,
            "salt": fake_salt,
        },
    }


def register_user(
    storage_dir: Path,
    payload: dict[str, Any],
    *,
    default_quota_bytes: int,
    session_ttl_seconds: int,
) -> tuple[str, dict[str, Any]]:
    """Validate and register a new user, returning (raw_session_token, user_response)."""
    username = normalize_username(payload.get("username"))
    account_id = payload.get("accountId")
    if not isinstance(account_id, str):
        raise ApiError(400, "INVALID_AUTH_PAYLOAD", "Field 'accountId' must be a hex string.")
    try:
        user_id = validate_file_id(account_id)
    except Exception:
        raise ApiError(
            400,
            "INVALID_AUTH_PAYLOAD",
            "Field 'accountId' must be 32 lowercase hexadecimal characters.",
        ) from None

    kdf = validate_kdf_params(payload.get("kdf"))
    auth_key = decode_base64_exact(payload.get("authKey"), AUTH_KEY_BYTES, "authKey")
    pw_wrapped = validate_wrapped_key(
        payload.get("passwordWrappedMasterKey"), "passwordWrappedMasterKey"
    )
    rec_wrapped = validate_wrapped_key(
        payload.get("recoveryWrappedMasterKey"), "recoveryWrappedMasterKey"
    )

    auth_verifier = hash_auth_key(auth_key)
    now_iso = _to_iso_z(_utc_now())

    with closing(db.connect(storage_dir)) as conn:
        try:
            db.create_user(
                conn,
                user_id=user_id,
                username=username,
                auth_verifier=auth_verifier,
                kdf_algorithm=kdf["algorithm"],
                kdf_opslimit=kdf["opslimit"],
                kdf_memlimit=kdf["memlimit"],
                kdf_salt=kdf["salt"],
                pw_wrapped_master_key=json.dumps(pw_wrapped),
                rec_wrapped_master_key=json.dumps(rec_wrapped),
                quota_bytes=default_quota_bytes,
                created_at=now_iso,
                updated_at=now_iso,
            )
        except sqlite3.IntegrityError:
            raise ApiError(
                409,
                "ACCOUNT_EXISTS",
                "Username or account ID is already registered.",
            ) from None
        raw_token = create_session_record(conn, user_id, session_ttl_seconds)

    return raw_token, {
        "accountId": user_id,
        "username": username,
        "kdf": kdf,
        "passwordWrappedMasterKey": pw_wrapped,
        "recoveryWrappedMasterKey": rec_wrapped,
        "indexVersion": 0,
        "quotaBytes": default_quota_bytes,
        "usedBytes": 0,
    }


def get_login_params(storage_dir: Path, payload: dict[str, Any]) -> dict[str, Any]:
    """Return KDF parameters for login, or deterministic fake params if unknown."""
    username = normalize_username(payload.get("username"))
    with closing(db.connect(storage_dir)) as conn:
        row = db.find_user_by_username(conn, username)
        if row is None:
            return build_fake_login_params(conn, username)
        return {
            "accountId": row["user_id"],
            "kdf": {
                "algorithm": row["kdf_algorithm"],
                "opslimit": row["kdf_opslimit"],
                "memlimit": row["kdf_memlimit"],
                "salt": row["kdf_salt"],
            },
        }


def login_user(
    storage_dir: Path,
    payload: dict[str, Any],
    *,
    session_ttl_seconds: int,
) -> tuple[str, dict[str, Any]]:
    """Verify client authKey and issue a hashed session token."""
    username = normalize_username(payload.get("username"))
    auth_key = decode_base64_exact(payload.get("authKey"), AUTH_KEY_BYTES, "authKey")

    # Look up the user first and close the connection before Argon2id CPU work
    # so we do not hold a SQLite fd or WAL read snapshot during hashing.
    with closing(db.connect(storage_dir)) as conn:
        row = db.find_user_by_username(conn, username)

    if row is None:
        # Dummy Argon2id check keeps timing closer to real-user verification.
        verify_auth_key(_DUMMY_VERIFIER, auth_key)
        raise ApiError(401, "INVALID_CREDENTIALS", "Invalid username or credentials.")

    if not verify_auth_key(row["auth_verifier"], auth_key):
        raise ApiError(401, "INVALID_CREDENTIALS", "Invalid username or credentials.")

    with closing(db.connect(storage_dir)) as conn:
        raw_token = create_session_record(conn, row["user_id"], session_ttl_seconds)
        used_bytes = db.get_user_used_bytes(conn, row["user_id"])

    return raw_token, {
        "accountId": row["user_id"],
        "username": row["username"],
        "passwordWrappedMasterKey": json.loads(row["pw_wrapped_master_key"]),
        "recoveryWrappedMasterKey": json.loads(row["rec_wrapped_master_key"]),
        "indexVersion": row["index_version"],
        "quotaBytes": row["quota_bytes"],
        "usedBytes": used_bytes,
    }


def logout_session(storage_dir: Path, raw_token: str | None) -> None:
    """Revoke the session matching raw_token, if present."""
    if not raw_token or not (storage_dir / "vaultnest.db").exists():
        return
    token_hash = hash_session_token(raw_token)
    with closing(db.connect(storage_dir)) as conn:
        db.delete_session(conn, token_hash)


def authenticate_request(request: Request, storage_dir: Path) -> AuthenticatedUser:
    """Validate the session cookie and return the authenticated user."""
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_token:
        raise ApiError(401, "AUTH_REQUIRED", "Authentication required.")
    if not (storage_dir / "vaultnest.db").exists():
        raise ApiError(401, "AUTH_REQUIRED", "Authentication required.")

    token_hash = hash_session_token(raw_token)
    now_iso = _to_iso_z(_utc_now())
    with closing(db.connect(storage_dir)) as conn:
        row = db.find_active_session(conn, token_hash, now_iso)
    if row is None:
        raise ApiError(401, "AUTH_REQUIRED", "Invalid or expired session.")

    return AuthenticatedUser(
        user_id=row["user_id"],
        username=row["username"],
        quota_bytes=int(row["quota_bytes"]),
        index_version=int(row["index_version"]),
        token_hash=token_hash,
    )
