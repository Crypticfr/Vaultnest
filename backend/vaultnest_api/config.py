"""Configuration for the VaultNest FastAPI layer (Python 3.11+)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from vaultnest_storage import DEFAULT_STORAGE_DIR

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8000
DEFAULT_MAX_UPLOAD_BYTES = 100 * 1024 * 1024        # 100 MiB
DEFAULT_QUOTA_BYTES = 10 * 1024 * 1024 * 1024       # 10 GiB
DEFAULT_SESSION_TTL_SECONDS = 7 * 24 * 3600         # 7 days
DEFAULT_ALLOW_SIGNUP = False
DEFAULT_SECURE_COOKIE = False
DEFAULT_LOGIN_RATE_LIMIT = 5                        # per IP+username per minute
DEFAULT_IP_RATE_LIMIT = 20                          # per IP per minute
DEFAULT_MAX_CONCURRENT_AUTH = 2                     # bounds Argon2id RAM (~128 MiB max)


def _parse_bool_env(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    lowered = raw.strip().lower()
    if lowered in ("1", "true", "yes"):
        return True
    if lowered in ("0", "false", "no"):
        return False
    raise ValueError(f"Invalid boolean for {name}: {raw!r}")


def _parse_positive_int_env(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"Invalid integer for {name}: {raw!r}") from exc
    if value < 1:
        raise ValueError(f"{name} must be positive, got {value}.")
    return value


@dataclass(frozen=True)
class ApiSettings:
    """Runtime settings for the local-only VaultNest storage API.

    Always binds to 127.0.0.1 (place behind a reverse proxy/HTTPS for LAN/VPN access).
    """

    storage_dir: Path = DEFAULT_STORAGE_DIR
    max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES
    port: int = DEFAULT_PORT
    allow_signup: bool = DEFAULT_ALLOW_SIGNUP
    secure_cookie: bool = DEFAULT_SECURE_COOKIE
    session_ttl_seconds: int = DEFAULT_SESSION_TTL_SECONDS
    default_quota_bytes: int = DEFAULT_QUOTA_BYTES
    login_rate_limit: int = DEFAULT_LOGIN_RATE_LIMIT
    ip_rate_limit: int = DEFAULT_IP_RATE_LIMIT
    max_concurrent_auth: int = DEFAULT_MAX_CONCURRENT_AUTH

    def __post_init__(self) -> None:
        if not (1 <= self.port <= 65535):
            raise ValueError(f"Port must be between 1 and 65535, got {self.port}.")
        if self.max_upload_bytes < 1:
            raise ValueError(
                f"max_upload_bytes must be positive, got {self.max_upload_bytes}."
            )
        if self.default_quota_bytes < 1:
            raise ValueError(
                f"default_quota_bytes must be positive, got {self.default_quota_bytes}."
            )
        if self.session_ttl_seconds < 1:
            raise ValueError(
                f"session_ttl_seconds must be positive, got {self.session_ttl_seconds}."
            )
        if self.login_rate_limit < 1 or self.ip_rate_limit < 1:
            raise ValueError("Rate limits must be positive.")
        if self.max_concurrent_auth < 1:
            raise ValueError("max_concurrent_auth must be positive.")

    @classmethod
    def from_env(cls) -> ApiSettings:
        """Load settings from environment variables with strict validation."""
        storage_dir = Path(os.environ.get("VAULTNEST_STORAGE_DIR", str(DEFAULT_STORAGE_DIR)))
        return cls(
            storage_dir=storage_dir,
            max_upload_bytes=_parse_positive_int_env(
                "VAULTNEST_MAX_UPLOAD_BYTES", DEFAULT_MAX_UPLOAD_BYTES
            ),
            port=_parse_positive_int_env("VAULTNEST_PORT", DEFAULT_PORT),
            allow_signup=_parse_bool_env("VAULTNEST_ALLOW_SIGNUP", DEFAULT_ALLOW_SIGNUP),
            secure_cookie=_parse_bool_env("VAULTNEST_SECURE_COOKIE", DEFAULT_SECURE_COOKIE),
            session_ttl_seconds=_parse_positive_int_env(
                "VAULTNEST_SESSION_TTL_SECONDS", DEFAULT_SESSION_TTL_SECONDS
            ),
            default_quota_bytes=_parse_positive_int_env(
                "VAULTNEST_DEFAULT_QUOTA_BYTES", DEFAULT_QUOTA_BYTES
            ),
        )
