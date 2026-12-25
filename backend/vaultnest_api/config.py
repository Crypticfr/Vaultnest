"""Configuration for the VaultNest FastAPI layer (Python 3.11+)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from vaultnest_storage import DEFAULT_STORAGE_DIR

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8000
DEFAULT_MAX_UPLOAD_BYTES = 100 * 1024 * 1024  # 100 MiB


@dataclass(frozen=True)
class ApiSettings:
    """Runtime settings for the local-only VaultNest storage API."""

    storage_dir: Path = DEFAULT_STORAGE_DIR
    max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT

    def __post_init__(self) -> None:
        if self.host != DEFAULT_HOST:
            raise ValueError(
                f"Refusing to bind to non-loopback host {self.host!r}; "
                f"only {DEFAULT_HOST!r} is allowed until authentication exists."
            )
        if not (1 <= self.port <= 65535):
            raise ValueError(f"Port must be between 1 and 65535, got {self.port}.")
        if self.max_upload_bytes < 1:
            raise ValueError(
                f"max_upload_bytes must be positive, got {self.max_upload_bytes}."
            )

    @classmethod
    def from_env(cls) -> ApiSettings:
        """Load settings from environment variables with strict validation."""
        storage_dir = Path(os.environ.get("VAULTNEST_STORAGE_DIR", str(DEFAULT_STORAGE_DIR)))
        host = os.environ.get("VAULTNEST_HOST", DEFAULT_HOST)
        port_raw = os.environ.get("VAULTNEST_PORT", str(DEFAULT_PORT))
        max_raw = os.environ.get("VAULTNEST_MAX_UPLOAD_BYTES", str(DEFAULT_MAX_UPLOAD_BYTES))

        try:
            port = int(port_raw)
        except ValueError as exc:
            raise ValueError(f"Invalid VAULTNEST_PORT: {port_raw!r}") from exc

        try:
            max_upload_bytes = int(max_raw)
        except ValueError as exc:
            raise ValueError(f"Invalid VAULTNEST_MAX_UPLOAD_BYTES: {max_raw!r}") from exc

        return cls(
            storage_dir=storage_dir,
            max_upload_bytes=max_upload_bytes,
            host=host,
            port=port,
        )
