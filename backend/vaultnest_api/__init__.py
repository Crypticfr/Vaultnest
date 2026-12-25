"""FastAPI layer over VaultNest's opaque storage module (Python 3.11+)."""

from .app import create_app
from .config import ApiSettings

__all__ = ["ApiSettings", "create_app"]
