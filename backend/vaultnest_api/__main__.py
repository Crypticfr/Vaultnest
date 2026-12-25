"""Run the VaultNest storage API bound strictly to 127.0.0.1."""

from __future__ import annotations

import uvicorn

from .app import create_app
from .config import ApiSettings, DEFAULT_HOST


def main() -> None:
    """Start Uvicorn bound to 127.0.0.1 without installing custom signal handlers."""
    settings = ApiSettings.from_env()
    app = create_app(settings)
    uvicorn.run(app, host=DEFAULT_HOST, port=settings.port)


if __name__ == "__main__":
    main()
