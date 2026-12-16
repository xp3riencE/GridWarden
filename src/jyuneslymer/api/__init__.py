"""HTTP layer: the security gateway (``/v1``), the admin API and the dashboard."""

from __future__ import annotations

from .app import create_app

__all__ = ["create_app"]
