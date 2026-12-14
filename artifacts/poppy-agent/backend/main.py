"""Entrypoint for `uvicorn main:app --host 0.0.0.0 --port ${PORT:-8000}`."""

from __future__ import annotations

from poppy_agent_web.app import create_app

app = create_app()
