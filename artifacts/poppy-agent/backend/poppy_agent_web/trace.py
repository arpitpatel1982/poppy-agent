"""Protocol trace ring buffer with strict redaction of tokens and signed auth headers."""

from __future__ import annotations

import copy
import time
import uuid
from collections import deque
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field

REDACTED = "[REDACTED]"

SENSITIVE_HEADER_NAMES = {
    "authorization",
    "poppy-session",
    "dpop",
    "cookie",
    "set-cookie",
    "x-api-key",
    "proxy-authorization",
}

SENSITIVE_BODY_KEYS = {
    "access_token",
    "refresh_token",
    "id_token",
    "client_assertion",
    "code",
    "code_verifier",
    "password",
    "secret",
    "client_secret",
    "one_time_code",
    "otp_code",
    "poppy_dlg",
}


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    """Strictly redact all authentication, session, and credential HTTP headers."""
    redacted: dict[str, str] = {}
    for k, v in headers.items():
        if k.lower() in SENSITIVE_HEADER_NAMES:
            redacted[k] = REDACTED
        else:
            redacted[k] = str(v)
    return redacted


def redact_payload(data: Any) -> Any:
    """Recursively redact sensitive token, credential, and assertion fields in payloads."""
    if isinstance(data, dict):
        out: dict[str, Any] = {}
        for k, v in data.items():
            if str(k).lower() in SENSITIVE_BODY_KEYS and v is not None:
                out[k] = REDACTED
            else:
                out[k] = redact_payload(v)
        return out
    if isinstance(data, list):
        return [redact_payload(item) for item in data]
    return copy.deepcopy(data)


class ProtocolTraceEntry(BaseModel):
    id: str = Field(default_factory=lambda: f"trc_{uuid.uuid4().hex[:12]}")
    timestamp: str = Field(
        default_factory=lambda: datetime.now(UTC).isoformat()
    )
    interface: str
    summary: str
    method: str
    url: str
    request_headers: dict[str, str] = Field(default_factory=dict)
    request_body: Any = None
    status_code: int | None = None
    response_headers: dict[str, str] = Field(default_factory=dict)
    response_body: Any = None
    duration_ms: float = 0.0
    poppy_session_present: bool = False
    authorization_present: bool = False
    poppy_extensions: str | None = None


class TraceStore:
    """In-memory ring buffer of protocol exchanges for the Trace Inspector."""

    def __init__(self, max_entries: int = 200) -> None:
        self._entries: deque[ProtocolTraceEntry] = deque(maxlen=max_entries)

    def record(
        self,
        *,
        interface: str,
        summary: str,
        method: str,
        url: str,
        request_headers: dict[str, str] | None = None,
        request_body: Any = None,
        status_code: int | None = None,
        response_headers: dict[str, str] | None = None,
        response_body: Any = None,
        start_time: float | None = None,
    ) -> ProtocolTraceEntry:
        raw_req_headers = request_headers or {}
        req_headers = redact_headers(raw_req_headers)
        res_headers = redact_headers(response_headers or {})
        duration_ms = (
            round((time.perf_counter() - start_time) * 1000.0, 2)
            if start_time is not None
            else 0.0
        )
        poppy_ext = None
        poppy_sess = False
        auth_present = False
        for k, v in raw_req_headers.items():
            kl = k.lower()
            if kl == "poppy-session":
                poppy_sess = True
            elif kl == "authorization":
                auth_present = True
            elif kl == "poppy-extensions":
                poppy_ext = str(v)

        entry = ProtocolTraceEntry(
            interface=interface,
            summary=summary,
            method=method.upper(),
            url=url,
            request_headers=req_headers,
            request_body=redact_payload(request_body),
            status_code=status_code,
            response_headers=res_headers,
            response_body=redact_payload(response_body),
            duration_ms=duration_ms,
            poppy_session_present=poppy_sess,
            authorization_present=auth_present,
            poppy_extensions=poppy_ext,
        )
        self._entries.appendleft(entry)
        return entry

    def list(self, interface: str | None = None, limit: int = 100) -> list[ProtocolTraceEntry]:
        items = list(self._entries)
        if interface and interface != "all":
            items = [e for e in items if e.interface == interface]
        return items[:limit]

    def clear(self) -> None:
        self._entries.clear()
