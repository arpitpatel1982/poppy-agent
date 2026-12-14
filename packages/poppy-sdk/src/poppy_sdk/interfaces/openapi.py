"""Poppy v1.0 OpenAPI Interface Client (Spec Section 7)."""

from __future__ import annotations

from typing import Any

import httpx

from poppy_sdk.crypto import generate_random_id
from poppy_sdk.extensions.operations import (
    format_poppy_approval_header,
    parse_api_decline,
    parse_api_operation,
)
from poppy_sdk.models import (
    AuthorizationChallengeError,
    OperationApproval,
    OperationApprovalDeclined,
    OperationApprovalRequired,
    PoppyProtocolError,
    SessionError,
)
from poppy_sdk.oauth import parse_www_authenticate
from poppy_sdk.session import PoppySession

_SESSION_ERRORS = frozenset({"invalid_session", "session_ended", "version_unsupported"})


def _check_http_protocol_errors(resp: httpx.Response) -> None:
    """Inspect an HTTP response for Poppy Section 7 & Operations errors."""
    if resp.status_code < 400:
        return

    www_auth = resp.headers.get("www-authenticate")
    if resp.status_code in (401, 403) and www_auth:
        challenge = parse_www_authenticate(www_auth)
        raise AuthorizationChallengeError(challenge, status_code=resp.status_code)

    body: Any = {}
    if resp.content:
        try:
            body = resp.json()
        except Exception:
            body = {}

    if resp.status_code == 403 and isinstance(body, dict):
        op = parse_api_operation(resp.status_code, body)
        if op is not None:
            raise OperationApprovalRequired(op, status_code=403, raw_response=resp)
        decline = parse_api_decline(resp.status_code, body)
        if decline is not None:
            raise OperationApprovalDeclined(decline, status_code=403, raw_response=resp)
        if body.get("error") == "extension_required":
            raise PoppyProtocolError(
                "extension_required",
                f"Extension required: {body.get('extension')}",
                status_code=403,
                details=body,
            )

    if resp.status_code == 400 and isinstance(body, dict):
        err = body.get("error")
        if err in _SESSION_ERRORS:
            raise SessionError(
                err,
                body.get("error_description") or f"Session error: {err}",
                status_code=400,
                details=body,
            )


class OpenAPIClient:
    """Client for calling Poppy-advertised OpenAPI REST APIs with Session + OAuth + Operations."""

    def __init__(
        self,
        *,
        http_client: httpx.AsyncClient | None = None,
        timeout: float = 15.0,
    ) -> None:
        self._external_client = http_client
        self._timeout = timeout

    async def fetch_schema(self, schema_url: str) -> dict[str, Any]:
        """Fetch an OpenAPI 3.0/3.1 description document (no Session header per Spec 5.2)."""
        if self._external_client is not None:
            resp = await self._external_client.get(schema_url, follow_redirects=False)
        else:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.get(schema_url, follow_redirects=False)
        if resp.status_code != 200:
            raise PoppyProtocolError(
                "schema_fetch_failed",
                f"Failed to fetch OpenAPI schema from {schema_url}: HTTP {resp.status_code}",
                status_code=resp.status_code,
            )
        return resp.json()

    @staticmethod
    def list_operations(schema: dict[str, Any]) -> list[dict[str, Any]]:
        """Extract a summary list of endpoints/operations from an OpenAPI schema."""
        operations: list[dict[str, Any]] = []
        paths = schema.get("paths", {})
        if not isinstance(paths, dict):
            return operations
        for path, methods in paths.items():
            if not isinstance(methods, dict):
                continue
            for method, details in methods.items():
                if method.lower() not in (
                    "get",
                    "post",
                    "put",
                    "patch",
                    "delete",
                    "head",
                    "options",
                ):
                    continue
                if not isinstance(details, dict):
                    continue
                operations.append(
                    {
                        "method": method.upper(),
                        "path": path,
                        "operation_id": details.get("operationId"),
                        "summary": details.get("summary", ""),
                        "security": details.get("security"),
                    }
                )
        return operations

    async def request(
        self,
        method: str,
        url: str,
        *,
        session: PoppySession,
        json: Any = None,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        idempotency_key: str | None = None,
        auto_idempotency: bool = False,
        approval: OperationApproval | None = None,
        access_token: str | None = None,
        signed_out: bool = False,
        raise_on_protocol_error: bool = True,
    ) -> httpx.Response:
        """Send a Poppy-signed OpenAPI request with optional Idempotency-Key & Poppy-Approval."""
        extra: dict[str, str] = {}
        if headers:
            extra.update(headers)
        if idempotency_key is not None:
            extra["Idempotency-Key"] = idempotency_key
        elif auto_idempotency and method.upper() in ("POST", "PUT", "PATCH", "DELETE"):
            extra["Idempotency-Key"] = generate_random_id(prefix="idem_")
        if approval is not None:
            extra["Poppy-Approval"] = format_poppy_approval_header(approval)

        req_headers = session.build_headers(
            method,
            url,
            access_token=access_token,
            signed_out=signed_out,
            extra_headers=extra,
        )

        # Spec 3: never follow redirects carrying tokens or Session JWTs
        if self._external_client is not None:
            resp = await self._external_client.request(
                method.upper(),
                url,
                json=json,
                params=params,
                headers=req_headers,
                follow_redirects=False,
            )
        else:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.request(
                    method.upper(),
                    url,
                    json=json,
                    params=params,
                    headers=req_headers,
                    follow_redirects=False,
                )

        if raise_on_protocol_error:
            _check_http_protocol_errors(resp)
        return resp

    async def get(
        self, url: str, *, session: PoppySession, **kwargs: Any
    ) -> httpx.Response:
        return await self.request("GET", url, session=session, **kwargs)

    async def post(
        self, url: str, *, session: PoppySession, **kwargs: Any
    ) -> httpx.Response:
        return await self.request("POST", url, session=session, **kwargs)

    async def put(
        self, url: str, *, session: PoppySession, **kwargs: Any
    ) -> httpx.Response:
        return await self.request("PUT", url, session=session, **kwargs)

    async def patch(
        self, url: str, *, session: PoppySession, **kwargs: Any
    ) -> httpx.Response:
        return await self.request("PATCH", url, session=session, **kwargs)

    async def delete(
        self, url: str, *, session: PoppySession, **kwargs: Any
    ) -> httpx.Response:
        return await self.request("DELETE", url, session=session, **kwargs)
