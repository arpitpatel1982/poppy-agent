"""Poppy v1.0 MCP (Model Context Protocol) Streamable HTTP Client (Spec Section 7)."""

from __future__ import annotations

import itertools
from typing import Any

import httpx

from poppy_sdk.extensions.operations import (
    build_mcp_approval_meta,
    parse_mcp_decline,
    parse_mcp_operation,
)
from poppy_sdk.interfaces.openapi import _check_http_protocol_errors
from poppy_sdk.models import (
    OperationApproval,
    OperationApprovalDeclined,
    OperationApprovalRequired,
    PoppyProtocolError,
)
from poppy_sdk.session import PoppySession


class MCPClient:
    """JSON-RPC 2.0 Streamable HTTP MCP client with Poppy Session + OAuth + Operations support."""

    def __init__(
        self,
        endpoint: str,
        *,
        http_client: httpx.AsyncClient | None = None,
        timeout: float = 15.0,
    ) -> None:
        self.endpoint = endpoint
        self._external_client = http_client
        self._timeout = timeout
        self._id_counter = itertools.count(1)
        self.mcp_session_id: str | None = None

    async def _rpc(
        self,
        session: PoppySession,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        access_token: str | None = None,
        signed_out: bool = False,
    ) -> dict[str, Any]:
        req_id = next(self._id_counter)
        payload: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
        }
        if params is not None:
            payload["params"] = params

        extra: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if self.mcp_session_id:
            extra["Mcp-Session-Id"] = self.mcp_session_id

        headers = session.build_headers(
            "POST",
            self.endpoint,
            access_token=access_token,
            signed_out=signed_out,
            extra_headers=extra,
        )

        if self._external_client is not None:
            resp = await self._external_client.post(
                self.endpoint, json=payload, headers=headers, follow_redirects=False
            )
        else:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.post(
                    self.endpoint, json=payload, headers=headers, follow_redirects=False
                )

        _check_http_protocol_errors(resp)

        if resp.status_code >= 400:
            raise PoppyProtocolError(
                "mcp_http_error",
                f"MCP endpoint returned HTTP {resp.status_code}",
                status_code=resp.status_code,
            )

        new_sid = resp.headers.get("mcp-session-id")
        if new_sid:
            self.mcp_session_id = new_sid

        body = resp.json()
        if "error" in body and body["error"] is not None:
            err = body["error"]
            raise PoppyProtocolError(
                str(err.get("code", "mcp_error")),
                str(err.get("message", "MCP JSON-RPC error")),
                status_code=resp.status_code,
                details=err,
            )
        return body.get("result", {})

    async def initialize(
        self,
        session: PoppySession,
        *,
        client_name: str = "poppy-sdk",
        client_version: str = "1.0.0",
        protocol_version: str = "2025-06-18",
        access_token: str | None = None,
        signed_out: bool = False,
    ) -> dict[str, Any]:
        """Send MCP `initialize` handshake."""
        return await self._rpc(
            session,
            "initialize",
            params={
                "protocolVersion": protocol_version,
                "capabilities": {},
                "clientInfo": {"name": client_name, "version": client_version},
            },
            access_token=access_token,
            signed_out=signed_out,
        )

    async def list_tools(
        self,
        session: PoppySession,
        *,
        access_token: str | None = None,
        signed_out: bool = False,
    ) -> list[dict[str, Any]]:
        """Call MCP `tools/list` and return tool definitions."""
        result = await self._rpc(
            session,
            "tools/list",
            params={},
            access_token=access_token,
            signed_out=signed_out,
        )
        tools = result.get("tools", [])
        return list(tools) if isinstance(tools, list) else []

    async def call_tool(
        self,
        session: PoppySession,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        approval: OperationApproval | None = None,
        access_token: str | None = None,
        signed_out: bool = False,
    ) -> dict[str, Any]:
        """Call an MCP tool, injecting Operations approval in `_meta` when provided.

        Raises OperationApprovalRequired or OperationApprovalDeclined if the tool
        returns an Operations extension error result.
        """
        params: dict[str, Any] = {
            "name": name,
            "arguments": arguments or {},
        }
        if approval is not None:
            params["_meta"] = build_mcp_approval_meta(approval)

        result = await self._rpc(
            session,
            "tools/call",
            params=params,
            access_token=access_token,
            signed_out=signed_out,
        )

        op = parse_mcp_operation(result)
        if op is not None:
            raise OperationApprovalRequired(op, status_code=200, raw_response=result)

        decline = parse_mcp_decline(result)
        if decline is not None:
            raise OperationApprovalDeclined(decline, status_code=200, raw_response=result)

        return result
