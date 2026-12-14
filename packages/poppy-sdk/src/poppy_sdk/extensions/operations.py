"""Poppy v1.0 Operations extension (version 3).

Supports parsing approval requests and declines across all four interfaces
(OpenAPI/HTTP APIs, MCP, Conversations, Websites) and building exact-terms
user/agent approval payloads and headers.
"""

from __future__ import annotations

import re
import time
from datetime import UTC, datetime
from typing import Any

import httpx

from poppy_sdk.crypto import generate_random_id
from poppy_sdk.models import (
    ConversationMessage,
    Operation,
    OperationAlternative,
    OperationApproval,
    OperationApprovalDeclined,
    OperationApprovalRequired,
    OperationDecline,
    OperationStatusResponse,
    PoppyProtocolError,
)
from poppy_sdk.session import PoppySession

OPERATIONS_EXTENSION_NAME = "operations"
OPERATIONS_EXTENSION_VERSION = "3"
MCP_APPROVAL_META_KEY = "personalagentprotocol.org/approval"

_SF_DICT_PAIR_RE = re.compile(r'([a-z0-9_-]+)\s*=\s*(?:"([^"]*)"|(-?\d+))')


# ---------------------------------------------------------------------------
# Parsing Approval Requests & Declines across API / MCP / Conversation / Web
# ---------------------------------------------------------------------------


def parse_api_operation(status_code: int, body: Any) -> Operation | None:
    """Parse an API HTTP 403 `approval_required` JSON body into an Operation."""
    if status_code != 403 or not isinstance(body, dict):
        return None
    if body.get("error") != "approval_required":
        return None
    raw_op = body.get("operation")
    if not isinstance(raw_op, dict):
        return None
    return Operation.model_validate(raw_op)


def parse_api_decline(status_code: int, body: Any) -> OperationDecline | None:
    """Parse an API HTTP 403 `approval_declined` JSON body into an OperationDecline."""
    if status_code != 403 or not isinstance(body, dict):
        return None
    if body.get("error") != "approval_declined":
        return None
    return OperationDecline.model_validate(body)


def parse_mcp_operation(tool_result: Any) -> Operation | None:
    """Parse an MCP tool error result (`isError: true`, `structuredContent.operation`)."""
    if not isinstance(tool_result, dict) or not tool_result.get("isError"):
        return None
    sc = tool_result.get("structuredContent")
    if not isinstance(sc, dict):
        return None
    raw_op = sc.get("operation")
    if not isinstance(raw_op, dict):
        return None
    return Operation.model_validate(raw_op)


def parse_mcp_decline(tool_result: Any) -> OperationDecline | None:
    """Parse an MCP tool error result (`isError: true`, `structuredContent.error == approval_declined`)."""
    if not isinstance(tool_result, dict) or not tool_result.get("isError"):
        return None
    sc = tool_result.get("structuredContent")
    if not isinstance(sc, dict) or sc.get("error") != "approval_declined":
        return None
    return OperationDecline.model_validate(sc)


def parse_conversation_operation(
    message: ConversationMessage | dict[str, Any],
) -> Operation | None:
    """Extract an Operation from a Company ConversationMessage (`extensions.operations.operation`)."""
    ext = (
        message.extensions
        if isinstance(message, ConversationMessage)
        else message.get("extensions")
    )
    if not isinstance(ext, dict):
        return None
    ops = ext.get(OPERATIONS_EXTENSION_NAME)
    if not isinstance(ops, dict):
        return None
    raw_op = ops.get("operation")
    if not isinstance(raw_op, dict):
        return None
    return Operation.model_validate(raw_op)


def parse_conversation_decline(
    message: ConversationMessage | dict[str, Any],
) -> OperationDecline | None:
    """Extract an OperationDecline from a Company ConversationMessage (`extensions.operations.declined`)."""
    ext = (
        message.extensions
        if isinstance(message, ConversationMessage)
        else message.get("extensions")
    )
    if not isinstance(ext, dict):
        return None
    ops = ext.get(OPERATIONS_EXTENSION_NAME)
    if not isinstance(ops, dict):
        return None
    raw_declined = ops.get("declined")
    if not isinstance(raw_declined, dict):
        return None
    return OperationDecline.model_validate(raw_declined)


def parse_web_operation_header(header_value: str | None) -> tuple[str, str] | None:
    """Parse a website `Poppy-Operation` RFC 9651 Dictionary header into `(sid, ref)`."""
    if not header_value:
        return None
    parsed: dict[str, str] = {}
    for match in _SF_DICT_PAIR_RE.finditer(header_value):
        if match.group(2) is not None:
            parsed[match.group(1)] = match.group(2)
    sid = parsed.get("sid")
    ref = parsed.get("ref")
    if not sid or not ref:
        return None
    return sid, ref


# ---------------------------------------------------------------------------
# Building Approvals & Declines (Exact revision/terms binding)
# ---------------------------------------------------------------------------


def check_operation_expired(
    operation: Operation, *, now: datetime | None = None
) -> bool:
    """Return True if the operation's `expires_at` timestamp has passed."""
    current = now or datetime.now(UTC)
    expires = datetime.fromisoformat(operation.expires_at.replace("Z", "+00:00"))
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=UTC)
    return current >= expires


def build_user_approval(
    operation: Operation,
    *,
    input_type: str = "tap",
    approved_at: int | None = None,
    reference: str | None = None,
) -> OperationApproval:
    """Build a user-approved OperationApproval bound to the exact operation_id & revision."""
    return OperationApproval(
        operation_id=operation.operation_id,
        revision=operation.revision,
        approver="user",
        approved_at=int(time.time()) if approved_at is None else int(approved_at),
        input_type=input_type,
        reference=reference or generate_random_id(prefix="apr_", nbytes=10),
    )


def build_agent_approval(
    operation: Operation,
    *,
    approved_at: int | None = None,
    reference: str | None = None,
) -> OperationApproval:
    """Build an agent-approved OperationApproval bound to the exact operation_id & revision.

    Per ext-operations §6, `input_type` MUST NOT be included with `approver="agent"`.
    """
    return OperationApproval(
        operation_id=operation.operation_id,
        revision=operation.revision,
        approver="agent",
        approved_at=int(time.time()) if approved_at is None else int(approved_at),
        input_type=None,
        reference=reference or generate_random_id(prefix="apr_", nbytes=10),
    )


def _escape_sf_string(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def format_poppy_approval_header(approval: OperationApproval) -> str:
    """Format an OperationApproval as an RFC 9651 Dictionary for `Poppy-Approval`."""
    parts = [
        f'operation_id="{_escape_sf_string(approval.operation_id)}"',
        f'revision="{_escape_sf_string(approval.revision)}"',
        f'approver="{_escape_sf_string(approval.approver)}"',
    ]
    if approval.approved_at is not None:
        parts.append(f"approved_at={int(approval.approved_at)}")
    if approval.approver == "user" and approval.input_type is not None:
        parts.append(f'input_type="{_escape_sf_string(approval.input_type)}"')
    if approval.reference is not None:
        parts.append(f'reference="{_escape_sf_string(approval.reference)}"')
    return ", ".join(parts)


def parse_poppy_approval_header(header_value: str) -> OperationApproval:
    """Parse an RFC 9651 `Poppy-Approval` Dictionary header into an OperationApproval."""
    parsed: dict[str, Any] = {}
    for match in _SF_DICT_PAIR_RE.finditer(header_value):
        key = match.group(1)
        if match.group(2) is not None:
            parsed[key] = match.group(2)
        elif match.group(3) is not None:
            parsed[key] = int(match.group(3))
    if parsed.get("approver") == "agent":
        parsed.pop("input_type", None)
    return OperationApproval.model_validate(parsed)


def _approval_dict(approval: OperationApproval) -> dict[str, Any]:
    data = approval.model_dump(exclude_none=True)
    if approval.approver == "agent":
        data.pop("input_type", None)
    return data


def build_mcp_approval_meta(approval: OperationApproval) -> dict[str, Any]:
    """Build the MCP `_meta` object carrying `personalagentprotocol.org/approval`."""
    return {MCP_APPROVAL_META_KEY: _approval_dict(approval)}


def build_conversation_approval_extension(approval: OperationApproval) -> dict[str, Any]:
    """Build the Conversation message `extensions` object carrying `operations.approval`."""
    return {OPERATIONS_EXTENSION_NAME: {"approval": _approval_dict(approval)}}


def build_decline_payload(
    operation_id: str,
    revision: str,
    *,
    reason: str | None = None,
    alternative: OperationAlternative | None = None,
    include_error: bool = True,
) -> dict[str, Any]:
    """Build a decline payload for API/MCP (`include_error=True`) or Conversation (`include_error=False`)."""
    decline = OperationDecline(
        operation_id=operation_id,
        revision=revision,
        reason=reason,
        alternative=alternative,
    )
    payload = decline.model_dump(exclude_none=True)
    if include_error:
        payload = {"error": "approval_declined", **payload}
    return payload


# ---------------------------------------------------------------------------
# Website Operations Endpoint Client (ext-operations §4 & §6)
# ---------------------------------------------------------------------------


class OperationsClient:
    """Client for website Operations extension `endpoint` (fetch, approve, status)."""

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

    async def _post(
        self,
        session: PoppySession,
        payload: dict[str, Any],
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        headers = session.build_headers(
            "POST",
            self.endpoint,
            extra_headers={"Content-Type": "application/json", **(extra_headers or {})},
        )
        if self._external_client is not None:
            return await self._external_client.post(
                self.endpoint, json=payload, headers=headers, follow_redirects=False
            )
        async with httpx.AsyncClient(timeout=self._timeout) as client:
            return await client.post(
                self.endpoint, json=payload, headers=headers, follow_redirects=False
            )

    async def fetch_operation(
        self, session: PoppySession, ref: str
    ) -> Operation | OperationStatusResponse:
        """Fetch an operation (HTTP 403) or its status (HTTP 200) by website `ref`."""
        resp = await self._post(session, {"ref": ref})
        body = resp.json() if resp.content else {}
        if resp.status_code == 200:
            return OperationStatusResponse.model_validate(body)
        op = parse_api_operation(resp.status_code, body)
        if op is not None:
            return op
        raise PoppyProtocolError(
            body.get("error", "invalid_request"),
            f"Operations endpoint returned HTTP {resp.status_code}",
            status_code=resp.status_code,
            details=body,
        )

    async def submit_website_approval(
        self,
        session: PoppySession,
        ref: str,
        approval: OperationApproval,
    ) -> bool:
        """Record an approval for a website operation at `endpoint` (returns True on HTTP 204)."""
        resp = await self._post(
            session,
            {"ref": ref},
            extra_headers={"Poppy-Approval": format_poppy_approval_header(approval)},
        )
        if resp.status_code == 204:
            return True
        body = resp.json() if resp.content else {}
        decline = parse_api_decline(resp.status_code, body)
        if decline is not None:
            raise OperationApprovalDeclined(decline, status_code=resp.status_code, raw_response=resp)
        new_op = parse_api_operation(resp.status_code, body)
        if new_op is not None:
            raise OperationApprovalRequired(new_op, status_code=resp.status_code, raw_response=resp)
        raise PoppyProtocolError(
            body.get("error", "invalid_request"),
            f"Website approval failed with HTTP {resp.status_code}",
            status_code=resp.status_code,
            details=body,
        )
