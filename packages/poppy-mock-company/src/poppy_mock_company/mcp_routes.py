"""Interface 2: Streamable HTTP JSON-RPC 2.0 MCP Server for Manzanita Supply."""

from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from poppy_mock_company.operations import (
    build_return_or_exchange_terms,
    can_session_approve,
    create_operation_record,
    execute_return_or_exchange,
    serialize_operation,
    should_decline_approval,
)
from poppy_mock_company.session import PoppyProtocolError, verify_poppy_request
from poppy_mock_company.state import MockCompanyState
from poppy_mock_company.url_helpers import resolve_base_url

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "search_catalog",
        "description": "Search Manzanita Supply's outdoor gear catalog by keyword or category.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search keyword"},
                "category": {"type": "string", "description": "Optional category filter"},
            },
        },
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "list_orders",
        "description": "List the signed-in user's Manzanita Supply orders (requires orders:read).",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "initiate_exchange",
        "description": (
            "Exchange an item on a Manzanita Supply order for a replacement SKU "
            "(requires orders:write and Poppy Operations v3 approval)."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["order_id", "item_id", "replacement_sku"],
            "properties": {
                "order_id": {"type": "string"},
                "item_id": {"type": "string"},
                "replacement_sku": {"type": "string"},
            },
        },
        "annotations": {"destructiveHint": True},
    },
]


def _jsonrpc_result(req_id: Any, result: dict[str, Any]) -> JSONResponse:
    return JSONResponse({"jsonrpc": "2.0", "id": req_id, "result": result})


def _jsonrpc_error(req_id: Any, code: int, message: str, data: dict[str, Any] | None = None) -> JSONResponse:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return JSONResponse({"jsonrpc": "2.0", "id": req_id, "error": err})


def create_mcp_router(
    state: MockCompanyState,
    configured_base_url: str = "",
    mount_prefix: str = "",
) -> APIRouter:
    router = APIRouter(tags=["mcp"])

    @router.post("/mcp")
    async def mcp_endpoint(request: Request) -> JSONResponse:
        base = resolve_base_url(request, configured_base_url, mount_prefix)
        mcp_url = f"{base}/mcp"
        mcp_prm_url = f"{base}/.well-known/oauth-protected-resource/mcp"

        try:
            body = await request.json()
        except Exception:
            return _jsonrpc_error(None, -32700, "Parse error")

        if not isinstance(body, dict) or body.get("jsonrpc") != "2.0":
            return _jsonrpc_error(body.get("id") if isinstance(body, dict) else None, -32600, "Invalid Request")

        req_id = body.get("id")
        method = body.get("method", "")
        params = body.get("params") or {}

        # Verify Poppy-Session when present (and enforce on account-scoped tools)
        require_auth = False
        required_scopes: list[str] | None = None
        if method == "tools/call":
            tool_name = params.get("name", "")
            if tool_name == "list_orders":
                require_auth = True
                required_scopes = ["orders:read"]
            elif tool_name == "initiate_exchange":
                require_auth = True
                required_scopes = ["orders:write"]

        try:
            ctx = verify_poppy_request(
                request,
                state,
                configured_base_url=configured_base_url,
                mount_prefix=mount_prefix,
                require_session=("poppy-session" in request.headers or require_auth),
                require_auth=require_auth,
                required_scopes=required_scopes,
                expected_resource=mcp_url if require_auth else None,
                resource_metadata_url=mcp_prm_url,
            )
        except PoppyProtocolError as err:
            return err.to_response()

        if method == "initialize":
            return _jsonrpc_result(
                req_id,
                {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "Manzanita Supply MCP", "version": "1.0.0"},
                },
            )

        if method == "notifications/initialized":
            return JSONResponse({}, status_code=202)

        if method == "tools/list":
            return _jsonrpc_result(req_id, {"tools": MCP_TOOLS})

        if method == "tools/call":
            tool_name = params.get("name", "")
            arguments = params.get("arguments") or {}
            meta = params.get("_meta") or {}

            if tool_name == "search_catalog":
                query = str(arguments.get("query", "")).strip().lower()
                category = str(arguments.get("category", "")).strip().lower()
                matches = list(state.products)
                if query:
                    matches = [
                        p
                        for p in matches
                        if query in p["name"].lower()
                        or query in p["description"].lower()
                        or query in p["sku"].lower()
                        or query in p["category"].lower()
                    ]
                if category:
                    matches = [p for p in matches if p["category"].lower() == category]
                lines = [
                    f"{p['name']} ({p['sku']}) — ${p['price']['amount']} {p['price']['currency']}"
                    for p in matches
                ]
                return _jsonrpc_result(
                    req_id,
                    {
                        "isError": False,
                        "content": [{"type": "text", "text": "\n".join(lines) or "No products matched."}],
                        "structuredContent": {"products": matches},
                    },
                )

            if tool_name == "list_orders":
                assert ctx.access_token is not None
                orders = [
                    o
                    for o in state.orders.values()
                    if o["account_id"] == ctx.access_token.account_id
                ]
                lines = [
                    f"{o['order_id']} ({o['order_number']}): {o['status']} — ${o['total']['amount']}"
                    for o in orders
                ]
                return _jsonrpc_result(
                    req_id,
                    {
                        "isError": False,
                        "content": [{"type": "text", "text": "\n".join(lines) or "No orders found."}],
                        "structuredContent": {"orders": orders},
                    },
                )

            if tool_name == "initiate_exchange":
                assert ctx.session is not None and ctx.access_token is not None
                if ctx.extensions.get("operations") != "3":
                    return _jsonrpc_result(
                        req_id,
                        {
                            "isError": True,
                            "content": [
                                {
                                    "type": "text",
                                    "text": "The Poppy operations extension (v3) is required to approve exchanges.",
                                }
                            ],
                        },
                    )

                order_id = str(arguments.get("order_id", ""))
                item_id = str(arguments.get("item_id", ""))
                replacement_sku = str(arguments.get("replacement_sku", ""))

                summary, terms = build_return_or_exchange_terms(
                    state,
                    order_id=order_id,
                    item_id=item_id,
                    replacement_sku=replacement_sku,
                )
                if summary is None or terms is None:
                    return _jsonrpc_result(
                        req_id,
                        {
                            "isError": True,
                            "content": [{"type": "text", "text": "Order, item, or replacement SKU not found."}],
                        },
                    )

                requested_fp = state.fingerprint_terms(terms)
                approval = meta.get("personalagentprotocol.org/approval")

                if isinstance(approval, dict) and "operation_id" in approval and "revision" in approval:
                    op_id = str(approval["operation_id"])
                    rev = str(approval["revision"])
                    rec = state.operations.get(op_id)
                    if (
                        rec is not None
                        and rec.interface == "mcp"
                        and can_session_approve(rec, ctx.session, ctx.access_token.account_id)
                    ):
                        if rec.status == "performed" and rec.result is not None:
                            return _jsonrpc_result(
                                req_id,
                                {
                                    "isError": False,
                                    "content": [
                                        {
                                            "type": "text",
                                            "text": f"Exchange already completed ({rec.result['return_id']}).",
                                        }
                                    ],
                                    "structuredContent": rec.result,
                                },
                            )

                        if (
                            rec.revision == rev
                            and rec.expires_at_ts >= time.time()
                            and rec.action_fingerprint == requested_fp
                        ):
                            declined = should_decline_approval(rec, approval, base_url=base)
                            if declined is not None:
                                rec.status = "declined"
                                return _jsonrpc_result(
                                    req_id,
                                    {
                                        "isError": True,
                                        "content": [{"type": "text", "text": declined["reason"]}],
                                        "structuredContent": {
                                            "error": "approval_declined",
                                            **declined,
                                        },
                                    },
                                )

                            receipt = execute_return_or_exchange(state, rec, approval)
                            return _jsonrpc_result(
                                req_id,
                                {
                                    "isError": False,
                                    "content": [
                                        {
                                            "type": "text",
                                            "text": f"Exchange confirmed ({receipt['return_id']}): {summary}",
                                        }
                                    ],
                                    "structuredContent": receipt,
                                },
                            )

                # Ask for approval via Poppy Operations v3 MCP format (ext-operations §4)
                op_rec = create_operation_record(
                    state,
                    interface="mcp",
                    session=ctx.session,
                    account_id=ctx.access_token.account_id,
                    summary=summary,
                    terms=terms,
                )
                return _jsonrpc_result(
                    req_id,
                    {
                        "isError": True,
                        "content": [
                            {
                                "type": "text",
                                "text": f"Not done yet. This needs approval: {summary}",
                            }
                        ],
                        "structuredContent": {"operation": serialize_operation(op_rec)},
                    },
                )

            return _jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name}")

        return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")

    return router
