"""Interface 1: OpenAPI REST API routes for Manzanita Supply."""

from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from poppy_mock_company.operations import (
    build_return_or_exchange_terms,
    can_session_approve,
    create_operation_record,
    execute_return_or_exchange,
    serialize_operation,
    should_decline_approval,
)
from poppy_mock_company.session import (
    PoppyProtocolError,
    parse_poppy_approval,
    verify_poppy_request,
)
from poppy_mock_company.state import MockCompanyState
from poppy_mock_company.url_helpers import resolve_base_url


class ReturnRequest(BaseModel):
    item_id: str
    replacement_sku: str | None = None
    reason: str | None = None


def create_openapi_router(
    state: MockCompanyState,
    configured_base_url: str = "",
    mount_prefix: str = "",
) -> APIRouter:
    router = APIRouter(tags=["openapi"])

    @router.get("/openapi.json")
    async def openapi_schema(request: Request) -> JSONResponse:
        base = resolve_base_url(request, configured_base_url, mount_prefix)
        schema: dict[str, Any] = {
            "openapi": "3.1.0",
            "info": {
                "title": "Manzanita Supply API",
                "version": "1.0.0",
                "description": (
                    "Poppy v1.0 OpenAPI REST interface for Manzanita Supply outdoor gear, "
                    "orders, returns, and exchanges."
                ),
            },
            "servers": [{"url": base}],
            "components": {
                "securitySchemes": {
                    "poppyOAuth": {
                        "type": "oauth2",
                        "flows": {
                            "authorizationCode": {
                                "authorizationUrl": f"{base}/oauth/authorize",
                                "tokenUrl": f"{base}/oauth/token",
                                "scopes": {
                                    "orders:read": "Read customer orders and shipment status",
                                    "orders:write": "Initiate returns and exchanges on orders",
                                    "poppy:browser-sign-in": "Sign the agent browser into the storefront",
                                },
                            }
                        },
                    }
                }
            },
            "paths": {
                "/api/products": {
                    "get": {
                        "operationId": "listProducts",
                        "summary": "Browse Manzanita Supply outdoor gear catalog (anonymous allowed)",
                        "parameters": [
                            {"name": "q", "in": "query", "schema": {"type": "string"}},
                            {"name": "category", "in": "query", "schema": {"type": "string"}},
                        ],
                        "responses": {"200": {"description": "Product list"}},
                    }
                },
                "/api/orders": {
                    "get": {
                        "operationId": "listOrders",
                        "summary": "List the authenticated user's orders",
                        "security": [{"poppyOAuth": ["orders:read"]}],
                        "responses": {"200": {"description": "Order list"}},
                    }
                },
                "/api/orders/{order_id}/return": {
                    "post": {
                        "operationId": "returnOrExchangeOrderItem",
                        "summary": "Return or exchange an item on an order (requires Operations v3 approval)",
                        "security": [{"poppyOAuth": ["orders:write"]}],
                        "parameters": [
                            {
                                "name": "order_id",
                                "in": "path",
                                "required": True,
                                "schema": {"type": "string"},
                            }
                        ],
                        "requestBody": {
                            "required": True,
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["item_id"],
                                        "properties": {
                                            "item_id": {"type": "string"},
                                            "replacement_sku": {"type": "string"},
                                            "reason": {"type": "string"},
                                        },
                                    }
                                }
                            },
                        },
                        "responses": {
                            "200": {"description": "Return or exchange completed"},
                            "403": {"description": "Operations approval required or declined"},
                        },
                    }
                },
            },
        }
        return JSONResponse(schema)

    @router.get("/api/products")
    async def list_products(
        request: Request,
        q: str | None = None,
        category: str | None = None,
    ) -> JSONResponse:
        # Anonymous allowed; verify Poppy-Session if present
        if "poppy-session" in request.headers:
            try:
                verify_poppy_request(
                    request,
                    state,
                    configured_base_url=configured_base_url,
                    mount_prefix=mount_prefix,
                    require_session=True,
                    require_auth=False,
                )
            except PoppyProtocolError as err:
                return err.to_response()

        products = list(state.products)
        if q:
            needle = q.strip().lower()
            products = [
                p
                for p in products
                if needle in p["name"].lower()
                or needle in p["description"].lower()
                or needle in p["sku"].lower()
                or needle in p["category"].lower()
            ]
        if category:
            cat = category.strip().lower()
            products = [p for p in products if p["category"].lower() == cat]
        return JSONResponse({"products": products, "total": len(products)})

    @router.get("/api/orders")
    async def list_orders(request: Request) -> JSONResponse:
        try:
            ctx = verify_poppy_request(
                request,
                state,
                configured_base_url=configured_base_url,
                mount_prefix=mount_prefix,
                require_session=True,
                require_auth=True,
                required_scopes=["orders:read"],
            )
        except PoppyProtocolError as err:
            return err.to_response()

        assert ctx.access_token is not None
        orders = [
            o for o in state.orders.values() if o["account_id"] == ctx.access_token.account_id
        ]
        return JSONResponse(
            {
                "orders": orders,
                "session_id": ctx.session.sid if ctx.session else None,
            }
        )

    @router.post("/api/orders/{order_id}/return")
    async def return_order_item(
        order_id: str,
        payload: ReturnRequest,
        request: Request,
    ) -> JSONResponse:
        try:
            ctx = verify_poppy_request(
                request,
                state,
                configured_base_url=configured_base_url,
                mount_prefix=mount_prefix,
                require_session=True,
                require_auth=True,
                required_scopes=["orders:write"],
            )
        except PoppyProtocolError as err:
            return err.to_response()

        assert ctx.session is not None and ctx.access_token is not None

        if ctx.extensions.get("operations") != "3":
            return JSONResponse(
                {"error": "extension_required", "extension": "operations"},
                status_code=403,
            )

        summary, terms = build_return_or_exchange_terms(
            state,
            order_id=order_id,
            item_id=payload.item_id,
            replacement_sku=payload.replacement_sku,
            reason=payload.reason,
        )
        if summary is None or terms is None:
            return JSONResponse({"error": "not_found", "message": "Order, item, or SKU not found"}, status_code=404)

        requested_fp = state.fingerprint_terms(terms)
        raw_approval = request.headers.get("poppy-approval")

        if raw_approval:
            approval = parse_poppy_approval(raw_approval)
            if approval is not None:
                op_id = str(approval["operation_id"])
                rev = str(approval["revision"])
                rec = state.operations.get(op_id)
                if (
                    rec is not None
                    and rec.interface == "api"
                    and can_session_approve(rec, ctx.session, ctx.access_token.account_id)
                ):
                    # Check 2: At-most-once execution
                    if rec.status == "performed" and rec.result is not None:
                        return JSONResponse(rec.result, status_code=200)

                    # Check 3: Exact revision, not expired, and matching requested terms
                    if (
                        rec.revision == rev
                        and rec.expires_at_ts >= time.time()
                        and rec.action_fingerprint == requested_fp
                    ):
                        base = resolve_base_url(request, configured_base_url, mount_prefix)
                        declined = should_decline_approval(rec, approval, base_url=base)
                        if declined is not None:
                            rec.status = "declined"
                            return JSONResponse(
                                {"error": "approval_declined", **declined},
                                status_code=403,
                            )

                        receipt = execute_return_or_exchange(state, rec, approval)
                        return JSONResponse(receipt, status_code=200)

                    # Revision mismatch/expired -> issue new revision under same operation_id
                    new_rec = create_operation_record(
                        state,
                        interface="api",
                        session=ctx.session,
                        account_id=ctx.access_token.account_id,
                        summary=summary,
                        terms=terms,
                        existing_operation_id=op_id,
                    )
                    return JSONResponse(
                        {"error": "approval_required", "operation": serialize_operation(new_rec)},
                        status_code=403,
                    )

        # No valid approval yet -> create operation and return HTTP 403 approval_required
        op_rec = create_operation_record(
            state,
            interface="api",
            session=ctx.session,
            account_id=ctx.access_token.account_id,
            summary=summary,
            terms=terms,
        )
        return JSONResponse(
            {"error": "approval_required", "operation": serialize_operation(op_rec)},
            status_code=403,
        )

    return router
