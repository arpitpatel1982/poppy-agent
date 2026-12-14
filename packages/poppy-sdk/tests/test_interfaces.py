"""Unit tests for all 4 Poppy v1.0 Interface Clients (OpenAPI, MCP, Conversations, Web Browsing)."""

from __future__ import annotations

import json

import httpx
import pytest

from poppy_sdk.crypto import KeyPair
from poppy_sdk.extensions.operations import (
    MCP_APPROVAL_META_KEY,
    build_user_approval,
    parse_poppy_approval_header,
)
from poppy_sdk.interfaces.conversations import ConversationsClient
from poppy_sdk.interfaces.mcp import MCPClient
from poppy_sdk.interfaces.openapi import OpenAPIClient
from poppy_sdk.interfaces.web_browsing import WebBrowsingClient
from poppy_sdk.models import (
    AuthorizationChallengeError,
    DiscoveredCompany,
    OperationApprovalDeclined,
    OperationApprovalRequired,
    PoppyDiscoveryDocument,
    PoppyOrganization,
    PoppyProtocolError,
    PoppyWebConfig,
    SessionError,
)
from poppy_sdk.session import PoppySession, SessionManager


def _make_session() -> PoppySession:
    kp = KeyPair.generate_es256()
    mgr = SessionManager(
        client_id="https://agent.example/agent.json",
        root_keypair=kp,
        master_secret=b"m" * 32,
    )
    sess = mgr.start_session(
        user_handle="user-1",
        company_id="https://auth.shop.example",
        negotiated_extensions={"operations": "3", "disclosures": "1"},
    )
    sess.sign_in("at_token_1", scopes=["orders:read", "orders:write", "poppy:browser-sign-in"])
    return sess


@pytest.mark.asyncio
async def test_openapi_client_schema_approval_challenge_and_session_error() -> None:
    session = _make_session()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/openapi.json":
            assert "Poppy-Session" not in request.headers
            return httpx.Response(
                200,
                json={
                    "openapi": "3.1.0",
                    "paths": {
                        "/api/orders/{order_id}/return": {
                            "post": {"operationId": "returnOrder", "summary": "Return an order"}
                        }
                    },
                },
            )
        if request.url.path == "/api/orders/ord_1/return":
            assert "Poppy-Session" in request.headers
            assert "Idempotency-Key" in request.headers
            approval_hdr = request.headers.get("Poppy-Approval")
            if not approval_hdr:
                return httpx.Response(
                    403,
                    json={
                        "error": "approval_required",
                        "operation": {
                            "operation_id": "ret_1",
                            "revision": "rev_1",
                            "summary": "Return order ord_1 for $45.00 refund",
                            "terms": {"order_id": "ord_1", "refund": "45.00"},
                            "expires_at": "2030-01-01T00:00:00Z",
                        },
                    },
                )
            parsed = parse_poppy_approval_header(approval_hdr)
            assert parsed.operation_id == "ret_1"
            assert parsed.revision == "rev_1"
            assert parsed.approver == "user"
            return httpx.Response(200, json={"status": "returned", "order_id": "ord_1"})
        if request.url.path == "/api/declined":
            return httpx.Response(
                403,
                json={
                    "error": "approval_declined",
                    "operation_id": "cls_1",
                    "revision": "rev_9",
                    "reason": "Account holder required",
                },
            )
        if request.url.path == "/api/protected":
            return httpx.Response(
                403,
                headers={"WWW-Authenticate": 'Bearer error="insufficient_scope", scope="admin"'},
            )
        if request.url.path == "/api/ended":
            return httpx.Response(400, json={"error": "session_ended"})
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        oa = OpenAPIClient(http_client=client)
        schema = await oa.fetch_schema("https://api.shop.example/openapi.json")
        ops = oa.list_operations(schema)
        assert len(ops) == 1
        assert ops[0]["operation_id"] == "returnOrder"

        # Step 1: triggers OperationApprovalRequired
        with pytest.raises(OperationApprovalRequired) as exc_info:
            await oa.post(
                "https://api.shop.example/api/orders/ord_1/return",
                session=session,
                json={"reason": "too small"},
                auto_idempotency=True,
            )

        # Step 2: retry with exact-terms approval succeeds
        approval = build_user_approval(exc_info.value.operation, input_type="tap")
        resp = await oa.post(
            "https://api.shop.example/api/orders/ord_1/return",
            session=session,
            json={"reason": "too small"},
            idempotency_key="idem_2",
            approval=approval,
        )
        assert resp.status_code == 200
        assert resp.json()["status"] == "returned"

        with pytest.raises(OperationApprovalDeclined):
            await oa.post("https://api.shop.example/api/declined", session=session)

        with pytest.raises(AuthorizationChallengeError) as auth_exc:
            await oa.get("https://api.shop.example/api/protected", session=session)
        assert auth_exc.value.challenge.required_scopes == ["admin"]

        with pytest.raises(SessionError) as sess_exc:
            await oa.get("https://api.shop.example/api/ended", session=session)
        assert sess_exc.value.error == "session_ended"


@pytest.mark.asyncio
async def test_mcp_client_initialize_list_and_operations_approval() -> None:
    session = _make_session()

    def handler(request: httpx.Request) -> httpx.Response:
        assert "Poppy-Session" in request.headers
        body = json.loads(request.content)
        method = body["method"]
        if method == "initialize":
            return httpx.Response(
                200,
                headers={"Mcp-Session-Id": "mcp_sess_42"},
                json={"jsonrpc": "2.0", "id": body["id"], "result": {"protocolVersion": "2025-06-18"}},
            )
        if method == "tools/list":
            assert request.headers.get("Mcp-Session-Id") == "mcp_sess_42"
            return httpx.Response(
                200,
                json={"jsonrpc": "2.0", "id": body["id"], "result": {"tools": [{"name": "initiate_exchange"}]}},
            )
        if method == "tools/call":
            meta = body["params"].get("_meta", {})
            if MCP_APPROVAL_META_KEY not in meta:
                return httpx.Response(
                    200,
                    json={
                        "jsonrpc": "2.0",
                        "id": body["id"],
                        "result": {
                            "isError": True,
                            "content": [{"type": "text", "text": "Needs approval"}],
                            "structuredContent": {
                                "operation": {
                                    "operation_id": "exc_9",
                                    "revision": "rev_9",
                                    "terms": {"sku": "jacket-m"},
                                    "expires_at": "2030-01-01T00:00:00Z",
                                }
                            },
                        },
                    },
                )
            assert meta[MCP_APPROVAL_META_KEY]["operation_id"] == "exc_9"
            return httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": {"isError": False, "content": [{"type": "text", "text": "Exchange completed"}]},
                },
            )
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        mcp = MCPClient("https://mcp.shop.example/mcp", http_client=client)
        init_res = await mcp.initialize(session)
        assert init_res["protocolVersion"] == "2025-06-18"
        assert mcp.mcp_session_id == "mcp_sess_42"

        tools = await mcp.list_tools(session)
        assert [t["name"] for t in tools] == ["initiate_exchange"]

        with pytest.raises(OperationApprovalRequired) as exc_info:
            await mcp.call_tool(session, "initiate_exchange", {"sku": "jacket-m"})

        approval = build_user_approval(exc_info.value.operation)
        res = await mcp.call_tool(
            session, "initiate_exchange", {"sku": "jacket-m"}, approval=approval
        )
        assert res["isError"] is False


@pytest.mark.asyncio
async def test_conversations_client_full_lifecycle_and_sse() -> None:
    session = _make_session()
    sse_payload = (
        "event: working\n"
        'data: {"working": true}\n\n'
        "event: text-delta\n"
        'data: {"message_id": "m1", "text": "Checking "}\n\n'
        "event: unknown-future-event\n"
        'data: {"foo": "bar"}\n\n'
        "id: evt_10\n"
        'data: {"id":"evt_10","type":"authorization","created_at":"2026-10-08T19:04:00Z","error":"insufficient_scope","scope":"orders:write"}\n\n'
        "event: working\n"
        'data: {"working": false}\n\n'
    )

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "POST" and path == "/poppy/conversations":
            body = json.loads(request.content)
            if body.get("parent_conversation_id"):
                return httpx.Response(201, json={"conversation_id": "cnv_direct_1"})
            return httpx.Response(201, json={"conversation_id": "cnv_1"})
        if request.method == "POST" and path == "/poppy/conversations/cnv_1/messages":
            body = json.loads(request.content)
            if body["message"]["author"]["type"] == "human":
                assert "as_of_cursor" not in body["message"]
            return httpx.Response(202, json={"conversation_id": "cnv_1"})
        if request.method == "GET" and path == "/poppy/conversations/cnv_1/events":
            if "text/event-stream" in request.headers.get("accept", ""):
                return httpx.Response(
                    200,
                    headers={"Content-Type": "text/event-stream"},
                    content=sse_payload.encode(),
                )
            return httpx.Response(
                200,
                json={
                    "conversation_id": "cnv_1",
                    "events": [
                        {
                            "id": "evt_1",
                            "type": "message",
                            "created_at": "2026-10-08T19:03:00Z",
                            "message": {
                                "id": "msg_1",
                                "role": "company",
                                "author": {"type": "agent"},
                                "text": "Hello!",
                            },
                        }
                    ],
                    "cursor": "evt_1",
                    "has_more": False,
                    "working": False,
                    "handoff": "none",
                    "responder": "agent",
                    "closed": False,
                },
            )
        if request.method == "POST" and path.endswith(("/handoff", "/handoff/cancel", "/close")):
            return httpx.Response(202, json={"conversation_id": "cnv_1"})
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        cc = ConversationsClient("https://api.shop.example/poppy/conversations", http_client=client)
        conv = await cc.create(session, text="I want to return my jacket")
        assert conv.conversation_id == "cnv_1"

        # Human message omits as_of_cursor per Spec 8.4
        await cc.send_message(
            session, "cnv_1", text="Medium please", author_type="human", as_of_cursor="evt_1"
        )

        polled = await cc.poll_events(session, "cnv_1", wait=5)
        assert polled.cursor == "evt_1"
        assert polled.events[0].message is not None
        assert polled.events[0].message.text == "Hello!"

        # SSE stream
        streamed = [ev async for ev in cc.stream_events(session, "cnv_1")]
        types = [ev.type for ev in streamed]
        assert types == ["working", "text-delta", "authorization", "working"]
        challenge = cc.extract_sign_in_challenge(streamed)
        assert challenge is not None
        assert challenge.scope == "orders:write"

        # Handoff, cancel, Direct Conversation, close
        await cc.request_handoff(session, "cnv_1")
        await cc.cancel_handoff(session, "cnv_1")
        direct = await cc.start_direct_conversation(
            session, "cnv_1", user_requested_event_id="evt_req_1"
        )
        assert direct.conversation_id == "cnv_direct_1"
        await cc.close(session, "cnv_1")


@pytest.mark.asyncio
async def test_web_browsing_client_no_browse_and_cookie_join() -> None:
    session = _make_session()

    # No-browse policy check
    disabled_company = DiscoveredCompany(
        base_url="https://shop.example",
        company_id="https://auth.shop.example",
        poppy_document=PoppyDiscoveryDocument(
            protocol_version="1.0",
            organization=PoppyOrganization(name="Shop", domain="shop.example"),
            web=PoppyWebConfig(disabled=True),
        ),
    )
    assert WebBrowsingClient.is_browsing_allowed(disabled_company) is False
    with pytest.raises(PoppyProtocolError, match="web.disabled"):
        WebBrowsingClient.ensure_browsing_allowed(disabled_company)

    # Full 3-step browser join + signed-out page fetch
    company = DiscoveredCompany(
        base_url="https://shop.example",
        company_id="https://auth.shop.example",
        poppy_document=PoppyDiscoveryDocument(
            protocol_version="1.0",
            organization=PoppyOrganization(name="Shop", domain="shop.example"),
            web=PoppyWebConfig(
                browser_session_endpoint="https://shop.example/poppy/browser-session"
            ),
        ),
    )

    authorized_codes: set[str] = set()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == "/poppy/browser-session":
            return httpx.Response(
                200,
                headers={"Set-Cookie": "poppy_join=j1; Path=/"},
                text='<form method="post"><input type="hidden" name="code" value="bc_one_time_99"></form>',
            )
        if request.method == "POST" and request.url.path == "/poppy/browser-session/authorize":
            assert "Poppy-Session" in request.headers
            assert request.headers["Authorization"] == "Bearer at_token_1"
            code = json.loads(request.content)["code"]
            authorized_codes.add(code)
            return httpx.Response(204)
        if request.method == "POST" and request.url.path == "/poppy/browser-session":
            assert "poppy_join=j1" in request.headers.get("cookie", "")
            assert "code=bc_one_time_99" in request.content.decode()
            assert "bc_one_time_99" in authorized_codes
            return httpx.Response(
                302,
                headers={
                    "Set-Cookie": "sb_session=joined_ok; Path=/",
                    "Location": "https://shop.example/account/orders",
                },
            )
        if request.method == "GET" and request.url.path == "/help":
            assert "Poppy-Session" in request.headers
            assert "Authorization" not in request.headers
            return httpx.Response(200, text="Help page")
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as agent_http, httpx.AsyncClient(
        transport=transport
    ) as browser_http:
        wb = WebBrowsingClient(http_client=agent_http)
        join_resp = await wb.join_browser_session(
            session, company, browser_client=browser_http, signed_in=True
        )
        assert join_resp.status_code == 302
        assert browser_http.cookies.get("sb_session") == "joined_ok"

        help_resp = await wb.fetch_page_signed_out(
            session, "https://shop.example/help", company
        )
        assert help_resp.status_code == 200
