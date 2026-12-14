"""Interface 3: Company Agent Conversations (Poppy v1.0 Section 8)."""

from __future__ import annotations

import hashlib
import json
import re
import time
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, StreamingResponse

from poppy_mock_company.operations import (
    build_return_or_exchange_terms,
    can_session_approve,
    create_operation_record,
    execute_return_or_exchange,
    serialize_operation,
    should_decline_approval,
)
from poppy_mock_company.session import PoppyProtocolError, verify_poppy_request
from poppy_mock_company.state import (
    ConversationRecord,
    MockCompanyState,
    PoppySessionRecord,
    random_id,
    utc_now_iso,
)
from poppy_mock_company.url_helpers import resolve_base_url

VALID_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,256}$")


def _body_hash(body: dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _append_event(conv: ConversationRecord, event: dict[str, Any]) -> dict[str, Any]:
    evt = {
        "id": random_id("evt", 6),
        "created_at": utc_now_iso(),
        **event,
    }
    conv.events.append(evt)
    return evt


def _build_events_response(
    conv: ConversationRecord,
    cursor: str | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    events = conv.events
    if cursor:
        idx = next((i for i, e in enumerate(events) if e["id"] == cursor), None)
        if idx is None:
            return None, "invalid_cursor"
        sliced = events[idx + 1 :]
    else:
        sliced = list(events)

    out_cursor = sliced[-1]["id"] if sliced else (cursor or (events[-1]["id"] if events else ""))
    return (
        {
            "conversation_id": conv.conversation_id,
            "events": sliced,
            "cursor": out_cursor,
            "has_more": False,
            "working": conv.working,
            "handoff": conv.handoff,
            "responder": conv.responder,
            "closed": conv.closed,
        },
        None,
    )


def _check_conversation_access(
    conv: ConversationRecord | None,
    session: PoppySessionRecord,
    account_id: str | None,
) -> JSONResponse | None:
    if conv is None or conv.client_id != session.client_id or conv.sub != session.sub:
        return JSONResponse({"error": "conversation_not_found"}, status_code=404)
    if conv.account_id is not None:
        if account_id is None:
            return JSONResponse(
                {"error": "unauthorized", "scope": "orders:read orders:write"},
                status_code=401,
                headers={
                    "WWW-Authenticate": 'Bearer realm="manzanita", scope="orders:read orders:write"'
                },
            )
        if account_id != conv.account_id:
            return JSONResponse({"error": "conversation_not_found"}, status_code=404)
    elif account_id is not None:
        conv.account_id = account_id
    return None


def _handle_incoming_message(
    state: MockCompanyState,
    conv: ConversationRecord,
    *,
    req_id: str,
    message: dict[str, Any],
    session: PoppySessionRecord,
    account_id: str | None,
    scopes: list[str],
    extensions: dict[str, str],
    base_url: str,
) -> None:
    """Record the user/agent message and generate Manzanita Supply's reply events."""
    author = message.get("author") or {"type": "agent"}
    author_type = author.get("type", "agent")
    if author_type not in ("agent", "human"):
        author_type = "agent"

    recorded_msg: dict[str, Any] = {
        "id": req_id,
        "role": "user",
        "author": {"type": author_type},
    }
    for key in ("text", "data", "context", "extensions", "as_of_cursor"):
        if key in message and message[key] is not None:
            if key == "as_of_cursor" and author_type == "human":
                continue
            recorded_msg[key] = message[key]

    _append_event(conv, {"type": "message", "message": recorded_msg})

    # If the message contains only context, no reply is needed
    if not any(k in message for k in ("text", "data", "extensions")):
        return

    text = str(message.get("text") or "")
    lower = text.lower()
    msg_extensions = message.get("extensions") or {}

    # 1. Operations approval sent inside conversation (ext-operations §6)
    ops_ext = msg_extensions.get("operations") if isinstance(msg_extensions, dict) else None
    if isinstance(ops_ext, dict) and isinstance(ops_ext.get("approval"), dict):
        approval = ops_ext["approval"]
        op_id = str(approval.get("operation_id", ""))
        rev = str(approval.get("revision", ""))
        rec = state.operations.get(op_id)
        if (
            rec is not None
            and rec.interface == "conversation"
            and rec.conversation_id == conv.conversation_id
            and can_session_approve(rec, session, account_id)
        ):
            if rec.status == "performed" and rec.result is not None:
                # At-most-once: already performed, add nothing duplicate
                return
            if rec.revision == rev and rec.expires_at_ts >= time.time():
                declined = should_decline_approval(rec, approval, base_url=base_url)
                if declined is not None:
                    rec.status = "declined"
                    reply: dict[str, Any] = {
                        "id": random_id("msg", 6),
                        "role": "company",
                        "author": {"type": "agent", "id": "aut_manzanita_ai", "name": "Manzanita Assistant"},
                        "as_of_request": req_id,
                        "text": declined["reason"],
                    }
                    if extensions.get("operations") == "3":
                        reply["extensions"] = {"operations": {"declined": declined}}
                    _append_event(conv, {"type": "message", "message": reply})
                    return

                receipt = execute_return_or_exchange(state, rec, approval)
                _append_event(
                    conv,
                    {
                        "type": "message",
                        "message": {
                            "id": random_id("msg", 6),
                            "role": "company",
                            "author": {
                                "type": "agent",
                                "id": "aut_manzanita_ai",
                                "name": "Manzanita Assistant",
                            },
                            "as_of_request": req_id,
                            "text": (
                                f"All set! Your exchange ({receipt['return_id']}) is confirmed for "
                                f"{receipt.get('replacement_name', 'your replacement item')}. "
                                "We've emailed your prepaid return label."
                            ),
                            "data": receipt,
                        },
                    },
                )
                return

    # 2. If a human specialist is already handling the conversation
    if conv.responder == "human":
        _append_event(
            conv,
            {
                "type": "message",
                "message": {
                    "id": random_id("msg", 6),
                    "role": "company",
                    "author": {"type": "human", "id": "aut_alex", "name": "Alex"},
                    "text": (
                        "Thanks for following up! I'm Alex on the Manzanita Supply support team "
                        "and I'm looking at your request now."
                    ),
                },
            },
        )
        return

    # 3. Handoff to a human specialist triggered by user text
    if any(phrase in lower for phrase in ("speak to a human", "talk to a human", "human specialist", "representative")):
        conv.handoff = "pending"
        _append_event(
            conv,
            {
                "type": "state",
                "handoff": "pending",
                "responder": "agent",
                "closed": conv.closed,
            },
        )
        conv.handoff = "none"
        conv.responder = "human"
        _append_event(
            conv,
            {
                "type": "state",
                "handoff": "none",
                "responder": "human",
                "closed": conv.closed,
            },
        )
        _append_event(
            conv,
            {
                "type": "message",
                "message": {
                    "id": random_id("msg", 6),
                    "role": "company",
                    "author": {"type": "human", "id": "aut_alex", "name": "Alex"},
                    "text": (
                        "Hi there — I'm Alex, a Manzanita Supply support specialist. "
                        "I've stepped in and can help you directly."
                    ),
                },
            },
        )
        return

    # 4. Trail bar / allergen disclosure flow (Disclosures extension v1)
    if "trail bar" in lower or "peanut" in lower or "allergen" in lower or "nutrition" in lower:
        disclosure_text = "Contains peanuts. Made in a facility that also processes tree nuts."
        reply_msg: dict[str, Any] = {
            "id": random_id("msg", 6),
            "role": "company",
            "author": {"type": "agent", "id": "aut_manzanita_ai", "name": "Manzanita Assistant"},
            "as_of_request": req_id,
            "text": (
                "The Summit Peanut & Maple Trail Bar comes in boxes of 12 for $18.00."
                + ("" if extensions.get("disclosures") == "1" else f" Note: {disclosure_text}")
            ),
        }
        if extensions.get("disclosures") == "1":
            reply_msg["extensions"] = {
                "disclosures": {"items": [{"text": disclosure_text}]}
            }
        _append_event(conv, {"type": "message", "message": reply_msg})
        return

    # 5. Order / jacket / return / exchange flow
    asks_about_order = any(
        kw in lower for kw in ("order", "jacket", "return", "exchange", "1042", "ord_7hk2", "warm")
    )
    if asks_about_order:
        # Sign-in challenge when unauthenticated or lacking scopes (Poppy v1.0 §8.11)
        if account_id is None or "orders:read" not in scopes or "orders:write" not in scopes:
            _append_event(
                conv,
                {
                    "type": "message",
                    "message": {
                        "id": random_id("msg", 6),
                        "role": "company",
                        "author": {
                            "type": "agent",
                            "id": "aut_manzanita_ai",
                            "name": "Manzanita Assistant",
                        },
                        "as_of_request": req_id,
                        "text": (
                            "I'd be happy to look up your order and arrange a return or exchange. "
                            "Please sign in to your Manzanita Supply account with orders:read and orders:write access."
                        ),
                    },
                },
            )
            _append_event(
                conv,
                {
                    "type": "authorization",
                    "error": "insufficient_scope",
                    "scope": "orders:read orders:write",
                },
            )
            return

        # Signed in with orders:read & orders:write -> offer jacket exchange with Operations + Disclosures
        summary, terms = build_return_or_exchange_terms(
            state,
            order_id="ord_7Hk2",
            item_id="itm_4Qa",
            replacement_sku="stormline-insulated-m",
            reason="Not warm enough",
        )
        assert summary is not None and terms is not None

        op_rec = create_operation_record(
            state,
            interface="conversation",
            session=session,
            account_id=account_id,
            summary=summary,
            terms=terms,
            conversation_id=conv.conversation_id,
        )
        conv.pending_operation_id = op_rec.operation_id

        disclosure_notice = (
            "Exchanged items must be unworn with original tags attached within 30 days of delivery. "
            "Price differences are charged to the original payment method upon shipment."
        )
        reply_extensions: dict[str, Any] = {}
        if extensions.get("operations") == "3":
            reply_extensions["operations"] = {"operation": serialize_operation(op_rec)}
        if extensions.get("disclosures") == "1":
            reply_extensions["disclosures"] = {"items": [{"text": disclosure_notice}]}

        reply_msg = {
            "id": random_id("msg", 6),
            "role": "company",
            "author": {"type": "agent", "id": "aut_manzanita_ai", "name": "Manzanita Assistant"},
            "as_of_request": req_id,
            "text": (
                "I found your Stormline Jacket (M) on order #1042 (ord_7Hk2). "
                "I can exchange it for the Stormline Insulated Jacket (M) for $70.00 more. "
                "I'll complete the exchange as soon as you approve the terms."
                + ("" if extensions.get("disclosures") == "1" else f" ({disclosure_notice})")
            ),
            "data": {
                "order_id": "ord_7Hk2",
                "replacement_sku": "stormline-insulated-m",
                "price_difference": {"amount": "70.00", "currency": "USD"},
            },
        }
        if reply_extensions:
            reply_msg["extensions"] = reply_extensions
        _append_event(conv, {"type": "message", "message": reply_msg})
        return

    # 6. General helpful response
    _append_event(
        conv,
        {
            "type": "message",
            "message": {
                "id": random_id("msg", 6),
                "role": "company",
                "author": {"type": "agent", "id": "aut_manzanita_ai", "name": "Manzanita Assistant"},
                "as_of_request": req_id,
                "text": (
                    "Welcome to Manzanita Supply! I can help with our outdoor gear catalog, "
                    "your orders, jacket returns or exchanges, or connect you with a human specialist."
                ),
            },
        },
    )


def create_conversations_router(
    state: MockCompanyState,
    configured_base_url: str = "",
    mount_prefix: str = "",
) -> APIRouter:
    router = APIRouter(tags=["conversations"])

    @router.post("/poppy/conversations")
    async def create_conversation(
        request: Request,
        cursor: str | None = None,
        wait: int | None = None,
    ) -> JSONResponse:
        try:
            ctx = verify_poppy_request(
                request,
                state,
                configured_base_url=configured_base_url,
                mount_prefix=mount_prefix,
                require_session=True,
                require_auth=False,
            )
        except PoppyProtocolError as err:
            return err.to_response()

        assert ctx.session is not None
        body = await request.json()
        req_id = body.get("id")
        if not isinstance(req_id, str) or not VALID_ID_RE.fullmatch(req_id):
            return JSONResponse({"error": "invalid_request"}, status_code=400)

        # Idempotency check (Poppy v1.0 §8.3)
        req_key = (ctx.session.client_id, ctx.session.sub, req_id)
        b_hash = _body_hash(body)
        if req_key in state.conversation_requests:
            prev_path, prev_hash, prev_status, prev_resp = state.conversation_requests[req_key]
            if prev_path != request.url.path or prev_hash != b_hash:
                return JSONResponse({"error": "request_id_conflict"}, status_code=409)
            return JSONResponse(prev_resp, status_code=prev_status)

        parent_id = body.get("parent_conversation_id")
        user_req_evt_id = body.get("user_requested_event_id")
        message = body.get("message")

        if message is None and not (parent_id and user_req_evt_id):
            return JSONResponse({"error": "invalid_request"}, status_code=400)

        account_id = ctx.access_token.account_id if ctx.access_token else None
        scopes = ctx.access_token.scopes if ctx.access_token else []

        parent_conv: ConversationRecord | None = None
        if parent_id:
            parent_conv = state.conversations.get(parent_id)
            err_resp = _check_conversation_access(parent_conv, ctx.session, account_id)
            if err_resp is not None:
                return err_resp
            assert parent_conv is not None
            if parent_conv.parent_conversation_id is not None:
                return JSONResponse({"error": "invalid_request"}, status_code=400)
            if parent_conv.closed:
                return JSONResponse({"error": "conversation_closed"}, status_code=409)
            if user_req_evt_id and user_req_evt_id in parent_conv.user_requested_direct_map:
                existing_direct_id = parent_conv.user_requested_direct_map[user_req_evt_id]
                return JSONResponse({"conversation_id": existing_direct_id}, status_code=201)
            if parent_conv.direct_conversation_id:
                return JSONResponse(
                    {
                        "error": "direct_conversation_open",
                        "conversation_id": parent_conv.direct_conversation_id,
                    },
                    status_code=409,
                )

        conv_id = random_id("cnv", 6)
        conv = ConversationRecord(
            conversation_id=conv_id,
            client_id=ctx.session.client_id,
            sub=ctx.session.sub,
            protocol_version=ctx.poppy_version or "1.0",
            account_id=account_id,
            parent_conversation_id=parent_id,
        )
        state.conversations[conv_id] = conv

        if parent_conv is not None:
            parent_conv.direct_conversation_id = conv_id
            if user_req_evt_id:
                parent_conv.user_requested_direct_map[user_req_evt_id] = conv_id
            _append_event(parent_conv, {"type": "direct_opened", "conversation_id": conv_id})

        base = resolve_base_url(request, configured_base_url, mount_prefix)
        if message is not None:
            _handle_incoming_message(
                state,
                conv,
                req_id=req_id,
                message=message,
                session=ctx.session,
                account_id=account_id,
                scopes=scopes,
                extensions=ctx.extensions,
                base_url=base,
            )

        if wait is not None:
            resp_body, _ = _build_events_response(conv, cursor=cursor)
            assert resp_body is not None
        else:
            resp_body = {"conversation_id": conv_id}

        state.conversation_requests[req_key] = (request.url.path, b_hash, 201, resp_body)
        return JSONResponse(resp_body, status_code=201)

    @router.post("/poppy/conversations/{conv_id}/messages")
    async def send_message(
        conv_id: str,
        request: Request,
        cursor: str | None = None,
        wait: int | None = None,
    ) -> JSONResponse:
        try:
            ctx = verify_poppy_request(
                request,
                state,
                configured_base_url=configured_base_url,
                mount_prefix=mount_prefix,
                require_session=True,
                require_auth=False,
            )
        except PoppyProtocolError as err:
            return err.to_response()

        assert ctx.session is not None
        account_id = ctx.access_token.account_id if ctx.access_token else None
        scopes = ctx.access_token.scopes if ctx.access_token else []

        conv = state.conversations.get(conv_id)
        err_resp = _check_conversation_access(conv, ctx.session, account_id)
        if err_resp is not None:
            return err_resp
        assert conv is not None

        body = await request.json()
        req_id = body.get("id")
        message = body.get("message")
        if not isinstance(req_id, str) or not VALID_ID_RE.fullmatch(req_id) or not isinstance(message, dict):
            return JSONResponse({"error": "invalid_request"}, status_code=400)

        if not any(k in message for k in ("text", "data", "context", "extensions")):
            return JSONResponse({"error": "invalid_request"}, status_code=400)

        req_key = (ctx.session.client_id, ctx.session.sub, req_id)
        b_hash = _body_hash(body)
        if req_key in state.conversation_requests:
            prev_path, prev_hash, prev_status, prev_resp = state.conversation_requests[req_key]
            if prev_path != request.url.path or prev_hash != b_hash:
                return JSONResponse({"error": "request_id_conflict"}, status_code=409)
            return JSONResponse(prev_resp, status_code=prev_status)

        if conv.closed:
            return JSONResponse({"error": "conversation_closed"}, status_code=409)
        if conv.direct_conversation_id:
            return JSONResponse(
                {
                    "error": "direct_conversation_open",
                    "conversation_id": conv.direct_conversation_id,
                },
                status_code=409,
            )

        base = resolve_base_url(request, configured_base_url, mount_prefix)
        _handle_incoming_message(
            state,
            conv,
            req_id=req_id,
            message=message,
            session=ctx.session,
            account_id=account_id,
            scopes=scopes,
            extensions=ctx.extensions,
            base_url=base,
        )

        if wait is not None:
            resp_body, _ = _build_events_response(conv, cursor=cursor)
            assert resp_body is not None
        else:
            resp_body = {"conversation_id": conv_id}

        state.conversation_requests[req_key] = (request.url.path, b_hash, 202, resp_body)
        return JSONResponse(resp_body, status_code=202)

    @router.get("/poppy/conversations/{conv_id}/events")
    async def get_events(
        conv_id: str,
        request: Request,
        cursor: str | None = None,
        wait: int | None = None,
    ):
        try:
            ctx = verify_poppy_request(
                request,
                state,
                configured_base_url=configured_base_url,
                mount_prefix=mount_prefix,
                require_session=True,
                require_auth=False,
            )
        except PoppyProtocolError as err:
            return err.to_response()

        assert ctx.session is not None
        account_id = ctx.access_token.account_id if ctx.access_token else None

        conv = state.conversations.get(conv_id)
        err_resp = _check_conversation_access(conv, ctx.session, account_id)
        if err_resp is not None:
            return err_resp
        assert conv is not None

        effective_cursor = request.headers.get("last-event-id") or cursor
        payload, err_code = _build_events_response(conv, cursor=effective_cursor)
        if err_code is not None or payload is None:
            return JSONResponse({"error": err_code or "invalid_cursor"}, status_code=400)

        accept = request.headers.get("accept", "")
        if "text/event-stream" in accept.lower():
            async def sse_generator():
                yield f"event: working\ndata: {json.dumps({'working': conv.working})}\n\n"
                for evt in payload["events"]:
                    yield f"id: {evt['id']}\ndata: {json.dumps(evt)}\n\n"

            return StreamingResponse(
                sse_generator(),
                media_type="text/event-stream",
                headers={"Cache-Control": "no-cache"},
            )

        return JSONResponse(payload)

    @router.post("/poppy/conversations/{conv_id}/handoff")
    async def request_handoff(
        conv_id: str,
        request: Request,
        cursor: str | None = None,
        wait: int | None = None,
    ) -> JSONResponse:
        try:
            ctx = verify_poppy_request(
                request,
                state,
                configured_base_url=configured_base_url,
                mount_prefix=mount_prefix,
                require_session=True,
                require_auth=False,
            )
        except PoppyProtocolError as err:
            return err.to_response()

        assert ctx.session is not None
        account_id = ctx.access_token.account_id if ctx.access_token else None

        conv = state.conversations.get(conv_id)
        err_resp = _check_conversation_access(conv, ctx.session, account_id)
        if err_resp is not None:
            return err_resp
        assert conv is not None

        body = await request.json()
        req_id = body.get("id")
        if not isinstance(req_id, str) or not VALID_ID_RE.fullmatch(req_id):
            return JSONResponse({"error": "invalid_request"}, status_code=400)
        if conv.closed:
            return JSONResponse({"error": "conversation_closed"}, status_code=409)

        if conv.responder != "human":
            conv.handoff = "pending"
            _append_event(
                conv,
                {"type": "state", "handoff": "pending", "responder": "agent", "closed": False},
            )
            conv.handoff = "none"
            conv.responder = "human"
            _append_event(
                conv,
                {"type": "state", "handoff": "none", "responder": "human", "closed": False},
            )
            _append_event(
                conv,
                {
                    "type": "message",
                    "message": {
                        "id": random_id("msg", 6),
                        "role": "company",
                        "author": {"type": "human", "id": "aut_alex", "name": "Alex"},
                        "text": (
                            "Hi, I'm Alex from Manzanita Supply customer support. "
                            "How can I help with your order today?"
                        ),
                    },
                },
            )

        if wait is not None:
            resp_body, _ = _build_events_response(conv, cursor=cursor)
            assert resp_body is not None
            return JSONResponse(resp_body, status_code=202)
        return JSONResponse({"conversation_id": conv_id}, status_code=202)

    @router.post("/poppy/conversations/{conv_id}/handoff/cancel")
    async def cancel_handoff(conv_id: str, request: Request) -> JSONResponse:
        try:
            ctx = verify_poppy_request(
                request,
                state,
                configured_base_url=configured_base_url,
                mount_prefix=mount_prefix,
                require_session=True,
                require_auth=False,
            )
        except PoppyProtocolError as err:
            return err.to_response()

        assert ctx.session is not None
        account_id = ctx.access_token.account_id if ctx.access_token else None
        conv = state.conversations.get(conv_id)
        err_resp = _check_conversation_access(conv, ctx.session, account_id)
        if err_resp is not None:
            return err_resp
        assert conv is not None

        if conv.closed:
            return JSONResponse({"error": "conversation_closed"}, status_code=409)
        if conv.handoff == "pending":
            conv.handoff = "none"
            _append_event(
                conv,
                {
                    "type": "state",
                    "handoff": "none",
                    "responder": conv.responder,
                    "closed": conv.closed,
                },
            )
        return JSONResponse({"conversation_id": conv_id}, status_code=202)

    @router.post("/poppy/conversations/{conv_id}/close")
    async def close_conversation(
        conv_id: str,
        request: Request,
        cursor: str | None = None,
        wait: int | None = None,
    ) -> JSONResponse:
        try:
            ctx = verify_poppy_request(
                request,
                state,
                configured_base_url=configured_base_url,
                mount_prefix=mount_prefix,
                require_session=True,
                require_auth=False,
            )
        except PoppyProtocolError as err:
            return err.to_response()

        assert ctx.session is not None
        account_id = ctx.access_token.account_id if ctx.access_token else None
        conv = state.conversations.get(conv_id)
        err_resp = _check_conversation_access(conv, ctx.session, account_id)
        if err_resp is not None:
            return err_resp
        assert conv is not None

        if not conv.closed:
            conv.closed = True
            conv.handoff = "none"
            conv.working = False
            _append_event(
                conv,
                {
                    "type": "state",
                    "handoff": "none",
                    "responder": conv.responder,
                    "closed": True,
                },
            )
            if conv.parent_conversation_id:
                parent = state.conversations.get(conv.parent_conversation_id)
                if parent and parent.direct_conversation_id == conv_id:
                    parent.direct_conversation_id = None
                    _append_event(parent, {"type": "direct_closed", "conversation_id": conv_id})
            if conv.direct_conversation_id:
                child = state.conversations.get(conv.direct_conversation_id)
                if child and not child.closed:
                    child.closed = True
                    child.handoff = "none"
                    _append_event(
                        child,
                        {
                            "type": "state",
                            "handoff": "none",
                            "responder": child.responder,
                            "closed": True,
                        },
                    )

        if wait is not None:
            resp_body, _ = _build_events_response(conv, cursor=cursor)
            assert resp_body is not None
            return JSONResponse(resp_body, status_code=202)
        return JSONResponse({"conversation_id": conv_id}, status_code=202)

    return router
