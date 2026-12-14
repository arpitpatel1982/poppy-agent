"""Poppy v1.0 Company Agent Conversations Interface Client (Spec Section 8)."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any, Literal
from urllib.parse import urlencode

import httpx

from poppy_sdk.crypto import generate_random_id
from poppy_sdk.extensions.operations import build_conversation_approval_extension
from poppy_sdk.interfaces.openapi import _check_http_protocol_errors
from poppy_sdk.models import (
    Conversation,
    ConversationContext,
    ConversationEvent,
    ConversationEventsResponse,
    OperationApproval,
    PoppyProtocolError,
)
from poppy_sdk.session import PoppySession

_KNOWN_SSE_EVENTS = frozenset({"message", "working", "text-delta"})


def _build_message_payload(
    *,
    author_type: Literal["agent", "human"] = "agent",
    text: str | None = None,
    data: dict[str, Any] | None = None,
    context: ConversationContext | dict[str, Any] | None = None,
    extensions: dict[str, Any] | None = None,
    as_of_cursor: str | None = None,
) -> dict[str, Any]:
    if text is None and data is None and context is None and extensions is None:
        raise ValueError(
            "A conversation message MUST have at least one of text, data, context, or extensions (Spec 8.4)"
        )
    msg: dict[str, Any] = {"author": {"type": author_type}}
    if text is not None:
        msg["text"] = text
    if data is not None:
        msg["data"] = data
    if context is not None:
        msg["context"] = (
            context.model_dump(exclude_none=True)
            if isinstance(context, ConversationContext)
            else context
        )
    if extensions is not None:
        msg["extensions"] = extensions
    # Spec 8.4: human messages MUST NOT include as_of_cursor
    if as_of_cursor is not None and author_type == "agent":
        msg["as_of_cursor"] = as_of_cursor
    return msg


def _append_query(url: str, params: dict[str, Any]) -> str:
    filtered = {k: v for k, v in params.items() if v is not None}
    if not filtered:
        return url
    sep = "&" if "?" in url else "?"
    return f"{url}{sep}{urlencode(filtered)}"


def _raise_if_conv_error(resp: httpx.Response) -> None:
    _check_http_protocol_errors(resp)
    if resp.status_code >= 400:
        body: Any = {}
        if resp.content:
            try:
                body = resp.json()
            except Exception:
                body = {}
        err = body.get("error", f"http_{resp.status_code}") if isinstance(body, dict) else f"http_{resp.status_code}"
        raise PoppyProtocolError(
            str(err),
            f"Conversations endpoint returned HTTP {resp.status_code}: {err}",
            status_code=resp.status_code,
            details=body if isinstance(body, dict) else {},
        )


class ConversationsClient:
    """Client for Poppy v1.0 `/poppy/conversations` endpoints (Spec Section 8)."""

    def __init__(
        self,
        endpoint: str,
        *,
        http_client: httpx.AsyncClient | None = None,
        timeout: float = 30.0,
    ) -> None:
        self.endpoint = endpoint.rstrip("/")
        self._external_client = http_client
        self._timeout = timeout

    async def _post(
        self,
        session: PoppySession,
        url: str,
        body: dict[str, Any],
        *,
        access_token: str | None = None,
        signed_out: bool = False,
    ) -> httpx.Response:
        headers = session.build_headers(
            "POST",
            url,
            access_token=access_token,
            signed_out=signed_out,
            extra_headers={"Content-Type": "application/json"},
        )
        if self._external_client is not None:
            resp = await self._external_client.post(
                url, json=body, headers=headers, follow_redirects=False
            )
        else:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.post(
                    url, json=body, headers=headers, follow_redirects=False
                )
        _raise_if_conv_error(resp)
        return resp

    async def create(
        self,
        session: PoppySession,
        text: str | None = None,
        *,
        author_type: Literal["agent", "human"] = "agent",
        data: dict[str, Any] | None = None,
        context: ConversationContext | dict[str, Any] | None = None,
        extensions: dict[str, Any] | None = None,
        parent_conversation_id: str | None = None,
        user_requested_event_id: str | None = None,
        request_id: str | None = None,
        wait: int | None = None,
        access_token: str | None = None,
        signed_out: bool = False,
    ) -> Conversation:
        """Start a new conversation (or Direct Conversation when parent_conversation_id is set)."""
        req_id = request_id or generate_random_id(prefix="msg_")
        body: dict[str, Any] = {"id": req_id}
        if parent_conversation_id is not None:
            body["parent_conversation_id"] = parent_conversation_id
        if user_requested_event_id is not None:
            body["user_requested_event_id"] = user_requested_event_id

        has_msg_content = any(
            x is not None for x in (text, data, context, extensions)
        )
        if has_msg_content:
            body["message"] = _build_message_payload(
                author_type=author_type,
                text=text,
                data=data,
                context=context,
                extensions=extensions,
            )
        elif not (parent_conversation_id and user_requested_event_id):
            raise ValueError(
                "Creating a conversation requires message content unless accepting a user_requested event (Spec 8.10)"
            )

        url = _append_query(self.endpoint, {"wait": wait})
        resp = await self._post(
            session, url, body, access_token=access_token, signed_out=signed_out
        )
        payload = resp.json()
        if "events" in payload:
            ev_resp = ConversationEventsResponse.model_validate(payload)
            return Conversation(
                conversation_id=ev_resp.conversation_id,
                parent_conversation_id=parent_conversation_id,
                cursor=ev_resp.cursor,
                events=ev_resp.events,
                state=ev_resp.state,
            )
        return Conversation(
            conversation_id=payload["conversation_id"],
            parent_conversation_id=parent_conversation_id,
        )

    async def start_direct_conversation(
        self,
        session: PoppySession,
        parent_conversation_id: str,
        *,
        text: str | None = None,
        user_requested_event_id: str | None = None,
        request_id: str | None = None,
        wait: int | None = None,
        access_token: str | None = None,
    ) -> Conversation:
        """Start a Direct Conversation linked to a parent conversation (Spec 8.10)."""
        return await self.create(
            session,
            text=text,
            author_type="human",
            parent_conversation_id=parent_conversation_id,
            user_requested_event_id=user_requested_event_id,
            request_id=request_id or generate_random_id(prefix="dir_"),
            wait=wait,
            access_token=access_token,
        )

    async def send_message(
        self,
        session: PoppySession,
        conversation_id: str,
        text: str | None = None,
        *,
        author_type: Literal["agent", "human"] = "agent",
        data: dict[str, Any] | None = None,
        context: ConversationContext | dict[str, Any] | None = None,
        extensions: dict[str, Any] | None = None,
        as_of_cursor: str | None = None,
        request_id: str | None = None,
        cursor: str | None = None,
        wait: int | None = None,
        access_token: str | None = None,
        signed_out: bool = False,
    ) -> ConversationEventsResponse | dict[str, Any]:
        """Send a message to an existing conversation (`POST {endpoint}/{id}/messages`)."""
        body: dict[str, Any] = {
            "id": request_id or generate_random_id(prefix="msg_"),
            "message": _build_message_payload(
                author_type=author_type,
                text=text,
                data=data,
                context=context,
                extensions=extensions,
                as_of_cursor=as_of_cursor,
            ),
        }
        url = _append_query(
            f"{self.endpoint}/{conversation_id}/messages",
            {"cursor": cursor, "wait": wait},
        )
        resp = await self._post(
            session, url, body, access_token=access_token, signed_out=signed_out
        )
        payload = resp.json()
        if "events" in payload:
            return ConversationEventsResponse.model_validate(payload)
        return payload

    async def send_approval(
        self,
        session: PoppySession,
        conversation_id: str,
        approval: OperationApproval,
        *,
        text: str | None = None,
        cursor: str | None = None,
        wait: int | None = None,
        access_token: str | None = None,
    ) -> ConversationEventsResponse | dict[str, Any]:
        """Send an Operations extension approval inside a conversation message."""
        return await self.send_message(
            session,
            conversation_id,
            text=text or f"Approved operation {approval.operation_id}.",
            author_type="agent",
            extensions=build_conversation_approval_extension(approval),
            cursor=cursor,
            wait=wait,
            access_token=access_token,
        )

    async def poll_events(
        self,
        session: PoppySession,
        conversation_id: str,
        *,
        cursor: str | None = None,
        wait: int | None = None,
        access_token: str | None = None,
        signed_out: bool = False,
    ) -> ConversationEventsResponse:
        """Read conversation events via JSON polling (`GET {endpoint}/{id}/events`)."""
        url = _append_query(
            f"{self.endpoint}/{conversation_id}/events",
            {"cursor": cursor, "wait": wait},
        )
        headers = session.build_headers(
            "GET",
            url,
            access_token=access_token,
            signed_out=signed_out,
            extra_headers={"Accept": "application/json"},
        )
        if self._external_client is not None:
            resp = await self._external_client.get(
                url, headers=headers, follow_redirects=False
            )
        else:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.get(url, headers=headers, follow_redirects=False)
        _raise_if_conv_error(resp)
        return ConversationEventsResponse.model_validate(resp.json())

    async def stream_events(
        self,
        session: PoppySession,
        conversation_id: str,
        *,
        cursor: str | None = None,
        last_event_id: str | None = None,
        access_token: str | None = None,
        signed_out: bool = False,
    ) -> AsyncIterator[ConversationEvent]:
        """Stream conversation events via Server-Sent Events (Spec 8.6)."""
        url = _append_query(
            f"{self.endpoint}/{conversation_id}/events",
            {"cursor": cursor} if not last_event_id else {},
        )
        extra: dict[str, str] = {"Accept": "text/event-stream"}
        if last_event_id:
            extra["Last-Event-ID"] = last_event_id

        headers = session.build_headers(
            "GET",
            url,
            access_token=access_token,
            signed_out=signed_out,
            extra_headers=extra,
        )

        client = self._external_client or httpx.AsyncClient(timeout=self._timeout)
        owns_client = self._external_client is None
        try:
            async with client.stream(
                "GET", url, headers=headers, follow_redirects=False
            ) as resp:
                if resp.status_code >= 400:
                    await resp.aread()
                    _raise_if_conv_error(resp)

                content_type = resp.headers.get("content-type", "")
                if "application/json" in content_type:
                    # Spec 8.6: A Company that doesn't stream returns JSON as usual
                    raw = await resp.aread()
                    ev_resp = ConversationEventsResponse.model_validate(json.loads(raw))
                    for ev in ev_resp.events:
                        yield ev
                    return

                event_name: str | None = None
                event_id: str | None = None
                data_lines: list[str] = []

                async for line in resp.aiter_lines():
                    if line == "":
                        if data_lines:
                            parsed = self._parse_sse_frame(
                                event_name, event_id, "\n".join(data_lines)
                            )
                            if parsed is not None:
                                yield parsed
                        event_name = None
                        event_id = None
                        data_lines = []
                        continue
                    if line.startswith(":"):
                        continue
                    field, _, value = line.partition(":")
                    if value.startswith(" "):
                        value = value[1:]
                    if field == "event":
                        event_name = value
                    elif field == "id":
                        event_id = value
                    elif field == "data":
                        data_lines.append(value)

                if data_lines:
                    parsed = self._parse_sse_frame(
                        event_name, event_id, "\n".join(data_lines)
                    )
                    if parsed is not None:
                        yield parsed
        finally:
            if owns_client:
                await client.aclose()

    @staticmethod
    def _parse_sse_frame(
        event_name: str | None,
        event_id: str | None,
        raw_data: str,
    ) -> ConversationEvent | None:
        # Spec 8.6: skip unrecognized SSE event names
        if event_name is not None and event_name not in _KNOWN_SSE_EVENTS:
            return None
        try:
            payload = json.loads(raw_data)
        except json.JSONDecodeError:
            return None
        if not isinstance(payload, dict):
            return None

        if event_name == "working":
            return ConversationEvent(type="working", working=bool(payload.get("working")))
        if event_name == "text-delta":
            return ConversationEvent(
                type="text-delta",
                message_id=payload.get("message_id"),
                text=payload.get("text"),
            )
        if event_id and "id" not in payload:
            payload["id"] = event_id
        return ConversationEvent.model_validate(payload)

    async def request_handoff(
        self,
        session: PoppySession,
        conversation_id: str,
        *,
        request_id: str | None = None,
        cursor: str | None = None,
        wait: int | None = None,
        access_token: str | None = None,
    ) -> ConversationEventsResponse | dict[str, Any]:
        """Request handoff to a human at the Company (`POST {endpoint}/{id}/handoff`)."""
        url = _append_query(
            f"{self.endpoint}/{conversation_id}/handoff",
            {"cursor": cursor, "wait": wait},
        )
        body = {"id": request_id or generate_random_id(prefix="hnd_")}
        resp = await self._post(session, url, body, access_token=access_token)
        payload = resp.json()
        if "events" in payload:
            return ConversationEventsResponse.model_validate(payload)
        return payload

    async def cancel_handoff(
        self,
        session: PoppySession,
        conversation_id: str,
        *,
        request_id: str | None = None,
        cursor: str | None = None,
        wait: int | None = None,
        access_token: str | None = None,
    ) -> ConversationEventsResponse | dict[str, Any]:
        """Cancel a pending handoff (`POST {endpoint}/{id}/handoff/cancel`)."""
        url = _append_query(
            f"{self.endpoint}/{conversation_id}/handoff/cancel",
            {"cursor": cursor, "wait": wait},
        )
        body = {"id": request_id or generate_random_id(prefix="hnc_")}
        resp = await self._post(session, url, body, access_token=access_token)
        payload = resp.json()
        if "events" in payload:
            return ConversationEventsResponse.model_validate(payload)
        return payload

    async def close(
        self,
        session: PoppySession,
        conversation_id: str,
        *,
        request_id: str | None = None,
        cursor: str | None = None,
        wait: int | None = None,
        access_token: str | None = None,
    ) -> ConversationEventsResponse | dict[str, Any]:
        """Close a conversation (`POST {endpoint}/{id}/close`)."""
        url = _append_query(
            f"{self.endpoint}/{conversation_id}/close",
            {"cursor": cursor, "wait": wait},
        )
        body = {"id": request_id or generate_random_id(prefix="cls_")}
        resp = await self._post(session, url, body, access_token=access_token)
        payload = resp.json()
        if "events" in payload:
            return ConversationEventsResponse.model_validate(payload)
        return payload

    @staticmethod
    def extract_sign_in_challenge(
        events: list[ConversationEvent],
    ) -> ConversationEvent | None:
        """Return the latest `authorization` event (Spec 8.11) from a list of events, if any."""
        for ev in reversed(events):
            if ev.type == "authorization":
                return ev
        return None
