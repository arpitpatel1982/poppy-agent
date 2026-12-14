"""In-memory state store for the Manzanita Supply Poppy v1.0 mock company."""

from __future__ import annotations

import hashlib
import secrets
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from poppy_mock_company.data import CATALOG_PRODUCTS, initial_orders


def utc_now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def utc_future_iso(seconds: int) -> str:
    dt = datetime.now(UTC) + timedelta(seconds=seconds)
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def random_id(prefix: str, nbytes: int = 9) -> str:
    return f"{prefix}_{secrets.token_urlsafe(nbytes)}"


@dataclass
class PoppySessionRecord:
    sid: str
    client_id: str
    sub: str
    agent_id: str | None = None
    poppy_version: str = "1.0"
    extensions: dict[str, str] = field(default_factory=dict)
    account_id: str | None = None
    ended: bool = False
    created_at: float = field(default_factory=time.time)


@dataclass
class AuthCodeRecord:
    code: str
    client_id: str
    redirect_uri: str
    scopes: list[str]
    account_id: str
    code_challenge: str | None
    code_challenge_method: str | None
    resource: str | None
    expires_at: float
    used: bool = False


@dataclass
class DeviceCodeRecord:
    device_code: str
    user_code: str
    client_id: str
    scopes: list[str]
    expires_at: float
    interval: int = 1
    status: str = "pending"  # pending | approved | denied
    account_id: str | None = None
    granted_scopes: list[str] = field(default_factory=list)


@dataclass
class AccessTokenRecord:
    token: str
    client_id: str
    account_id: str
    scopes: list[str]
    resource: str | None
    refresh_token: str | None
    expires_at: float
    revoked: bool = False


@dataclass
class RefreshTokenRecord:
    token: str
    client_id: str
    account_id: str
    scopes: list[str]
    revoked: bool = False
    created_at: float = field(default_factory=time.time)


@dataclass
class MediatedSignInRecord:
    sign_in_id: str
    client_id: str
    account_id: str
    scopes: list[str]
    expected_code: str
    expires_at: float
    attempts: int = 0


@dataclass
class OperationRecord:
    operation_id: str
    revision: str
    interface: str  # api | mcp | conversation | website
    client_id: str
    sub: str
    account_id: str | None
    summary: str
    terms: dict[str, Any]
    expires_at_ts: float
    expires_at_iso: str
    action_fingerprint: str
    conversation_id: str | None = None
    website_ref: str | None = None
    status: str = "pending"  # pending | approved | performing | performed | declined
    result: dict[str, Any] | None = None
    approval: dict[str, Any] | None = None


@dataclass
class BrowserCodeRecord:
    code: str
    join_cookie: str | None  # None for 2-step /browser-sign-in/code flow
    expires_at: float
    authorized: bool = False
    redeemed: bool = False
    sid: str | None = None
    client_id: str | None = None
    sub: str | None = None
    account_id: str | None = None
    scopes: list[str] = field(default_factory=list)
    extensions: dict[str, str] = field(default_factory=dict)


@dataclass
class BrowserCookieRecord:
    cookie_value: str
    sid: str
    client_id: str
    sub: str
    account_id: str | None
    scopes: list[str]
    extensions: dict[str, str] = field(default_factory=dict)
    created_at: float = field(default_factory=time.time)


@dataclass
class ConversationRecord:
    conversation_id: str
    client_id: str
    sub: str
    protocol_version: str = "1.0"
    account_id: str | None = None
    parent_conversation_id: str | None = None
    direct_conversation_id: str | None = None
    events: list[dict[str, Any]] = field(default_factory=list)
    working: bool = False
    handoff: str = "none"  # none | pending
    responder: str = "agent"  # agent | human
    closed: bool = False
    pending_operation_id: str | None = None
    user_requested_direct_map: dict[str, str] = field(default_factory=dict)


class MockCompanyState:
    """Mutable in-memory state for a single mock company instance."""

    def __init__(self) -> None:
        self.products: list[dict[str, Any]] = list(CATALOG_PRODUCTS)
        self.orders: dict[str, dict[str, Any]] = initial_orders()

        # OAuth stores
        self.auth_codes: dict[str, AuthCodeRecord] = {}
        self.device_codes: dict[str, DeviceCodeRecord] = {}
        self.user_code_to_device_code: dict[str, str] = {}
        self.access_tokens: dict[str, AccessTokenRecord] = {}
        self.refresh_tokens: dict[str, RefreshTokenRecord] = {}
        self.mediated_sign_ins: dict[str, MediatedSignInRecord] = {}

        # Poppy Session store: keyed by (client_id, sid, sub)
        self.sessions: dict[tuple[str, str, str], PoppySessionRecord] = {}
        self.sessions_by_sid: dict[str, PoppySessionRecord] = {}

        # Operations store
        self.operations: dict[str, OperationRecord] = {}
        self.operations_by_ref: dict[str, str] = {}

        # Conversations store
        self.conversations: dict[str, ConversationRecord] = {}
        # Idempotency for conversation POST requests: (client_id, sub, req_id) -> (path, body_hash, status, response)
        self.conversation_requests: dict[tuple[str, str, str], tuple[str, str, int, dict[str, Any]]] = {}

        # Browser join / sign-in stores
        self.browser_codes: dict[str, BrowserCodeRecord] = {}
        self.browser_cookies: dict[str, BrowserCookieRecord] = {}

        # UCP checkouts
        self.ucp_checkouts: dict[str, dict[str, Any]] = {}

        # Feedback reports
        self.feedback_reports: list[dict[str, Any]] = []

        # Optional trusted client JWKS registry for strict verification in tests
        self.trusted_jwks: dict[str, dict[str, Any]] = {}

    def issue_tokens(
        self,
        *,
        client_id: str,
        account_id: str,
        scopes: list[str],
        resource: str | None = None,
        existing_refresh_token: str | None = None,
    ) -> tuple[AccessTokenRecord, RefreshTokenRecord]:
        refresh_tok_str = random_id("pat_rt", 18)
        rt = RefreshTokenRecord(
            token=refresh_tok_str,
            client_id=client_id,
            account_id=account_id,
            scopes=list(scopes),
        )
        self.refresh_tokens[refresh_tok_str] = rt

        if existing_refresh_token and existing_refresh_token in self.refresh_tokens:
            self.refresh_tokens[existing_refresh_token].revoked = True

        access_tok_str = random_id("pat_at", 18)
        at = AccessTokenRecord(
            token=access_tok_str,
            client_id=client_id,
            account_id=account_id,
            scopes=list(scopes),
            resource=resource,
            refresh_token=refresh_tok_str,
            expires_at=time.time() + 3600,
        )
        self.access_tokens[access_tok_str] = at
        return at, rt

    def revoke_refresh_token(self, token_str: str) -> None:
        rt = self.refresh_tokens.get(token_str)
        if rt is None:
            # Also allow revoking an access token directly per RFC 7009
            at = self.access_tokens.get(token_str)
            if at is not None:
                at.revoked = True
            return
        rt.revoked = True
        for at in self.access_tokens.values():
            if at.refresh_token == token_str:
                at.revoked = True

        # Check if any active refresh token remains for this (client_id, account_id)
        still_active = any(
            not other.revoked
            and other.client_id == rt.client_id
            and other.account_id == rt.account_id
            for other in self.refresh_tokens.values()
        )
        if not still_active:
            # End signed-in state on browser cookies for this client + account (spec 6 / 5.5)
            for cookie in self.browser_cookies.values():
                if cookie.client_id == rt.client_id and cookie.account_id == rt.account_id:
                    cookie.account_id = None
                    cookie.scopes = []

    def get_active_access_token(
        self,
        token_str: str,
        *,
        expected_resource: str | None = None,
    ) -> AccessTokenRecord | None:
        rec = self.access_tokens.get(token_str)
        if rec is None or rec.revoked or rec.expires_at < time.time():
            return None
        if expected_resource is not None:
            # A token bound to a specific resource only works at that resource
            if rec.resource is not None and rec.resource != expected_resource:
                return None
        else:
            # A resource-specific token (e.g., MCP) must not be accepted at non-matching endpoints
            if rec.resource is not None:
                return None
        return rec

    def get_or_create_session(
        self,
        *,
        client_id: str,
        sid: str,
        sub: str,
        agent_id: str | None,
        poppy_version: str,
        extensions: dict[str, str],
        account_id: str | None = None,
    ) -> tuple[PoppySessionRecord | None, str | None]:
        key = (client_id, sid, sub)
        existing = self.sessions.get(key)
        if existing is not None:
            if existing.ended:
                return None, "session_ended"
            if account_id is not None:
                if existing.account_id is not None and existing.account_id != account_id:
                    return None, "session_ended"
                existing.account_id = account_id
            if extensions:
                existing.extensions.update(extensions)
            return existing, None

        rec = PoppySessionRecord(
            sid=sid,
            client_id=client_id,
            sub=sub,
            agent_id=agent_id,
            poppy_version=poppy_version,
            extensions=dict(extensions),
            account_id=account_id,
        )
        self.sessions[key] = rec
        self.sessions_by_sid[sid] = rec
        return rec, None

    @staticmethod
    def fingerprint_terms(terms: dict[str, Any]) -> str:
        import json

        canonical = json.dumps(terms, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
