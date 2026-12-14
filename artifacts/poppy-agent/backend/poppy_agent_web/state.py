"""In-memory state store and Pydantic models for the Poppy Personal Agent runtime."""

from __future__ import annotations

import time
import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field

from .protocol import PersonalAgentIdentity
from .trace import REDACTED, TraceStore


class DiscoveredCompanyRecord(BaseModel):
    company_id: str
    name: str
    base_url: str
    domain: str
    issuer: str
    protocol_version: str = "1.0"
    poppy_doc: dict[str, Any]
    protected_resource_metadata: dict[str, Any] = Field(default_factory=dict)
    auth_server_metadata: dict[str, Any] = Field(default_factory=dict)
    negotiated_extensions: dict[str, str] = Field(default_factory=dict)
    interfaces: dict[str, Any] = Field(default_factory=dict)
    discovered_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())


class AgentSessionRecord(BaseModel):
    session_id: str = Field(default_factory=lambda: f"ses_{uuid.uuid4().hex[:14]}")
    company_id: str
    company_name: str
    company_identifier: str
    pairwise_user_id: str
    signed_in: bool = False
    access_token: str | None = None
    refresh_token: str | None = None
    token_type: str = "Bearer"
    granted_scopes: list[str] = Field(default_factory=list)
    expires_at: float | None = None
    created_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())


class PendingOAuthState(BaseModel):
    state: str
    company_id: str
    code_verifier: str
    requested_scopes: list[str]
    redirect_uri: str
    created_at: float = Field(default_factory=time.time)


class PendingOperationRecord(BaseModel):
    operation_id: str
    revision: str
    company_id: str
    company_name: str
    interface: str  # "openapi" | "mcp" | "conversations"
    summary: str
    terms: dict[str, Any] = Field(default_factory=dict)
    expires_at: str | None = None
    status: str = "pending"  # "pending" | "approved" | "declined"
    request_context: dict[str, Any] = Field(default_factory=dict)
    result: dict[str, Any] | None = None


class ChatMessage(BaseModel):
    id: str = Field(default_factory=lambda: f"chat_{uuid.uuid4().hex[:10]}")
    timestamp: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    role: str  # "user" | "assistant" | "company" | "system"
    author_type: str = "agent"  # "human" | "agent"
    author_name: str = "Poppy Demo Orchestrator (Rule-Based)"
    text: str
    company_id: str | None = None
    company_name: str | None = None
    disclosures: list[str] = Field(default_factory=list)
    oauth_card: dict[str, Any] | None = None
    operation_card: dict[str, Any] | None = None
    data_card: dict[str, Any] | None = None
    browser_link: dict[str, Any] | None = None


class AgentRuntimeState:
    """Central runtime state for the Personal Agent."""

    def __init__(self, base_url: str = "http://localhost:8000") -> None:
        self.identity = PersonalAgentIdentity(base_url=base_url)
        self.traces = TraceStore(max_entries=250)
        self.companies: dict[str, DiscoveredCompanyRecord] = {}
        self.sessions: dict[str, AgentSessionRecord] = {}
        self.sdk_sessions: dict[str, Any] = {}  # session_id -> poppy_sdk.session.PoppySession
        self.pending_oauth: dict[str, PendingOAuthState] = {}
        self.pending_operations: dict[str, PendingOperationRecord] = {}
        self.chat_history: list[ChatMessage] = []
        self.active_conversations: dict[str, str] = {}  # company_id -> conversation_id

    def get_or_create_session(
        self, company: DiscoveredCompanyRecord, origin: str
    ) -> AgentSessionRecord:
        for sess in self.sessions.values():
            if sess.company_id == company.company_id:
                return sess

        mgr = self.identity.get_session_manager(origin)
        sdk_session = mgr.start_session(
            company_id=company.issuer,
            user_handle=self.identity._internal_user_handle,
            negotiated_extensions=company.negotiated_extensions,
        )
        sess = AgentSessionRecord(
            session_id=sdk_session.sid,
            company_id=company.company_id,
            company_name=company.name,
            company_identifier=company.issuer,
            pairwise_user_id=sdk_session.sub,
        )
        self.sessions[sess.session_id] = sess
        self.sdk_sessions[sess.session_id] = sdk_session
        return sess

    def session_public_view(self, sess: AgentSessionRecord, origin: str) -> dict[str, Any]:
        """Return safe session configuration status and claim metadata only.

        Never exposes raw tokens, signed Poppy-Session JWTs, or delegation JWTs.
        """
        now = time.time()
        expires_in = max(0, int(sess.expires_at - now)) if sess.expires_at else None
        return {
            "session_id": sess.session_id,
            "company_id": sess.company_id,
            "company_name": sess.company_name,
            "company_identifier": sess.company_identifier,
            "pairwise_user_id": sess.pairwise_user_id,
            "signed_in": sess.signed_in,
            "granted_scopes": sess.granted_scopes,
            "expires_in": expires_in,
            "has_refresh_token": bool(sess.refresh_token),
            "created_at": sess.created_at,
            "session_header_redacted": REDACTED,
            "session_header_status": "configured (ES256 delegated signing via poppy_sdk)",
            "session_claim_metadata": {
                "typ": "poppy-session+jwt",
                "alg": "ES256",
                "iss": self.identity.client_id(origin),
                "sub": sess.pairwise_user_id,
                "aud": sess.company_identifier,
                "sid": sess.session_id,
                "delegation_configured": True,
                "access_token_bound": sess.signed_in,
            },
        }
