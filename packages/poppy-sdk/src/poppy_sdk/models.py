"""Pydantic v2 models and protocol exceptions for Poppy v1.0."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

# ---------------------------------------------------------------------------
# Protocol Exceptions
# ---------------------------------------------------------------------------


class PoppyError(Exception):
    """Base exception for all Poppy SDK errors."""


class PoppyDiscoveryError(PoppyError):
    """Raised when company discovery or metadata validation fails."""


class PoppyProtocolError(PoppyError):
    """Raised when a Poppy endpoint returns a protocol-level error."""

    def __init__(
        self,
        error: str,
        message: str = "",
        *,
        status_code: int | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        self.error = error
        self.status_code = status_code
        self.details = details or {}
        super().__init__(message or f"Poppy protocol error: {error}")


class SessionError(PoppyProtocolError):
    """Raised for invalid_session, session_ended, or version_unsupported."""


class OAuthError(PoppyProtocolError):
    """Raised for OAuth 2.0 / Mediated Sign-In errors."""


class AuthorizationChallengeError(PoppyProtocolError):
    """Raised when an endpoint challenges for sign-in or additional scopes."""

    def __init__(
        self,
        challenge: AuthorizationChallenge,
        *,
        status_code: int = 401,
    ) -> None:
        self.challenge = challenge
        super().__init__(
            challenge.error or "authorization_required",
            f"Authorization required: {challenge.error or 'missing_token'} (scope={challenge.scope})",
            status_code=status_code,
            details=challenge.model_dump(exclude_none=True),
        )


class OperationApprovalRequired(PoppyProtocolError):
    """Raised when a Company requires approval for an Operation (ext-operations v3)."""

    def __init__(
        self,
        operation: Operation,
        *,
        status_code: int = 403,
        raw_response: Any = None,
    ) -> None:
        self.operation = operation
        self.raw_response = raw_response
        super().__init__(
            "approval_required",
            f"Operation {operation.operation_id} (rev {operation.revision}) requires approval",
            status_code=status_code,
            details={"operation": operation.model_dump(mode="json")},
        )


class OperationApprovalDeclined(PoppyProtocolError):
    """Raised when a Company declines an Operation approval."""

    def __init__(
        self,
        decline: OperationDecline,
        *,
        status_code: int = 403,
        raw_response: Any = None,
    ) -> None:
        self.decline = decline
        self.raw_response = raw_response
        super().__init__(
            "approval_declined",
            decline.reason
            or f"Approval declined for operation {decline.operation_id}",
            status_code=status_code,
            details=decline.model_dump(mode="json", exclude_none=True),
        )


# ---------------------------------------------------------------------------
# Discovery & OAuth Metadata Models (Spec Section 3 & 4)
# ---------------------------------------------------------------------------


class PoppyOrganization(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str
    domain: str
    logo_uri: str | None = None


class ScopeHint(BaseModel):
    model_config = ConfigDict(extra="allow")

    changes: str = "irreversible"
    personal_data: bool = True

    @property
    def normalized_changes(self) -> Literal["none", "reversible", "irreversible"]:
        if self.changes in ("none", "reversible", "irreversible"):
            return self.changes  # type: ignore[return-value]
        return "irreversible"


class PoppyAuthConfig(BaseModel):
    model_config = ConfigDict(extra="allow")

    issuer: str | None = None
    disabled: bool = False
    scopes: dict[str, str] = Field(default_factory=dict)
    scope_hints: dict[str, ScopeHint] = Field(default_factory=dict)


class AgentProtocolEntry(BaseModel):
    model_config = ConfigDict(extra="allow")

    type: str
    endpoint: str
    description: str
    access: str | None = None


class PoppyAgentConfig(BaseModel):
    model_config = ConfigDict(extra="allow")

    protocols: list[AgentProtocolEntry] = Field(default_factory=list)


class PoppyWebConfig(BaseModel):
    model_config = ConfigDict(extra="allow")

    browser_session_endpoint: str | None = None
    disabled: bool = False
    unscoped: bool = False


class PoppyTasksConfig(BaseModel):
    model_config = ConfigDict(extra="allow")

    endpoint: str


class PoppyAPIEntry(BaseModel):
    model_config = ConfigDict(extra="allow")

    type: str
    url: str
    description: str = ""


class PoppyExtensionEntry(BaseModel):
    model_config = ConfigDict(extra="allow")

    version: str
    endpoint: str | None = None
    fields: list[MediatedSignInField] | None = None
    scopes: list[str] | None = None


class PoppyDiscoveryDocument(BaseModel):
    model_config = ConfigDict(extra="allow")

    protocol_version: str
    supported_versions: dict[str, str] = Field(default_factory=dict)
    organization: PoppyOrganization
    auth: PoppyAuthConfig | None = None
    agent: PoppyAgentConfig | None = None
    web: PoppyWebConfig | None = None
    tasks: PoppyTasksConfig | None = None
    apis: list[PoppyAPIEntry] = Field(default_factory=list)
    extensions: dict[str, list[PoppyExtensionEntry]] = Field(default_factory=dict)


class OAuthProtectedResourceMetadata(BaseModel):
    model_config = ConfigDict(extra="allow")

    resource: str
    authorization_servers: list[str] = Field(default_factory=list)
    scopes_supported: list[str] = Field(default_factory=list)
    bearer_methods_supported: list[str] = Field(default_factory=list)


class OAuthAuthorizationServerMetadata(BaseModel):
    model_config = ConfigDict(extra="allow")

    issuer: str
    token_endpoint: str
    revocation_endpoint: str
    grant_types_supported: list[str] = Field(default_factory=list)
    protected_resources: list[str] = Field(default_factory=list)
    authorization_endpoint: str | None = None
    device_authorization_endpoint: str | None = None
    pushed_authorization_request_endpoint: str | None = None
    require_pushed_authorization_requests: bool = False
    scopes_supported: list[str] = Field(default_factory=list)
    token_endpoint_auth_methods_supported: list[str] = Field(default_factory=list)
    token_endpoint_auth_signing_alg_values_supported: list[str] = Field(
        default_factory=list
    )
    dpop_signing_alg_values_supported: list[str] = Field(default_factory=list)


class ClientMetadataDocument(BaseModel):
    model_config = ConfigDict(extra="allow")

    client_id: str
    client_name: str
    jwks_uri: str
    redirect_uris: list[str] = Field(default_factory=list)
    logo_uri: str | None = None
    token_endpoint_auth_method: str = "private_key_jwt"


class DiscoveredCompany(BaseModel):
    """Validated result of discovering a Poppy v1.0 Company."""

    model_config = ConfigDict(extra="allow")

    base_url: str
    company_id: str
    poppy_document: PoppyDiscoveryDocument
    protected_resource: OAuthProtectedResourceMetadata | None = None
    auth_server: OAuthAuthorizationServerMetadata | None = None
    negotiated_extensions: dict[str, str] = Field(default_factory=dict)
    poppy_extensions_header: str | None = None

    @property
    def supports_sign_in(self) -> bool:
        if self.auth_server is None:
            return False
        if self.poppy_document.auth and self.poppy_document.auth.disabled:
            return False
        return True

    @property
    def supported_scopes(self) -> list[str]:
        scopes: list[str] = []
        seen: set[str] = set()
        for source in (
            self.protected_resource.scopes_supported if self.protected_resource else [],
            self.auth_server.scopes_supported if self.auth_server else [],
            list(self.poppy_document.auth.scopes.keys())
            if self.poppy_document.auth
            else [],
        ):
            for s in source:
                if s not in seen:
                    seen.add(s)
                    scopes.append(s)
        return scopes

    def get_api(self, api_type: str) -> PoppyAPIEntry | None:
        for entry in self.poppy_document.apis:
            if entry.type == api_type:
                return entry
        return None

    def get_conversation_protocol(
        self, protocol_type: str = "poppy"
    ) -> AgentProtocolEntry | None:
        if not self.poppy_document.agent:
            return None
        for entry in self.poppy_document.agent.protocols:
            if entry.type == protocol_type:
                return entry
        return None


# ---------------------------------------------------------------------------
# Session & Delegation JWT Models (Spec Section 5)
# ---------------------------------------------------------------------------


class PoppyDelegationClaims(BaseModel):
    model_config = ConfigDict(extra="allow")

    iss: str
    cnf: dict[str, Any]
    iat: int
    exp: int
    jti: str


class PoppySessionHeader(BaseModel):
    model_config = ConfigDict(extra="allow")

    typ: Literal["poppy-session+jwt"] = "poppy-session+jwt"
    alg: Literal["ES256"] = "ES256"
    kid: str
    poppy_dlg: str


class PoppySessionClaims(BaseModel):
    model_config = ConfigDict(extra="allow")

    iss: str
    aud: str
    sid: str
    sub: str
    htm: str
    htu: str
    iat: int
    jti: str
    agent_id: str | None = None
    ath: str | None = None


class VerifiedSession(BaseModel):
    model_config = ConfigDict(extra="allow")

    header: PoppySessionHeader
    claims: PoppySessionClaims
    delegation: PoppyDelegationClaims
    delegated_jwk: dict[str, Any]


# ---------------------------------------------------------------------------
# OAuth & Mediated Sign-In Models (Spec Section 4 & ext-mediated-sign-in)
# ---------------------------------------------------------------------------


class TokenResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    access_token: str
    token_type: str = "Bearer"
    expires_in: int | None = None
    refresh_token: str | None = None
    scope: str | None = None

    @property
    def scope_list(self) -> list[str]:
        if not self.scope:
            return []
        return [s for s in self.scope.split(" ") if s]


class DeviceAuthorizationResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    device_code: str
    user_code: str
    verification_uri: str
    verification_uri_complete: str | None = None
    expires_in: int
    interval: int = 5


class MediatedSignInField(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str
    label: str
    secret: bool = False


class MediatedSignInConfig(BaseModel):
    model_config = ConfigDict(extra="allow")

    version: str = "1"
    fields: list[MediatedSignInField] = Field(default_factory=list)
    scopes: list[str] = Field(default_factory=list)


class MediatedSignInCodeRequired(BaseModel):
    model_config = ConfigDict(extra="allow")

    error: Literal["code_required"] = "code_required"
    sign_in_id: str
    sent_to: str | None = None
    expires_in: int | None = None


class AuthorizationChallenge(BaseModel):
    model_config = ConfigDict(extra="allow")

    scheme: str = "Bearer"
    error: str | None = None
    error_description: str | None = None
    scope: str | None = None
    realm: str | None = None
    resource_metadata: str | None = None

    @property
    def required_scopes(self) -> list[str]:
        if not self.scope:
            return []
        return [s for s in self.scope.split(" ") if s]


# ---------------------------------------------------------------------------
# Conversations Models (Spec Section 8)
# ---------------------------------------------------------------------------


class ConversationAuthor(BaseModel):
    model_config = ConfigDict(extra="allow")

    type: str = "agent"
    id: str | None = None
    name: str | None = None
    image: str | None = None

    @property
    def normalized_type(self) -> Literal["agent", "human"]:
        return "human" if self.type == "human" else "agent"


class ConversationContext(BaseModel):
    model_config = ConfigDict(extra="allow")

    locale: str | None = None
    time_zone: str | None = None
    user_available: bool | None = None


class ConversationMessage(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: str | None = None
    role: str | None = None
    author: ConversationAuthor = Field(default_factory=ConversationAuthor)
    text: str | None = None
    data: dict[str, Any] | None = None
    context: ConversationContext | dict[str, Any] | None = None
    extensions: dict[str, Any] | None = None
    as_of_request: str | None = None
    as_of_cursor: str | None = None


class ConversationEvent(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: str | None = None
    type: str
    created_at: datetime | str | None = None
    message: ConversationMessage | None = None
    # state event fields
    handoff: str | None = None
    responder: str | None = None
    closed: bool | None = None
    # authorization event fields
    error: str | None = None
    scope: str | None = None
    # user_requested event fields
    reason: str | None = None
    # direct_opened / direct_closed event fields
    conversation_id: str | None = None
    # SSE ephemeral events (working / text-delta)
    working: bool | None = None
    message_id: str | None = None
    text: str | None = None


class ConversationState(BaseModel):
    model_config = ConfigDict(extra="allow")

    working: bool = False
    handoff: str = "none"
    responder: str = "agent"
    closed: bool = False

    @property
    def normalized_handoff(self) -> Literal["none", "pending"]:
        return "none" if self.handoff == "none" else "pending"

    @property
    def normalized_responder(self) -> Literal["agent", "human"]:
        return "agent" if self.responder == "agent" else "human"


class ConversationEventsResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    conversation_id: str
    events: list[ConversationEvent] = Field(default_factory=list)
    cursor: str | None = None
    has_more: bool = False
    working: bool = False
    handoff: str = "none"
    responder: str = "agent"
    closed: bool = False

    @property
    def state(self) -> ConversationState:
        return ConversationState(
            working=self.working,
            handoff=self.handoff,
            responder=self.responder,
            closed=self.closed,
        )


class Conversation(BaseModel):
    model_config = ConfigDict(extra="allow")

    conversation_id: str
    parent_conversation_id: str | None = None
    cursor: str | None = None
    events: list[ConversationEvent] = Field(default_factory=list)
    state: ConversationState = Field(default_factory=ConversationState)


# ---------------------------------------------------------------------------
# Operations Extension Models (ext-operations v3)
# ---------------------------------------------------------------------------


class Operation(BaseModel):
    model_config = ConfigDict(extra="allow")

    operation_id: str
    revision: str
    terms: dict[str, Any]
    expires_at: str
    summary: str | None = None


class OperationApproval(BaseModel):
    model_config = ConfigDict(extra="allow")

    operation_id: str
    revision: str
    approver: Literal["user", "agent"]
    approved_at: int | None = None
    input_type: str | None = None
    reference: str | None = None


class OperationAlternativeRef(BaseModel):
    model_config = ConfigDict(extra="allow")

    type: str
    url: str | None = None
    label: str | None = None


class OperationAlternative(BaseModel):
    model_config = ConfigDict(extra="allow")

    instructions: str | None = None
    references: list[OperationAlternativeRef] = Field(default_factory=list)


class OperationDecline(BaseModel):
    model_config = ConfigDict(extra="allow")

    operation_id: str
    revision: str
    reason: str | None = None
    alternative: OperationAlternative | None = None


class OperationStatusResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    operation_id: str
    status: Literal["approved", "performing", "performed"]


# ---------------------------------------------------------------------------
# Disclosures Extension Models (ext-disclosures v1)
# ---------------------------------------------------------------------------


class Disclosure(BaseModel):
    model_config = ConfigDict(extra="allow")

    text: str


class DisclosuresContent(BaseModel):
    model_config = ConfigDict(extra="allow")

    items: list[Disclosure] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# UCP Extension Models (ext-ucp v1)
# ---------------------------------------------------------------------------


class UCPCapability(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str
    version: str | None = None
    spec: str | None = None
    config: dict[str, Any] = Field(default_factory=dict)


class UCPService(BaseModel):
    model_config = ConfigDict(extra="allow")

    version: str | None = None
    rest: dict[str, Any] | None = None
    mcp: dict[str, Any] | None = None


class UCPProfile(BaseModel):
    model_config = ConfigDict(extra="allow")

    ucp: dict[str, Any] = Field(default_factory=dict)
    payment: dict[str, Any] = Field(default_factory=dict)
    signing_keys: list[dict[str, Any]] = Field(default_factory=list)

    @property
    def capabilities(self) -> list[UCPCapability]:
        raw = self.ucp.get("capabilities", [])
        if isinstance(raw, list):
            return [UCPCapability.model_validate(c) for c in raw if isinstance(c, dict)]
        if isinstance(raw, dict):
            result: list[UCPCapability] = []
            for name, val in raw.items():
                if isinstance(val, dict):
                    result.append(UCPCapability.model_validate({"name": name, **val}))
                elif isinstance(val, list) and val and isinstance(val[0], dict):
                    result.append(UCPCapability.model_validate({"name": name, **val[0]}))
            return result
        return []

    @property
    def services(self) -> dict[str, UCPService]:
        raw = self.ucp.get("services", {})
        if not isinstance(raw, dict):
            return {}
        return {
            k: UCPService.model_validate(v)
            for k, v in raw.items()
            if isinstance(v, dict)
        }


class UCPMoney(BaseModel):
    model_config = ConfigDict(extra="allow")

    amount: str | int | float
    currency: str = "USD"


class UCPCheckoutLineItem(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: str | None = None
    item: dict[str, Any] = Field(default_factory=dict)
    quantity: int = 1
    totals: list[dict[str, Any]] = Field(default_factory=list)


class UCPCheckout(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: str
    status: str = "incomplete"
    currency: str = "USD"
    line_items: list[UCPCheckoutLineItem] = Field(default_factory=list)
    totals: list[dict[str, Any]] = Field(default_factory=list)
    continue_url: str | None = None
    messages: list[dict[str, Any]] = Field(default_factory=list)
    order: dict[str, Any] | None = None
    payment: dict[str, Any] | None = None

    @property
    def requires_escalation(self) -> bool:
        return self.status == "requires_escalation"

    @property
    def is_completed(self) -> bool:
        return self.status == "completed"


class UCPAskResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    answer: dict[str, Any] = Field(default_factory=dict)
    conversation: dict[str, Any] | None = None
    links: list[dict[str, Any]] = Field(default_factory=list)
    messages: list[dict[str, Any]] = Field(default_factory=list)

    @property
    def plain_text(self) -> str:
        return str(self.answer.get("plain", ""))


PoppyExtensionEntry.model_rebuild()
