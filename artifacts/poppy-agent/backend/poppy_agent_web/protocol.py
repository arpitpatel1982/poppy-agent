"""Direct Poppy v1.0 SDK bridge.

Uses the real `poppy_sdk` package exclusively — no simulated or masquerading fallback
adapters. When `poppy_sdk` is not installed in the current environment, protocol
operations raise `DependencyUnavailableError` so the API returns an explicit HTTP 503.
"""

from __future__ import annotations

import secrets
from typing import Any

try:
    import poppy_sdk  # type: ignore[import-not-found]
    from poppy_sdk.crypto import (  # type: ignore[import-not-found]
        KeyPair,
        create_client_assertion,
        derive_pairwise_user_id,
        export_jwks,
    )
    from poppy_sdk.discovery import (  # type: ignore[import-not-found]
        DiscoveryClient,
        format_poppy_extensions_header,
    )
    from poppy_sdk.extensions.disclosures import (  # type: ignore[import-not-found]
        extract_disclosures,
    )
    from poppy_sdk.extensions.operations import (  # type: ignore[import-not-found]
        build_conversation_approval_extension,
        build_mcp_approval_meta,
        build_user_approval,
        format_poppy_approval_header,
    )
    from poppy_sdk.interfaces.conversations import (  # type: ignore[import-not-found]
        ConversationsClient,
    )
    from poppy_sdk.interfaces.mcp import MCPClient  # type: ignore[import-not-found]
    from poppy_sdk.interfaces.openapi import OpenAPIClient  # type: ignore[import-not-found]
    from poppy_sdk.interfaces.web_browsing import (  # type: ignore[import-not-found]
        WebBrowsingClient,
    )
    from poppy_sdk.models import Operation  # type: ignore[import-not-found]
    from poppy_sdk.oauth import (  # type: ignore[import-not-found]
        OAuthClient,
        generate_pkce_pair,
        generate_state,
    )
    from poppy_sdk.session import SessionManager  # type: ignore[import-not-found]

    POPPY_SDK_AVAILABLE = True
except ImportError:
    poppy_sdk = None
    KeyPair = None
    create_client_assertion = None
    derive_pairwise_user_id = None
    export_jwks = None
    DiscoveryClient = None
    format_poppy_extensions_header = None
    extract_disclosures = None
    build_conversation_approval_extension = None
    build_mcp_approval_meta = None
    build_user_approval = None
    format_poppy_approval_header = None
    Operation = None
    ConversationsClient = None
    MCPClient = None
    OpenAPIClient = None
    WebBrowsingClient = None
    OAuthClient = None
    generate_pkce_pair = None
    generate_state = None
    SessionManager = None
    POPPY_SDK_AVAILABLE = False


class DependencyUnavailableError(RuntimeError):
    """Raised when a required Poppy package (poppy_sdk or poppy_mock_company) is not installed."""

    def __init__(self, dependency: str, detail: str) -> None:
        super().__init__(detail)
        self.dependency = dependency
        self.detail = detail


def require_poppy_sdk() -> None:
    if not POPPY_SDK_AVAILABLE:
        raise DependencyUnavailableError(
            "poppy_sdk",
            "poppy_sdk is not installed in this environment. Install packages/poppy-sdk to run Poppy v1.0 protocol flows.",
        )


class PersonalAgentIdentity:
    """Thin wrapper over `poppy_sdk.crypto.KeyPair` and `poppy_sdk.session.SessionManager`."""

    def __init__(self, base_url: str = "http://localhost:8000") -> None:
        self.base_url = base_url.rstrip("/")
        self._master_secret = secrets.token_bytes(32)
        self._internal_user_handle = "local-demo-user"
        self.root_keypair = KeyPair.generate_es256() if POPPY_SDK_AVAILABLE and KeyPair else None
        self._session_managers: dict[str, Any] = {}

    def client_id(self, origin: str | None = None) -> str:
        base = (origin or self.base_url).rstrip("/")
        return f"{base}/.well-known/oauth-client.json"

    def jwks_uri(self, origin: str | None = None) -> str:
        base = (origin or self.base_url).rstrip("/")
        return f"{base}/.well-known/jwks.json"

    def redirect_uri(self, origin: str | None = None) -> str:
        base = (origin or self.base_url).rstrip("/")
        return f"{base}/oauth/callback"

    def client_metadata_document(self, origin: str | None = None) -> dict[str, Any]:
        """OAuth Client ID Metadata Document (Poppy v1.0 §4.1)."""
        base = (origin or self.base_url).rstrip("/")
        return {
            "client_id": self.client_id(base),
            "client_name": "Poppy Personal Agent",
            "logo_uri": f"{base}/favicon.svg",
            "jwks_uri": self.jwks_uri(base),
            "redirect_uris": [self.redirect_uri(base)],
            "token_endpoint_auth_method": "private_key_jwt",
            "grant_types": [
                "authorization_code",
                "refresh_token",
                "urn:ietf:params:oauth:grant-type:device_code",
                "https://personalagentprotocol.org/grant/mediated-sign-in",
            ],
            "response_types": ["code"],
            "poppy_version": "1.0",
        }

    def jwks_document(self) -> dict[str, Any]:
        """Public JWKS exported via `poppy_sdk.crypto.export_jwks`."""
        require_poppy_sdk()
        assert self.root_keypair is not None
        assert export_jwks is not None
        return export_jwks([self.root_keypair])

    def get_session_manager(self, origin: str) -> Any:
        require_poppy_sdk()
        cid = self.client_id(origin)
        if cid not in self._session_managers:
            assert SessionManager is not None
            self._session_managers[cid] = SessionManager(
                client_id=cid,
                root_keypair=self.root_keypair,
                master_secret=self._master_secret,
            )
        return self._session_managers[cid]

    def derive_pairwise_user_id(self, company_identifier: str) -> str:
        require_poppy_sdk()
        assert derive_pairwise_user_id is not None
        return derive_pairwise_user_id(
            self._master_secret,
            self._internal_user_handle,
            company_identifier,
        )

    def create_client_assertion(self, issuer: str, origin: str | None = None) -> str:
        require_poppy_sdk()
        assert create_client_assertion is not None
        return create_client_assertion(
            self.client_id(origin),
            issuer,
            self.root_keypair,
        )
