"""Poppy v1.0 OAuth 2.0 Client (Direct, Device, Refresh, Revocation, Mediated Sign-In)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import re
import secrets
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode, urlsplit

import httpx

from poppy_sdk.crypto import KeyPair, create_client_assertion, create_dpop_proof
from poppy_sdk.models import (
    AuthorizationChallenge,
    DeviceAuthorizationResponse,
    DiscoveredCompany,
    MediatedSignInCodeRequired,
    MediatedSignInConfig,
    OAuthError,
    TokenResponse,
)

CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
DEVICE_CODE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code"
MEDIATED_SIGN_IN_GRANT_TYPE = "https://personalagentprotocol.org/grant/mediated-sign-in"

_RESERVED_MEDIATED_FIELDS = frozenset(
    {
        "grant_type",
        "scope",
        "resource",
        "client_id",
        "client_secret",
        "client_assertion",
        "client_assertion_type",
        "sign_in_id",
        "one_time_code",
    }
)

_WWW_AUTH_PARAM_RE = re.compile(r'([a-zA-Z0-9_-]+)=(?:"([^"]*)"|([^,\s]+))')


@dataclass(frozen=True)
class PKCEState:
    """State stored by the Personal Agent between authorization request and callback."""

    state: str
    code_verifier: str
    code_challenge: str
    redirect_uri: str
    issuer: str
    scopes: list[str]


def generate_pkce_pair() -> tuple[str, str]:
    """Generate a (code_verifier, code_challenge) pair for PKCE S256 (RFC 7636)."""
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def generate_state() -> str:
    """Generate an unguessable OAuth state parameter."""
    return base64.urlsafe_b64encode(secrets.token_bytes(24)).rstrip(b"=").decode("ascii")


def build_incremental_scope_request(
    existing_scopes: list[str],
    additional_scopes: list[str],
) -> list[str]:
    """Combine existing and newly required scopes per Poppy Spec 4.7.

    Poppy requires requesting every scope still needed (not only the missing scopes)
    because OAuth does not preserve previously granted scopes on a new sign-in.
    """
    merged: list[str] = []
    seen: set[str] = set()
    for s in (*existing_scopes, *additional_scopes):
        if s and s not in seen:
            seen.add(s)
            merged.append(s)
    return merged


def parse_www_authenticate(header_value: str | None) -> AuthorizationChallenge:
    """Parse an HTTP WWW-Authenticate header (Bearer or DPoP) into AuthorizationChallenge."""
    if not header_value:
        return AuthorizationChallenge()
    stripped = header_value.strip()
    parts = stripped.split(None, 1)
    scheme = parts[0] if parts else "Bearer"
    params_str = parts[1] if len(parts) > 1 else ""
    params: dict[str, str] = {}
    for match in _WWW_AUTH_PARAM_RE.finditer(params_str):
        key = match.group(1)
        val = match.group(2) if match.group(2) is not None else match.group(3)
        params[key] = val
    return AuthorizationChallenge(
        scheme=scheme,
        error=params.get("error"),
        error_description=params.get("error_description"),
        scope=params.get("scope"),
        realm=params.get("realm"),
        resource_metadata=params.get("resource_metadata"),
    )


def _is_host_allowed_for_company(url: str, company: DiscoveredCompany) -> bool:
    """Verify verification_uri host is issuer host or organization.domain (or subdomain) per Spec 4.3."""
    target_host = (urlsplit(url).hostname or "").lower()
    if not target_host:
        return False
    allowed_roots: list[str] = []
    org_host = company.poppy_document.organization.domain.split(":")[0].lower()
    if org_host:
        allowed_roots.append(org_host)
    if company.auth_server is not None:
        iss_host = (urlsplit(company.auth_server.issuer).hostname or "").lower()
        if iss_host:
            allowed_roots.append(iss_host)
    return any(
        target_host == root or target_host.endswith(f".{root}")
        for root in allowed_roots
    )


class OAuthClient:
    """Poppy v1.0 OAuth 2.0 client supporting Direct, Device, Refresh, Revoke, and Mediated Sign-In."""

    def __init__(
        self,
        *,
        client_id: str,
        root_keypair: KeyPair,
        http_client: httpx.AsyncClient | None = None,
        timeout: float = 15.0,
    ) -> None:
        self.client_id = client_id
        self.root_keypair = root_keypair
        self._external_client = http_client
        self._timeout = timeout

    def _require_auth_server(self, company: DiscoveredCompany) -> Any:
        if company.poppy_document.auth and company.poppy_document.auth.disabled:
            raise OAuthError(
                "access_denied",
                "Company has auth.disabled=true; sign-in is not permitted (Spec 3.2)",
            )
        if company.auth_server is None:
            raise OAuthError(
                "invalid_client",
                "Company does not publish an OAuth authorization server",
            )
        return company.auth_server

    def _client_auth_params(self, issuer: str) -> dict[str, str]:
        assertion = create_client_assertion(
            self.client_id, issuer, self.root_keypair
        )
        return {
            "client_id": self.client_id,
            "client_assertion_type": CLIENT_ASSERTION_TYPE,
            "client_assertion": assertion,
        }

    async def _post_form(
        self,
        url: str,
        data: dict[str, str],
        *,
        headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        # Spec 3: OAuth endpoints MUST NOT follow redirects carrying secrets
        if self._external_client is not None:
            return await self._external_client.post(
                url, data=data, headers=headers, follow_redirects=False
            )
        async with httpx.AsyncClient(timeout=self._timeout) as client:
            return await client.post(
                url, data=data, headers=headers, follow_redirects=False
            )

    # ------------------------------------------------------------------
    # Direct Sign-In (Spec 4.2)
    # ------------------------------------------------------------------

    def build_authorization_url(
        self,
        company: DiscoveredCompany,
        *,
        redirect_uri: str,
        scopes: list[str],
        state: str | None = None,
        prompt_consent: bool = True,
        resource: str | None = None,
    ) -> tuple[str, PKCEState]:
        """Build a Direct Sign-In authorization URL with PKCE S256, state, and prompt=consent."""
        auth_server = self._require_auth_server(company)
        if not auth_server.authorization_endpoint:
            raise OAuthError(
                "unsupported_grant_type",
                "Company authorization server does not expose authorization_endpoint",
            )
        if not scopes:
            raise OAuthError("invalid_scope", "Sign-in request MUST include at least one scope (Spec 4.7)")

        verifier, challenge = generate_pkce_pair()
        oauth_state = state or generate_state()

        params: dict[str, str] = {
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": redirect_uri,
            "scope": " ".join(scopes),
            "state": oauth_state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        if prompt_consent:
            params["prompt"] = "consent"
        if resource is not None:
            params["resource"] = resource

        sep = "&" if "?" in auth_server.authorization_endpoint else "?"
        url = f"{auth_server.authorization_endpoint}{sep}{urlencode(params)}"
        pkce_state = PKCEState(
            state=oauth_state,
            code_verifier=verifier,
            code_challenge=challenge,
            redirect_uri=redirect_uri,
            issuer=auth_server.issuer,
            scopes=list(scopes),
        )
        return url, pkce_state

    async def push_authorization_request(
        self,
        company: DiscoveredCompany,
        *,
        redirect_uri: str,
        scopes: list[str],
        prompt_consent: bool = True,
        dpop_keypair: KeyPair | None = None,
    ) -> tuple[str, PKCEState]:
        """Perform an RFC 9126 Pushed Authorization Request (PAR) and return the authorization URL."""
        auth_server = self._require_auth_server(company)
        par_endpoint = auth_server.pushed_authorization_request_endpoint
        if not par_endpoint:
            raise OAuthError(
                "unsupported_grant_type",
                "Company does not expose pushed_authorization_request_endpoint",
            )
        if not auth_server.authorization_endpoint:
            raise OAuthError(
                "unsupported_grant_type",
                "Company does not expose authorization_endpoint",
            )
        if not scopes:
            raise OAuthError("invalid_scope", "Sign-in request MUST include at least one scope")

        verifier, challenge = generate_pkce_pair()
        oauth_state = generate_state()
        form: dict[str, str] = {
            "response_type": "code",
            "redirect_uri": redirect_uri,
            "scope": " ".join(scopes),
            "state": oauth_state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            **self._client_auth_params(auth_server.issuer),
        }
        if prompt_consent:
            form["prompt"] = "consent"

        headers: dict[str, str] = {}
        if dpop_keypair is not None:
            headers["DPoP"] = create_dpop_proof("POST", par_endpoint, dpop_keypair)

        resp = await self._post_form(par_endpoint, form, headers=headers or None)
        body = resp.json()
        if resp.status_code not in (200, 201):
            raise OAuthError(
                body.get("error", "invalid_request"),
                body.get("error_description", f"PAR failed with HTTP {resp.status_code}"),
                status_code=resp.status_code,
                details=body,
            )

        request_uri = body["request_uri"]
        auth_url = f"{auth_server.authorization_endpoint}?{urlencode({'client_id': self.client_id, 'request_uri': request_uri})}"
        pkce_state = PKCEState(
            state=oauth_state,
            code_verifier=verifier,
            code_challenge=challenge,
            redirect_uri=redirect_uri,
            issuer=auth_server.issuer,
            scopes=list(scopes),
        )
        return auth_url, pkce_state

    def validate_callback(
        self,
        callback_params: dict[str, str],
        pkce_state: PKCEState,
    ) -> str:
        """Validate Direct Sign-In callback parameters including state and RFC 9207 `iss`.

        Returns the authorization `code` if valid, or raises OAuthError.
        """
        # Spec 4.2: MUST verify RFC 9207 `iss` even on error responses
        returned_iss = callback_params.get("iss")
        if returned_iss != pkce_state.issuer:
            raise OAuthError(
                "invalid_request",
                f"Callback iss {returned_iss!r} does not match expected issuer {pkce_state.issuer!r} (RFC 9207)",
            )

        returned_state = callback_params.get("state")
        if not returned_state or not secrets.compare_digest(
            returned_state, pkce_state.state
        ):
            raise OAuthError("invalid_request", "Callback state mismatch")

        if "error" in callback_params:
            raise OAuthError(
                callback_params["error"],
                callback_params.get("error_description", callback_params["error"]),
                details=dict(callback_params),
            )

        code = callback_params.get("code")
        if not code:
            raise OAuthError("invalid_request", "Callback missing authorization code")
        return code

    async def exchange_code(
        self,
        company: DiscoveredCompany,
        *,
        code: str,
        redirect_uri: str,
        code_verifier: str,
        resource: str | None = None,
        dpop_keypair: KeyPair | None = None,
    ) -> TokenResponse:
        """Exchange an authorization code for access and refresh tokens."""
        auth_server = self._require_auth_server(company)
        form: dict[str, str] = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": code_verifier,
            **self._client_auth_params(auth_server.issuer),
        }
        if resource is not None:
            form["resource"] = resource

        headers: dict[str, str] = {}
        if dpop_keypair is not None:
            headers["DPoP"] = create_dpop_proof(
                "POST", auth_server.token_endpoint, dpop_keypair
            )

        resp = await self._post_form(
            auth_server.token_endpoint, form, headers=headers or None
        )
        return self._parse_token_response(resp)

    # ------------------------------------------------------------------
    # Device Sign-In (RFC 8628, Spec 4.3)
    # ------------------------------------------------------------------

    async def start_device_authorization(
        self,
        company: DiscoveredCompany,
        *,
        scopes: list[str],
        resource: str | None = None,
    ) -> DeviceAuthorizationResponse:
        """Start Device Sign-In (RFC 8628) and validate verification_uri host per Spec 4.3."""
        auth_server = self._require_auth_server(company)
        endpoint = auth_server.device_authorization_endpoint
        if not endpoint:
            raise OAuthError(
                "unsupported_grant_type",
                "Company does not expose device_authorization_endpoint",
            )
        if not scopes:
            raise OAuthError("invalid_scope", "Device sign-in MUST include at least one scope")

        form: dict[str, str] = {
            "scope": " ".join(scopes),
            **self._client_auth_params(auth_server.issuer),
        }
        if resource is not None:
            form["resource"] = resource

        resp = await self._post_form(endpoint, form)
        body = resp.json()
        if resp.status_code != 200:
            raise OAuthError(
                body.get("error", "invalid_request"),
                body.get("error_description", f"Device authorization failed: HTTP {resp.status_code}"),
                status_code=resp.status_code,
                details=body,
            )

        device_resp = DeviceAuthorizationResponse.model_validate(body)
        if not _is_host_allowed_for_company(device_resp.verification_uri, company):
            raise OAuthError(
                "invalid_request",
                f"Device verification_uri host {device_resp.verification_uri!r} does not belong to Company (Spec 4.3)",
            )
        if (
            device_resp.verification_uri_complete
            and not _is_host_allowed_for_company(
                device_resp.verification_uri_complete, company
            )
        ):
            raise OAuthError(
                "invalid_request",
                f"Device verification_uri_complete host {device_resp.verification_uri_complete!r} does not belong to Company (Spec 4.3)",
            )
        return device_resp

    async def poll_device_token(
        self,
        company: DiscoveredCompany,
        *,
        device_code: str,
        interval: float = 5.0,
        timeout_seconds: float = 300.0,
        dpop_keypair: KeyPair | None = None,
    ) -> TokenResponse:
        """Poll token_endpoint for RFC 8628 device code completion."""
        auth_server = self._require_auth_server(company)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout_seconds
        poll_interval = max(0.0, interval)

        while True:
            form: dict[str, str] = {
                "grant_type": DEVICE_CODE_GRANT_TYPE,
                "device_code": device_code,
                **self._client_auth_params(auth_server.issuer),
            }
            headers: dict[str, str] = {}
            if dpop_keypair is not None:
                headers["DPoP"] = create_dpop_proof(
                    "POST", auth_server.token_endpoint, dpop_keypair
                )

            resp = await self._post_form(
                auth_server.token_endpoint, form, headers=headers or None
            )
            if resp.status_code == 200:
                return TokenResponse.model_validate(resp.json())

            body = resp.json() if resp.content else {}
            err = body.get("error", "invalid_grant")
            if err == "authorization_pending":
                pass
            elif err == "slow_down":
                poll_interval += 5.0
            else:
                raise OAuthError(
                    err,
                    body.get("error_description", err),
                    status_code=resp.status_code,
                    details=body,
                )

            if loop.time() + poll_interval > deadline:
                raise OAuthError("expired_token", "Device authorization polling timed out")
            if poll_interval > 0:
                await asyncio.sleep(poll_interval)

    # ------------------------------------------------------------------
    # Refresh & Revocation (Spec 4.4 & 4.6)
    # ------------------------------------------------------------------

    async def refresh_token(
        self,
        company: DiscoveredCompany,
        *,
        refresh_token: str,
        scopes: list[str] | None = None,
        resource: str | None = None,
        dpop_keypair: KeyPair | None = None,
    ) -> TokenResponse:
        """Refresh an access token using a refresh token (Spec 4.4)."""
        if company.auth_server is None:
            raise OAuthError("invalid_client", "Company has no OAuth authorization server")
        auth_server = company.auth_server
        form: dict[str, str] = {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            **self._client_auth_params(auth_server.issuer),
        }
        if scopes:
            form["scope"] = " ".join(scopes)
        if resource is not None:
            form["resource"] = resource

        headers: dict[str, str] = {}
        if dpop_keypair is not None:
            headers["DPoP"] = create_dpop_proof(
                "POST", auth_server.token_endpoint, dpop_keypair
            )

        resp = await self._post_form(
            auth_server.token_endpoint, form, headers=headers or None
        )
        return self._parse_token_response(resp)

    async def revoke_token(
        self,
        company: DiscoveredCompany,
        *,
        token: str,
        token_type_hint: str = "refresh_token",
    ) -> bool:
        """Revoke a refresh (or access) token per RFC 7009 & Spec 4.6."""
        if company.auth_server is None:
            raise OAuthError("invalid_client", "Company has no OAuth authorization server")
        auth_server = company.auth_server
        form: dict[str, str] = {
            "token": token,
            "token_type_hint": token_type_hint,
            **self._client_auth_params(auth_server.issuer),
        }
        resp = await self._post_form(auth_server.revocation_endpoint, form)
        if resp.status_code not in (200, 204):
            body = resp.json() if resp.content else {}
            raise OAuthError(
                body.get("error", "invalid_request"),
                body.get("error_description", f"Revocation failed: HTTP {resp.status_code}"),
                status_code=resp.status_code,
                details=body,
            )
        return True

    # ------------------------------------------------------------------
    # Mediated Sign-In Extension (ext-mediated-sign-in v1)
    # ------------------------------------------------------------------

    @staticmethod
    def get_mediated_sign_in_config(
        company: DiscoveredCompany,
    ) -> MediatedSignInConfig | None:
        """Extract version 1 Mediated Sign-In configuration from poppy.json."""
        entries = company.poppy_document.extensions.get("mediated-sign-in", [])
        for entry in entries:
            if entry.version == "1":
                return MediatedSignInConfig(
                    version=entry.version,
                    fields=entry.fields or [],
                    scopes=entry.scopes or [],
                )
        return None

    async def mediated_sign_in(
        self,
        company: DiscoveredCompany,
        *,
        credentials: dict[str, str],
        scopes: list[str],
        resource: str | None = None,
        dpop_keypair: KeyPair | None = None,
    ) -> TokenResponse | MediatedSignInCodeRequired:
        """Execute Mediated Sign-In grant at the Company's token_endpoint."""
        auth_server = self._require_auth_server(company)
        if MEDIATED_SIGN_IN_GRANT_TYPE not in auth_server.grant_types_supported:
            raise OAuthError(
                "unsupported_grant_type",
                "Company issuer does not advertise Mediated Sign-In grant type",
            )
        if not scopes:
            raise OAuthError("invalid_scope", "Mediated Sign-In requires at least one scope")

        for field_name in credentials:
            if field_name in _RESERVED_MEDIATED_FIELDS:
                raise OAuthError(
                    "invalid_request",
                    f"Credential field name {field_name!r} is reserved by OAuth/Poppy",
                )

        form: dict[str, str] = {
            "grant_type": MEDIATED_SIGN_IN_GRANT_TYPE,
            "scope": " ".join(scopes),
            **credentials,
            **self._client_auth_params(auth_server.issuer),
        }
        if resource is not None:
            form["resource"] = resource

        headers: dict[str, str] = {}
        if dpop_keypair is not None:
            headers["DPoP"] = create_dpop_proof(
                "POST", auth_server.token_endpoint, dpop_keypair
            )

        resp = await self._post_form(
            auth_server.token_endpoint, form, headers=headers or None
        )
        if resp.status_code == 400:
            body = resp.json() if resp.content else {}
            if body.get("error") == "code_required":
                return MediatedSignInCodeRequired.model_validate(body)
        return self._parse_token_response(resp)

    async def complete_mediated_sign_in(
        self,
        company: DiscoveredCompany,
        *,
        sign_in_id: str,
        one_time_code: str,
        dpop_keypair: KeyPair | None = None,
    ) -> TokenResponse | MediatedSignInCodeRequired:
        """Complete a Mediated Sign-In second step with sign_in_id and one_time_code."""
        auth_server = self._require_auth_server(company)
        # Per ext-mediated-sign-in §4: do NOT resend credentials or scope.
        form: dict[str, str] = {
            "grant_type": MEDIATED_SIGN_IN_GRANT_TYPE,
            "sign_in_id": sign_in_id,
            "one_time_code": one_time_code,
            **self._client_auth_params(auth_server.issuer),
        }
        headers: dict[str, str] = {}
        if dpop_keypair is not None:
            headers["DPoP"] = create_dpop_proof(
                "POST", auth_server.token_endpoint, dpop_keypair
            )

        resp = await self._post_form(
            auth_server.token_endpoint, form, headers=headers or None
        )
        if resp.status_code == 400:
            body = resp.json() if resp.content else {}
            if body.get("error") == "code_required":
                return MediatedSignInCodeRequired.model_validate(body)
        return self._parse_token_response(resp)

    @staticmethod
    def _parse_token_response(resp: httpx.Response) -> TokenResponse:
        body = resp.json() if resp.content else {}
        if resp.status_code == 200:
            return TokenResponse.model_validate(body)
        raise OAuthError(
            body.get("error", "invalid_request"),
            body.get("error_description", f"Token endpoint returned HTTP {resp.status_code}"),
            status_code=resp.status_code,
            details=body,
        )
