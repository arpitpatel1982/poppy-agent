"""Unit tests for poppy_sdk.oauth."""

from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest

from poppy_sdk.crypto import KeyPair
from poppy_sdk.models import (
    DiscoveredCompany,
    MediatedSignInCodeRequired,
    OAuthAuthorizationServerMetadata,
    OAuthError,
    PoppyDiscoveryDocument,
    PoppyOrganization,
    TokenResponse,
)
from poppy_sdk.oauth import (
    CLIENT_ASSERTION_TYPE,
    MEDIATED_SIGN_IN_GRANT_TYPE,
    OAuthClient,
    build_incremental_scope_request,
    parse_www_authenticate,
)


def _sample_company(
    *,
    auth_disabled: bool = False,
    par_endpoint: str | None = None,
) -> DiscoveredCompany:
    return DiscoveredCompany(
        base_url="https://shop.example",
        company_id="https://auth.shop.example",
        poppy_document=PoppyDiscoveryDocument(
            protocol_version="1.0",
            organization=PoppyOrganization(name="Shop Example", domain="shop.example"),
            auth={"disabled": auth_disabled},
            extensions={
                "mediated-sign-in": [
                    {
                        "version": "1",
                        "fields": [
                            {"name": "email", "label": "Email", "secret": False},
                            {"name": "password", "label": "Password", "secret": True},
                        ],
                        "scopes": ["orders:read"],
                    }
                ]
            },
        ),
        auth_server=OAuthAuthorizationServerMetadata(
            issuer="https://auth.shop.example",
            token_endpoint="https://auth.shop.example/oauth/token",
            revocation_endpoint="https://auth.shop.example/oauth/revoke",
            authorization_endpoint="https://auth.shop.example/oauth/authorize",
            device_authorization_endpoint="https://auth.shop.example/oauth/device",
            pushed_authorization_request_endpoint=par_endpoint,
            grant_types_supported=[
                "refresh_token",
                "authorization_code",
                "urn:ietf:params:oauth:grant-type:device_code",
                MEDIATED_SIGN_IN_GRANT_TYPE,
            ],
            protected_resources=["https://shop.example"],
            scopes_supported=["orders:read", "orders:write"],
        ),
    )


def test_direct_sign_in_url_and_callback_validation() -> None:
    kp = KeyPair.generate_es256()
    oauth = OAuthClient(client_id="https://agent.example/agent.json", root_keypair=kp)
    company = _sample_company()

    url, pkce = oauth.build_authorization_url(
        company,
        redirect_uri="https://agent.example/cb",
        scopes=["orders:read", "orders:write"],
    )
    qs = parse_qs(urlsplit(url).query)
    assert qs["response_type"] == ["code"]
    assert qs["code_challenge_method"] == ["S256"]
    assert qs["prompt"] == ["consent"]
    assert qs["scope"] == ["orders:read orders:write"]
    assert qs["state"] == [pkce.state]

    # Valid callback
    code = oauth.validate_callback(
        {"code": "auth_code_1", "state": pkce.state, "iss": "https://auth.shop.example"},
        pkce,
    )
    assert code == "auth_code_1"

    # RFC 9207 iss mismatch rejected
    with pytest.raises(OAuthError, match="iss"):
        oauth.validate_callback(
            {"code": "auth_code_1", "state": pkce.state, "iss": "https://evil.example"},
            pkce,
        )

    # State mismatch rejected
    with pytest.raises(OAuthError, match="state"):
        oauth.validate_callback(
            {"code": "auth_code_1", "state": "wrong", "iss": "https://auth.shop.example"},
            pkce,
        )


@pytest.mark.asyncio
async def test_code_exchange_refresh_revoke_and_par() -> None:
    kp = KeyPair.generate_es256()
    dpop_kp = KeyPair.generate_es256()
    company = _sample_company(par_endpoint="https://auth.shop.example/oauth/par")
    captured: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        captured.append({"url": str(request.url), "dpop": request.headers.get("DPoP", ""), **form})

        # Verify client assertion audience is issuer
        assertion = form["client_assertion"]
        decoded = jwt.decode(
            assertion, kp.public_key, algorithms=["ES256"], audience="https://auth.shop.example"
        )
        assert decoded["iss"] == "https://agent.example/agent.json"
        assert form["client_assertion_type"] == CLIENT_ASSERTION_TYPE

        if request.url.path == "/oauth/par":
            return httpx.Response(201, json={"request_uri": "urn:ietf:params:oauth:request_uri:abc", "expires_in": 60})
        if request.url.path == "/oauth/token":
            return httpx.Response(
                200,
                json={
                    "access_token": "at_1",
                    "token_type": "DPoP" if "DPoP" in request.headers else "Bearer",
                    "expires_in": 3600,
                    "refresh_token": "rt_2",
                    "scope": form.get("scope", "orders:read"),
                },
            )
        if request.url.path == "/oauth/revoke":
            return httpx.Response(200)
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        oauth = OAuthClient(
            client_id="https://agent.example/agent.json",
            root_keypair=kp,
            http_client=client,
        )
        par_url, pkce = await oauth.push_authorization_request(
            company,
            redirect_uri="https://agent.example/cb",
            scopes=["orders:read"],
            dpop_keypair=dpop_kp,
        )
        assert "request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3Aabc" in par_url

        tok = await oauth.exchange_code(
            company,
            code="c1",
            redirect_uri="https://agent.example/cb",
            code_verifier=pkce.code_verifier,
            resource="https://mcp.shop.example/mcp",
            dpop_keypair=dpop_kp,
        )
        assert tok.access_token == "at_1"
        assert tok.token_type == "DPoP"
        assert captured[-1]["resource"] == "https://mcp.shop.example/mcp"
        assert captured[-1]["dpop"] != ""

        refreshed = await oauth.refresh_token(
            company,
            refresh_token="rt_2",
            scopes=["orders:read"],
            dpop_keypair=dpop_kp,
        )
        assert refreshed.refresh_token == "rt_2"

        revoked = await oauth.revoke_token(company, token="rt_2")
        assert revoked is True


@pytest.mark.asyncio
async def test_device_sign_in_and_host_validation() -> None:
    kp = KeyPair.generate_es256()
    company = _sample_company()
    poll_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal poll_count
        if request.url.path == "/oauth/device":
            return httpx.Response(
                200,
                json={
                    "device_code": "dev_123",
                    "user_code": "ABCD-EFGH",
                    "verification_uri": "https://auth.shop.example/device",
                    "expires_in": 600,
                    "interval": 0,
                },
            )
        if request.url.path == "/oauth/token":
            poll_count += 1
            if poll_count == 1:
                return httpx.Response(400, json={"error": "authorization_pending"})
            return httpx.Response(
                200,
                json={
                    "access_token": "at_dev",
                    "token_type": "Bearer",
                    "refresh_token": "rt_dev",
                    "scope": "orders:read",
                },
            )
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        oauth = OAuthClient(
            client_id="https://agent.example/agent.json",
            root_keypair=kp,
            http_client=client,
        )
        dev = await oauth.start_device_authorization(company, scopes=["orders:read"])
        assert dev.user_code == "ABCD-EFGH"
        tok = await oauth.poll_device_token(company, device_code=dev.device_code, interval=0)
        assert tok.access_token == "at_dev"
        assert poll_count == 2

    # Phishing verification_uri on foreign host must be rejected
    def evil_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "device_code": "dev_bad",
                "user_code": "BAD",
                "verification_uri": "https://phish.evil.example/device",
                "expires_in": 600,
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(evil_handler)) as client:
        oauth = OAuthClient(
            client_id="https://agent.example/agent.json",
            root_keypair=kp,
            http_client=client,
        )
        with pytest.raises(OAuthError, match="verification_uri"):
            await oauth.start_device_authorization(company, scopes=["orders:read"])


@pytest.mark.asyncio
async def test_mediated_sign_in_two_step_otp_and_auth_disabled() -> None:
    kp = KeyPair.generate_es256()
    company = _sample_company()

    def handler(request: httpx.Request) -> httpx.Response:
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        assert form["grant_type"] == MEDIATED_SIGN_IN_GRANT_TYPE
        if "sign_in_id" not in form:
            assert form["email"] == "user@example.com"
            return httpx.Response(
                400,
                json={
                    "error": "code_required",
                    "sign_in_id": "sgn_99",
                    "sent_to": "SMS ending in 71",
                    "expires_in": 600,
                },
            )
        # Step 2 must NOT resend credentials or scope
        assert "password" not in form
        assert "scope" not in form
        assert form["one_time_code"] == "123456"
        return httpx.Response(
            200,
            json={
                "access_token": "at_med",
                "token_type": "Bearer",
                "refresh_token": "rt_med",
                "scope": "orders:read",
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        oauth = OAuthClient(
            client_id="https://agent.example/agent.json",
            root_keypair=kp,
            http_client=client,
        )
        step1 = await oauth.mediated_sign_in(
            company,
            credentials={"email": "user@example.com", "password": "secret"},
            scopes=["orders:read"],
        )
        assert isinstance(step1, MediatedSignInCodeRequired)
        assert step1.sign_in_id == "sgn_99"

        step2 = await oauth.complete_mediated_sign_in(
            company, sign_in_id=step1.sign_in_id, one_time_code="123456"
        )
        assert isinstance(step2, TokenResponse)
        assert step2.access_token == "at_med"

        # Reserved parameter name rejected
        with pytest.raises(OAuthError, match="reserved"):
            await oauth.mediated_sign_in(
                company, credentials={"grant_type": "x"}, scopes=["orders:read"]
            )

        # auth.disabled rejected
        disabled_company = _sample_company(auth_disabled=True)
        with pytest.raises(OAuthError, match="auth.disabled"):
            oauth.build_authorization_url(
                disabled_company, redirect_uri="https://agent.example/cb", scopes=["orders:read"]
            )


def test_incremental_scopes_and_www_authenticate_parser() -> None:
    merged = build_incremental_scope_request(
        ["orders:read", "addresses"], ["orders:write", "orders:read"]
    )
    assert merged == ["orders:read", "addresses", "orders:write"]

    chal = parse_www_authenticate(
        'Bearer error="insufficient_scope", scope="orders:read orders:write", '
        'resource_metadata="https://mcp.shop.example/.well-known/oauth-protected-resource"'
    )
    assert chal.scheme == "Bearer"
    assert chal.error == "insufficient_scope"
    assert chal.required_scopes == ["orders:read", "orders:write"]
    assert chal.resource_metadata == "https://mcp.shop.example/.well-known/oauth-protected-resource"
