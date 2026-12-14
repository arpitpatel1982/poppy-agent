"""Unit tests for Manzanita Supply Poppy v1.0 Mock Company Server."""

from __future__ import annotations

import json
import secrets
import time
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI

from poppy_mock_company import MockCompanyState, create_mock_company_app
from poppy_mock_company.session import (
    compute_ath,
    compute_jwk_thumbprint,
    parse_poppy_approval,
    parse_poppy_extensions,
)


def _generate_ec_keypair() -> tuple[ec.EllipticCurvePrivateKey, dict[str, Any]]:
    priv = ec.generate_private_key(ec.SECP256R1())
    pub_jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(priv.public_key()))
    pub_jwk["kid"] = compute_jwk_thumbprint(pub_jwk)
    return priv, pub_jwk


def _make_session_jwt(
    *,
    op_priv: ec.EllipticCurvePrivateKey,
    op_jwk: dict[str, Any],
    dlg_priv: ec.EllipticCurvePrivateKey,
    dlg_jwk: dict[str, Any],
    client_id: str,
    aud: str,
    sid: str,
    sub: str,
    htm: str,
    htu: str,
    access_token: str | None = None,
    dlg_exp_offset: int = 3600,
    iat_offset: int = 0,
) -> str:
    now = int(time.time())
    dlg_claims = {
        "iss": client_id,
        "cnf": {"jwk": {k: v for k, v in dlg_jwk.items() if k != "kid"}},
        "iat": now,
        "exp": now + dlg_exp_offset,
        "jti": secrets.token_urlsafe(12),
    }
    dlg_jwt = jwt.encode(
        dlg_claims,
        op_priv,
        algorithm="ES256",
        headers={"typ": "poppy-delegation+jwt", "kid": op_jwk["kid"]},
    )
    session_claims: dict[str, Any] = {
        "iss": client_id,
        "aud": aud,
        "sid": sid,
        "sub": sub,
        "htm": htm.upper(),
        "htu": htu,
        "iat": now + iat_offset,
        "jti": secrets.token_urlsafe(12),
    }
    if access_token is not None:
        session_claims["ath"] = compute_ath(access_token)

    return jwt.encode(
        session_claims,
        dlg_priv,
        algorithm="ES256",
        headers={
            "typ": "poppy-session+jwt",
            "kid": dlg_jwk["kid"],
            "poppy_dlg": dlg_jwt,
        },
    )


def test_parse_poppy_extensions() -> None:
    assert parse_poppy_extensions('"operations";v="3", "disclosures";v="1"') == {
        "operations": "3",
        "disclosures": "1",
    }
    assert parse_poppy_extensions(None) == {}
    assert parse_poppy_extensions("malformed header") == {}


def test_parse_poppy_approval() -> None:
    parsed = parse_poppy_approval(
        'operation_id="exc_1", revision="1791487200-abc", approver="user", '
        'approved_at=1791487260, input_type="tap", reference="apr_01"'
    )
    assert parsed == {
        "operation_id": "exc_1",
        "revision": "1791487200-abc",
        "approver": "user",
        "approved_at": 1791487260,
        "input_type": "tap",
        "reference": "apr_01",
    }
    assert parse_poppy_approval("not valid") is None


@pytest.mark.asyncio
async def test_dynamic_urls_standalone() -> None:
    app = create_mock_company_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="https://manzanita.example") as client:
        poppy = (await client.get("/.well-known/poppy.json")).json()
        assert poppy["protocol_version"] == "1.0"
        assert poppy["organization"]["name"] == "Manzanita Supply"
        assert poppy["organization"]["domain"] == "manzanita.example"
        assert poppy["auth"]["issuer"] == "https://manzanita.example"
        assert poppy["apis"][0]["url"] == "https://manzanita.example/openapi.json"
        assert poppy["apis"][1]["url"] == "https://manzanita.example/mcp"
        assert poppy["agent"]["protocols"][0]["endpoint"] == "https://manzanita.example/poppy/conversations"

        prm = (await client.get("/.well-known/oauth-protected-resource")).json()
        assert prm["resource"] == "https://manzanita.example"
        assert prm["authorization_servers"] == ["https://manzanita.example"]

        asm = (await client.get("/.well-known/oauth-authorization-server")).json()
        assert asm["issuer"] == "https://manzanita.example"
        assert asm["authorization_endpoint"] == "https://manzanita.example/oauth/authorize"
        assert asm["token_endpoint"] == "https://manzanita.example/oauth/token"


@pytest.mark.asyncio
async def test_dynamic_urls_when_mounted_at_prefix() -> None:
    parent = FastAPI()
    mock_app = create_mock_company_app(mount_prefix="/mock-company")
    parent.mount("/mock-company", mock_app)

    transport = httpx.ASGITransport(app=parent)
    async with httpx.AsyncClient(transport=transport, base_url="http://localhost:8000") as client:
        poppy = (await client.get("/mock-company/.well-known/poppy.json")).json()
        assert poppy["organization"]["domain"] == "localhost:8000"
        assert poppy["auth"]["issuer"] == "http://localhost:8000/mock-company"
        assert poppy["apis"][0]["url"] == "http://localhost:8000/mock-company/openapi.json"
        assert poppy["apis"][1]["url"] == "http://localhost:8000/mock-company/mcp"
        assert "/mock-company/mock-company" not in json.dumps(poppy)

        asm = (await client.get("/mock-company/.well-known/oauth-authorization-server")).json()
        assert asm["issuer"] == "http://localhost:8000/mock-company"
        assert asm["token_endpoint"] == "http://localhost:8000/mock-company/oauth/token"

        openapi = (await client.get("/mock-company/openapi.json")).json()
        assert openapi["servers"][0]["url"] == "http://localhost:8000/mock-company"

        # Verify consent form action also respects mount prefix with no doubling
        auth_page = await client.get(
            "/mock-company/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": "https://agent.example/agent.json",
                "redirect_uri": "https://agent.example/callback",
                "scope": "orders:read",
                "state": "xyz",
            },
        )
        assert auth_page.status_code == 200
        assert 'action="http://localhost:8000/mock-company/oauth/authorize"' in auth_page.text


@pytest.mark.asyncio
async def test_session_jwt_validation_and_error_cases() -> None:
    state = MockCompanyState()
    op_priv, op_jwk = _generate_ec_keypair()
    dlg_priv, dlg_jwk = _generate_ec_keypair()
    client_id = "https://agent.example/agent.json"
    state.trusted_jwks[client_id] = {"keys": [op_jwk]}

    app = create_mock_company_app(state=state)
    transport = httpx.ASGITransport(app=app)
    base = "https://manzanita.example"

    async with httpx.AsyncClient(transport=transport, base_url=base) as client:
        # 1. Missing Poppy-Version -> 400 version_unsupported
        tok = _make_session_jwt(
            op_priv=op_priv,
            op_jwk=op_jwk,
            dlg_priv=dlg_priv,
            dlg_jwk=dlg_jwk,
            client_id=client_id,
            aud=base,
            sid="sid_1",
            sub="usr_1",
            htm="GET",
            htu=f"{base}/api/products",
        )
        r = await client.get("/api/products", headers={"Poppy-Session": tok})
        assert r.status_code == 400
        assert r.json()["error"] == "version_unsupported"

        # 2. Valid Session JWT + Poppy-Version: 1.0 -> 200
        r = await client.get(
            "/api/products",
            headers={"Poppy-Session": tok, "Poppy-Version": "1.0"},
        )
        assert r.status_code == 200
        assert r.json()["total"] >= 5

        # 3. Wrong htm -> 400 invalid_session
        bad_htm = _make_session_jwt(
            op_priv=op_priv,
            op_jwk=op_jwk,
            dlg_priv=dlg_priv,
            dlg_jwk=dlg_jwk,
            client_id=client_id,
            aud=base,
            sid="sid_1",
            sub="usr_1",
            htm="POST",
            htu=f"{base}/api/products",
        )
        r = await client.get(
            "/api/products",
            headers={"Poppy-Session": bad_htm, "Poppy-Version": "1.0"},
        )
        assert r.status_code == 400
        assert r.json()["error"] == "invalid_session"

        # 4. Delegation > 24h -> 400 invalid_session
        long_dlg = _make_session_jwt(
            op_priv=op_priv,
            op_jwk=op_jwk,
            dlg_priv=dlg_priv,
            dlg_jwk=dlg_jwk,
            client_id=client_id,
            aud=base,
            sid="sid_1",
            sub="usr_1",
            htm="GET",
            htu=f"{base}/api/products",
            dlg_exp_offset=90000,
        )
        r = await client.get(
            "/api/products",
            headers={"Poppy-Session": long_dlg, "Poppy-Version": "1.0"},
        )
        assert r.status_code == 400
        assert r.json()["error"] == "invalid_session"

        # 5. Ended session -> 400 session_ended
        state.sessions[(client_id, "sid_1", "usr_1")].ended = True
        r = await client.get(
            "/api/products",
            headers={"Poppy-Session": tok, "Poppy-Version": "1.0"},
        )
        assert r.status_code == 400
        assert r.json()["error"] == "session_ended"


@pytest.mark.asyncio
async def test_tasks_and_feedback_endpoints() -> None:
    app = create_mock_company_app()
    op_priv, op_jwk = _generate_ec_keypair()
    dlg_priv, dlg_jwk = _generate_ec_keypair()
    base = "https://manzanita.example"
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url=base) as client:
        tasks_resp = await client.get("/poppy/tasks")
        assert tasks_resp.status_code == 200
        data = tasks_resp.json()
        assert data["excluded_tasks"][0]["task"] == "Close an account"
        assert data["feedback"]["endpoint"] == f"{base}/poppy/feedback"

        tok = _make_session_jwt(
            op_priv=op_priv,
            op_jwk=op_jwk,
            dlg_priv=dlg_priv,
            dlg_jwk=dlg_jwk,
            client_id="https://agent.example/agent.json",
            aud=base,
            sid="sid_fb",
            sub="usr_fb",
            htm="POST",
            htu=f"{base}/poppy/feedback",
        )
        fb = await client.post(
            "/poppy/feedback",
            headers={"Poppy-Session": tok, "Poppy-Version": "1.0"},
            json={
                "task": "Pay with a gift card",
                "description": "Gift card payment is not exposed through the checkout API.",
            },
        )
        assert fb.status_code == 202
