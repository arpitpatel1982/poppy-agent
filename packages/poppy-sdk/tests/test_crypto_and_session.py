"""Unit tests for poppy_sdk.crypto and poppy_sdk.session."""

from __future__ import annotations

import time
from pathlib import Path

import httpx
import jwt
import pytest

from poppy_sdk.crypto import (
    KeyPair,
    compute_ath,
    create_client_assertion,
    create_delegation_jwt,
    create_dpop_proof,
    derive_pairwise_agent_id,
    derive_pairwise_user_id,
    export_jwks,
    jwk_thumbprint,
    normalize_htu,
    verify_delegation_jwt,
)
from poppy_sdk.models import SessionError
from poppy_sdk.session import (
    SessionManager,
    verify_session_header,
    verify_session_header_remote,
)


def test_keypair_generation_persistence_and_jwks(tmp_path: Path) -> None:
    ec_kp = KeyPair.generate_es256()
    ed_kp = KeyPair.generate_eddsa()

    assert ec_kp.alg == "ES256"
    assert ed_kp.alg == "EdDSA"
    assert len(ec_kp.thumbprint) >= 40
    assert len(ed_kp.thumbprint) >= 40

    # Public JWKs must not contain private members
    ec_jwk = ec_kp.public_jwk(include_kid=True, include_use_and_alg=True)
    assert "d" not in ec_jwk
    assert ec_jwk["kty"] == "EC"
    assert ec_jwk["crv"] == "P-256"
    assert jwk_thumbprint(ec_jwk) == ec_kp.thumbprint

    # Save & reload PEM
    pem_path = tmp_path / "agent.pem"
    ec_kp.save(pem_path)
    reloaded = KeyPair.load(pem_path)
    assert reloaded.thumbprint == ec_kp.thumbprint

    # load_or_generate returns existing key
    reloaded2 = KeyPair.load_or_generate(pem_path)
    assert reloaded2.thumbprint == ec_kp.thumbprint

    # JWKS export
    jwks = export_jwks([ec_kp, ed_kp])
    assert len(jwks["keys"]) == 2
    assert {k["kid"] for k in jwks["keys"]} == {ec_kp.kid, ed_kp.kid}


def test_pairwise_user_and_agent_ids_are_deterministic_and_unlinkable() -> None:
    secret = b"0" * 32
    u_a1 = derive_pairwise_user_id(secret, "internal-u-42", "https://auth.alpha.example")
    u_a2 = derive_pairwise_user_id(secret, "internal-u-42", "https://auth.alpha.example")
    u_b = derive_pairwise_user_id(secret, "internal-u-42", "https://auth.beta.example")

    assert u_a1 == u_a2
    assert u_a1 != u_b
    assert u_a1.startswith("usr_")
    assert "internal-u-42" not in u_a1

    a1 = derive_pairwise_agent_id(secret, "shopping-agent", "https://auth.alpha.example")
    a2 = derive_pairwise_agent_id(secret, "shopping-agent", "https://auth.beta.example")
    assert a1.startswith("agt_")
    assert a1 != a2


def test_client_assertion_and_dpop_proof() -> None:
    kp = KeyPair.generate_es256()
    assertion = create_client_assertion(
        "https://agent.example/agent.json",
        "https://auth.company.example",
        kp,
        lifetime_seconds=120,
    )
    decoded = jwt.decode(
        assertion,
        kp.public_key,
        algorithms=["ES256"],
        audience="https://auth.company.example",
    )
    assert decoded["iss"] == "https://agent.example/agent.json"
    assert decoded["sub"] == "https://agent.example/agent.json"
    assert decoded["aud"] == "https://auth.company.example"
    assert decoded["exp"] - decoded["iat"] == 120
    assert "jti" in decoded

    with pytest.raises(ValueError):
        create_client_assertion(
            "https://agent.example/agent.json",
            "https://auth.company.example",
            kp,
            lifetime_seconds=301,
        )

    dpop = create_dpop_proof(
        "post",
        "https://api.company.example/orders?limit=10#top",
        kp,
        access_token="tok_secret_123",
        nonce="srv_nonce_1",
    )
    hdr = jwt.get_unverified_header(dpop)
    assert hdr["typ"] == "dpop+jwt"
    assert "d" not in hdr["jwk"]
    claims = jwt.decode(dpop, kp.public_key, algorithms=["ES256"], options={"verify_aud": False})
    assert claims["htm"] == "POST"
    assert claims["htu"] == "https://api.company.example/orders"
    assert claims["ath"] == compute_ath("tok_secret_123")
    assert claims["nonce"] == "srv_nonce_1"


def test_delegation_creation_and_verification() -> None:
    root_kp = KeyPair.generate_es256()
    delegated_kp = KeyPair.generate_es256()
    jwks = export_jwks([root_kp])

    dlg = create_delegation_jwt(
        "https://agent.example/agent.json",
        root_kp,
        delegated_kp,
        lifetime_seconds=3600,
    )
    claims, jwk = verify_delegation_jwt(
        dlg, jwks, expected_iss="https://agent.example/agent.json"
    )
    assert claims.iss == "https://agent.example/agent.json"
    assert jwk_thumbprint(jwk) == delegated_kp.thumbprint

    # Reject lifetime > 24h
    with pytest.raises(ValueError):
        create_delegation_jwt(
            "https://agent.example/agent.json",
            root_kp,
            delegated_kp,
            lifetime_seconds=86401,
        )

    # Reject expired delegation
    past = int(time.time()) - 7200
    expired_dlg = create_delegation_jwt(
        "https://agent.example/agent.json",
        root_kp,
        delegated_kp,
        lifetime_seconds=3600,
        now=past,
    )
    with pytest.raises(SessionError):
        verify_delegation_jwt(expired_dlg, jwks)


def test_session_signing_verification_and_lifecycle() -> None:
    root_kp = KeyPair.generate_es256()
    jwks = export_jwks([root_kp])
    manager = SessionManager(
        client_id="https://agent.example/agent.json",
        root_keypair=root_kp,
        master_secret=b"s" * 32,
    )

    session = manager.start_session(
        user_handle="u1",
        company_id="https://auth.company.example",
        agent_handle="shop-agent",
        negotiated_extensions={"operations": "3", "disclosures": "1"},
    )
    assert not session.is_signed_in

    # Signed-out header verification
    url = "https://api.company.example/api/products?q=jacket"
    headers = session.build_headers("GET", url)
    assert headers["Poppy-Version"] == "1.0"
    assert '"operations";v="3"' in headers["Poppy-Extensions"]
    assert "Authorization" not in headers

    seen_jtis: set[str] = set()
    verified = verify_session_header(
        headers["Poppy-Session"],
        jwks=jwks,
        expected_aud="https://auth.company.example",
        expected_method="GET",
        expected_url=url,
        seen_jtis=seen_jtis,
    )
    assert verified.claims.sid == session.sid
    assert verified.claims.sub == session.sub
    assert verified.claims.agent_id == session.agent_id
    assert verified.claims.ath is None
    assert verified.claims.htu == normalize_htu(url)

    # Replay detection
    with pytest.raises(SessionError):
        verify_session_header(
            headers["Poppy-Session"],
            jwks=jwks,
            expected_aud="https://auth.company.example",
            expected_method="GET",
            expected_url=url,
            seen_jtis=seen_jtis,
        )

    # Wrong aud / method / url rejected
    fresh_hdr = session.sign_session_header("POST", "https://api.company.example/orders")
    with pytest.raises(SessionError):
        verify_session_header(
            fresh_hdr,
            jwks=jwks,
            expected_aud="https://auth.other.example",
            expected_method="POST",
            expected_url="https://api.company.example/orders",
        )
    with pytest.raises(SessionError):
        verify_session_header(
            fresh_hdr,
            jwks=jwks,
            expected_aud="https://auth.company.example",
            expected_method="GET",
            expected_url="https://api.company.example/orders",
        )

    # Signed-in with DPoP-bound token
    dpop_kp = KeyPair.generate_es256()
    manager.sign_in_session(
        session.sid,
        "at_live_123",
        token_type="DPoP",
        refresh_token="rt_live_456",
        scopes=["orders:read"],
        dpop_keypair=dpop_kp,
    )
    assert session.is_signed_in
    signed_headers = session.build_headers("GET", "https://api.company.example/orders")
    assert signed_headers["Authorization"] == "DPoP at_live_123"
    assert "DPoP" in signed_headers

    verified_in = verify_session_header(
        signed_headers["Poppy-Session"],
        jwks=jwks,
        expected_aud="https://auth.company.example",
        expected_method="GET",
        expected_url="https://api.company.example/orders",
        access_token="at_live_123",
    )
    assert verified_in.claims.ath == compute_ath("at_live_123")

    # Wrong access token rejected
    with pytest.raises(SessionError):
        verify_session_header(
            signed_headers["Poppy-Session"],
            jwks=jwks,
            expected_aud="https://auth.company.example",
            expected_method="GET",
            expected_url="https://api.company.example/orders",
            access_token="at_wrong",
        )

    # Sign out & end lifecycle
    manager.sign_out_session(session.sid)
    assert not session.is_signed_in
    manager.end_session(session.sid)
    with pytest.raises(SessionError):
        session.sign_session_header("GET", "https://api.company.example/orders")


def test_anonymous_session_forbids_access_token() -> None:
    root_kp = KeyPair.generate_es256()
    manager = SessionManager(
        client_id="https://agent.example/agent.json",
        root_keypair=root_kp,
        master_secret=b"k" * 32,
    )
    anon = manager.start_session(
        user_handle="u1",
        company_id="https://auth.company.example",
        anonymous=True,
    )
    assert anon.sub.startswith("anon_")
    with pytest.raises(SessionError):
        anon.sign_in("tok_123")


@pytest.mark.asyncio
async def test_verify_session_header_remote() -> None:
    root_kp = KeyPair.generate_es256()
    client_id = "https://agent.example/.well-known/oauth-client.json"
    jwks_uri = "https://agent.example/.well-known/jwks.json"
    jwks = export_jwks([root_kp])

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == client_id:
            return httpx.Response(
                200,
                json={
                    "client_id": client_id,
                    "client_name": "Test Agent",
                    "jwks_uri": jwks_uri,
                    "redirect_uris": ["https://agent.example/cb"],
                    "token_endpoint_auth_method": "private_key_jwt",
                },
            )
        if str(request.url) == jwks_uri:
            return httpx.Response(200, json=jwks)
        return httpx.Response(404)

    manager = SessionManager(
        client_id=client_id, root_keypair=root_kp, master_secret=b"x" * 32
    )
    session = manager.start_session(
        user_handle="u1", company_id="https://auth.company.example"
    )
    hdr = session.sign_session_header("GET", "https://api.company.example/items")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        verified = await verify_session_header_remote(
            hdr,
            expected_aud="https://auth.company.example",
            expected_method="GET",
            expected_url="https://api.company.example/items",
            http_client=client,
        )
        assert verified.claims.iss == client_id
        assert verified.claims.sid == session.sid
