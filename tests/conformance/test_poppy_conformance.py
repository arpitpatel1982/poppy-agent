"""End-to-end Poppy v1.0 Conformance Test Suite against Manzanita Supply."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from poppy_mock_company import MockCompanyState, create_mock_company_app
from poppy_mock_company.session import compute_ath, compute_jwk_thumbprint

BASE_URL = "https://manzanita.example"
CLIENT_ID = "https://agent.example/agent.json"
REDIRECT_URI = "https://agent.example/oauth/callback"


class ConformanceAgentHarness:
    """Spec-compliant Poppy v1.0 Personal Agent harness for conformance testing."""

    def __init__(self, state: MockCompanyState) -> None:
        self.op_priv = ec.generate_private_key(ec.SECP256R1())
        self.op_jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(self.op_priv.public_key()))
        self.op_jwk["kid"] = compute_jwk_thumbprint(self.op_jwk)
        state.trusted_jwks[CLIENT_ID] = {"keys": [self.op_jwk]}

        self.dlg_priv = ec.generate_private_key(ec.SECP256R1())
        self.dlg_jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(self.dlg_priv.public_key()))
        self.dlg_jwk["kid"] = compute_jwk_thumbprint(self.dlg_jwk)

        now = int(time.time())
        self.delegation = jwt.encode(
            {
                "iss": CLIENT_ID,
                "cnf": {"jwk": {k: v for k, v in self.dlg_jwk.items() if k != "kid"}},
                "iat": now,
                "exp": now + 3600,
                "jti": secrets.token_urlsafe(12),
            },
            self.op_priv,
            algorithm="ES256",
            headers={"typ": "poppy-delegation+jwt", "kid": self.op_jwk["kid"]},
        )
        self.sid = f"sid_{secrets.token_urlsafe(12)}"
        self.sub = f"usr_{secrets.token_urlsafe(8)}"

    def client_assertion(self, issuer: str = BASE_URL) -> str:
        now = int(time.time())
        return jwt.encode(
            {
                "iss": CLIENT_ID,
                "sub": CLIENT_ID,
                "aud": issuer,
                "iat": now,
                "exp": now + 180,
                "jti": secrets.token_urlsafe(12),
            },
            self.op_priv,
            algorithm="ES256",
            headers={"kid": self.op_jwk["kid"]},
        )

    def poppy_headers(
        self,
        method: str,
        path: str,
        *,
        access_token: str | None = None,
        extensions: str | None = '"operations";v="3", "disclosures";v="1", "ucp";v="1"',
        extra: dict[str, str] | None = None,
    ) -> dict[str, str]:
        htu = f"{BASE_URL}{path.split('?')[0]}"
        claims: dict[str, Any] = {
            "iss": CLIENT_ID,
            "aud": BASE_URL,
            "sid": self.sid,
            "sub": self.sub,
            "htm": method.upper(),
            "htu": htu,
            "iat": int(time.time()),
            "jti": secrets.token_urlsafe(12),
        }
        if access_token is not None:
            claims["ath"] = compute_ath(access_token)

        session_jwt = jwt.encode(
            claims,
            self.dlg_priv,
            algorithm="ES256",
            headers={
                "typ": "poppy-session+jwt",
                "kid": self.dlg_jwk["kid"],
                "poppy_dlg": self.delegation,
            },
        )
        headers: dict[str, str] = {
            "Poppy-Session": session_jwt,
            "Poppy-Version": "1.0",
        }
        if extensions:
            headers["Poppy-Extensions"] = extensions
        if access_token is not None:
            headers["Authorization"] = f"Bearer {access_token}"
        if extra:
            headers.update(extra)
        return headers


def _pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")
    return verifier, challenge


async def _direct_sign_in(
    client: httpx.AsyncClient,
    agent: ConformanceAgentHarness,
    scopes: str = "orders:read orders:write poppy:browser-sign-in",
) -> dict[str, Any]:
    verifier, challenge = _pkce_pair()
    state_val = secrets.token_urlsafe(10)

    # 1. GET /oauth/authorize consent page
    get_resp = await client.get(
        "/oauth/authorize",
        params={
            "response_type": "code",
            "client_id": CLIENT_ID,
            "redirect_uri": REDIRECT_URI,
            "scope": scopes,
            "state": state_val,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "prompt": "consent",
        },
    )
    assert get_resp.status_code == 200
    assert "Manzanita Supply" in get_resp.text
    for sc in scopes.split():
        assert sc in get_resp.text

    # 2. POST /oauth/authorize approving scopes
    post_resp = await client.post(
        "/oauth/authorize",
        data={
            "response_type": "code",
            "client_id": CLIENT_ID,
            "redirect_uri": REDIRECT_URI,
            "scope": scopes,
            "state": state_val,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "email": "demo@manzanita.example",
            "password": "poppy-demo",
            "decision": "approve",
            "approved_scopes": scopes.split(),
        },
        follow_redirects=False,
    )
    assert post_resp.status_code == 302
    loc = urlparse(post_resp.headers["location"])
    qs = parse_qs(loc.query)
    assert qs["state"] == [state_val]
    assert qs["iss"] == [BASE_URL]  # RFC 9207
    code = qs["code"][0]

    # 3. Exchange code for tokens with PKCE + private_key_jwt
    tok_resp = await client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": verifier,
            "client_id": CLIENT_ID,
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": agent.client_assertion(),
        },
    )
    assert tok_resp.status_code == 200
    return tok_resp.json()


# ======================================================================
# 1. Discovery Conformance (Poppy v1.0 Section 3)
# ======================================================================
@pytest.mark.asyncio
async def test_conformance_discovery_and_oauth_metadata() -> None:
    app = create_mock_company_app()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE_URL) as client:
        poppy = (await client.get("/.well-known/poppy.json")).json()
        prm = (await client.get("/.well-known/oauth-protected-resource")).json()
        asm = (await client.get("/.well-known/oauth-authorization-server")).json()

        assert poppy["protocol_version"] == "1.0"
        assert poppy["organization"]["domain"] == "manzanita.example"
        assert prm["resource"] == BASE_URL
        assert BASE_URL in prm["authorization_servers"]
        assert asm["issuer"] == BASE_URL
        assert BASE_URL in asm["protected_resources"]
        assert f"{BASE_URL}/mcp" in asm["protected_resources"]

        for required_grant in (
            "authorization_code",
            "refresh_token",
            "urn:ietf:params:oauth:grant-type:device_code",
            "https://personalagentprotocol.org/grant/mediated-sign-in",
        ):
            assert required_grant in asm["grant_types_supported"]

        for ext_name in ("operations", "disclosures", "ucp", "mediated-sign-in"):
            assert ext_name in poppy["extensions"]


# ======================================================================
# 2. OAuth 2.0 Flows Conformance (Direct, Deny, PKCE, Refresh, Device, Revoke, Mediated)
# ======================================================================
@pytest.mark.asyncio
async def test_conformance_oauth_direct_pkce_refresh_and_revoke() -> None:
    state = MockCompanyState()
    app = create_mock_company_app(state=state)
    agent = ConformanceAgentHarness(state)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE_URL) as client:
        # Direct Sign-In Approve
        tokens = await _direct_sign_in(client, agent)
        assert tokens["token_type"] == "Bearer"
        assert "orders:read" in tokens["scope"]
        assert tokens["refresh_token"]

        # Refresh token with scope downscoping & RFC 8707 resource for MCP
        ref = await client.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": tokens["refresh_token"],
                "scope": "orders:read",
                "resource": f"{BASE_URL}/mcp",
                "client_id": CLIENT_ID,
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": agent.client_assertion(),
            },
        )
        assert ref.status_code == 200
        ref_data = ref.json()
        assert ref_data["scope"] == "orders:read"
        assert ref_data["refresh_token"] != tokens["refresh_token"]

        # Old rotated refresh token must be rejected
        old_ref = await client.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": tokens["refresh_token"],
                "client_id": CLIENT_ID,
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": agent.client_assertion(),
            },
        )
        assert old_ref.status_code == 400
        assert old_ref.json()["error"] == "invalid_grant"

        # Revoke new refresh token (RFC 7009)
        rev = await client.post(
            "/oauth/revoke",
            data={
                "token": ref_data["refresh_token"],
                "token_type_hint": "refresh_token",
                "client_id": CLIENT_ID,
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": agent.client_assertion(),
            },
        )
        assert rev.status_code == 200

        # Access token issued under revoked refresh token is now invalid
        orders_resp = await client.get(
            "/api/orders",
            headers=agent.poppy_headers("GET", "/api/orders", access_token=ref_data["access_token"]),
        )
        assert orders_resp.status_code == 401

        # Direct Sign-In Deny returns error=access_denied with RFC 9207 iss
        deny = await client.post(
            "/oauth/authorize",
            data={
                "response_type": "code",
                "client_id": CLIENT_ID,
                "redirect_uri": REDIRECT_URI,
                "scope": "orders:read",
                "state": "deny_state",
                "decision": "deny",
            },
            follow_redirects=False,
        )
        assert deny.status_code == 302
        qs = parse_qs(urlparse(deny.headers["location"]).query)
        assert qs["error"] == ["access_denied"]
        assert qs["iss"] == [BASE_URL]
        assert qs["state"] == ["deny_state"]


@pytest.mark.asyncio
async def test_conformance_oauth_device_and_mediated_sign_in() -> None:
    state = MockCompanyState()
    app = create_mock_company_app(state=state)
    agent = ConformanceAgentHarness(state)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE_URL) as client:
        # Device Sign-In (RFC 8628)
        da = await client.post(
            "/oauth/device_authorization",
            data={
                "scope": "orders:read orders:write",
                "client_id": CLIENT_ID,
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": agent.client_assertion(),
            },
        )
        assert da.status_code == 200
        da_data = da.json()
        assert da_data["device_code"] and da_data["user_code"]

        # Poll before user approves -> authorization_pending
        poll1 = await client.post(
            "/oauth/token",
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                "device_code": da_data["device_code"],
                "client_id": CLIENT_ID,
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": agent.client_assertion(),
            },
        )
        assert poll1.status_code == 400
        assert poll1.json()["error"] == "authorization_pending"

        # User approves device code
        approve = await client.post(
            "/oauth/device",
            data={"user_code": da_data["user_code"], "decision": "approve"},
        )
        assert approve.status_code == 200

        # Poll after approval -> tokens
        poll2 = await client.post(
            "/oauth/token",
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                "device_code": da_data["device_code"],
                "client_id": CLIENT_ID,
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": agent.client_assertion(),
            },
        )
        assert poll2.status_code == 200
        assert poll2.json()["access_token"]

        # Mediated Sign-In via token endpoint grant
        med = await client.post(
            "/oauth/token",
            data={
                "grant_type": "https://personalagentprotocol.org/grant/mediated-sign-in",
                "scope": "orders:read orders:write",
                "email": "demo@manzanita.example",
                "password": "poppy-demo",
                "client_id": CLIENT_ID,
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": agent.client_assertion(),
            },
        )
        assert med.status_code == 200
        assert med.json()["access_token"]

        # Mediated Sign-In via direct /oauth/mediated-sign-in with 2-step OTP
        mfa1 = await client.post(
            "/oauth/mediated-sign-in",
            json={
                "scope": "orders:read",
                "email": "mfa@manzanita.example",
                "password": "poppy-mfa",
                "client_id": CLIENT_ID,
            },
        )
        assert mfa1.status_code == 400
        assert mfa1.json()["error"] == "code_required"
        sign_in_id = mfa1.json()["sign_in_id"]

        mfa2 = await client.post(
            "/oauth/mediated-sign-in",
            json={
                "sign_in_id": sign_in_id,
                "one_time_code": "123456",
                "client_id": CLIENT_ID,
            },
        )
        assert mfa2.status_code == 200
        assert mfa2.json()["access_token"]


# ======================================================================
# 3. Interface 1 — OpenAPI REST API + Operations v3 Conformance
# ======================================================================
@pytest.mark.asyncio
async def test_conformance_interface1_openapi_and_operations() -> None:
    state = MockCompanyState()
    app = create_mock_company_app(state=state)
    agent = ConformanceAgentHarness(state)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE_URL) as client:
        # Anonymous catalog
        prods = await client.get(
            "/api/products",
            params={"q": "stormline"},
            headers=agent.poppy_headers("GET", "/api/products"),
        )
        assert prods.status_code == 200
        assert len(prods.json()["products"]) == 2

        # Orders without token -> 401 WWW-Authenticate challenge
        unauth = await client.get(
            "/api/orders",
            headers=agent.poppy_headers("GET", "/api/orders"),
        )
        assert unauth.status_code == 401
        assert "orders:read" in unauth.headers["www-authenticate"]

        # Sign in with orders:read only -> /api/orders works, /return returns 403 insufficient_scope
        ro_tokens = await _direct_sign_in(client, agent, scopes="orders:read")
        orders = await client.get(
            "/api/orders",
            headers=agent.poppy_headers("GET", "/api/orders", access_token=ro_tokens["access_token"]),
        )
        assert orders.status_code == 200
        assert any(o["order_id"] == "ord_7Hk2" for o in orders.json()["orders"])

        no_write = await client.post(
            "/api/orders/ord_7Hk2/return",
            headers=agent.poppy_headers(
                "POST", "/api/orders/ord_7Hk2/return", access_token=ro_tokens["access_token"]
            ),
            json={"item_id": "itm_4Qa", "replacement_sku": "stormline-insulated-m"},
        )
        assert no_write.status_code == 403
        assert "insufficient_scope" in no_write.headers["www-authenticate"]

        # Sign in with orders:write
        rw_tokens = await _direct_sign_in(client, agent, scopes="orders:read orders:write")
        tok = rw_tokens["access_token"]

        # Without operations extension declared -> 403 extension_required
        no_ext = await client.post(
            "/api/orders/ord_7Hk2/return",
            headers=agent.poppy_headers(
                "POST", "/api/orders/ord_7Hk2/return", access_token=tok, extensions=None
            ),
            json={"item_id": "itm_4Qa", "replacement_sku": "stormline-insulated-m"},
        )
        assert no_ext.status_code == 403
        assert no_ext.json() == {"error": "extension_required", "extension": "operations"}

        # First call with operations v3 -> 403 approval_required with exact terms & revision
        req1 = await client.post(
            "/api/orders/ord_7Hk2/return",
            headers=agent.poppy_headers("POST", "/api/orders/ord_7Hk2/return", access_token=tok),
            json={"item_id": "itm_4Qa", "replacement_sku": "stormline-insulated-m"},
        )
        assert req1.status_code == 403
        body1 = req1.json()
        assert body1["error"] == "approval_required"
        op = body1["operation"]
        assert op["terms"]["price_difference"]["amount"] == "70.00"

        # Agent-only approval for $70 exchange -> declined per Company policy
        agent_approval = (
            f'operation_id="{op["operation_id"]}", revision="{op["revision"]}", '
            f'approver="agent", approved_at={int(time.time())}'
        )
        dec = await client.post(
            "/api/orders/ord_7Hk2/return",
            headers=agent.poppy_headers(
                "POST",
                "/api/orders/ord_7Hk2/return",
                access_token=tok,
                extra={"Poppy-Approval": agent_approval},
            ),
            json={"item_id": "itm_4Qa", "replacement_sku": "stormline-insulated-m"},
        )
        assert dec.status_code == 403
        assert dec.json()["error"] == "approval_declined"

        # User approval -> 200 completed
        user_approval = (
            f'operation_id="{op["operation_id"]}", revision="{op["revision"]}", '
            f'approver="user", approved_at={int(time.time())}, input_type="tap", reference="apr_test_1"'
        )
        ok1 = await client.post(
            "/api/orders/ord_7Hk2/return",
            headers=agent.poppy_headers(
                "POST",
                "/api/orders/ord_7Hk2/return",
                access_token=tok,
                extra={"Poppy-Approval": user_approval},
            ),
            json={"item_id": "itm_4Qa", "replacement_sku": "stormline-insulated-m"},
        )
        assert ok1.status_code == 200
        receipt1 = ok1.json()
        assert receipt1["status"] == "completed"

        # Retry with same approval -> at-most-once returns same return_id
        ok2 = await client.post(
            "/api/orders/ord_7Hk2/return",
            headers=agent.poppy_headers(
                "POST",
                "/api/orders/ord_7Hk2/return",
                access_token=tok,
                extra={"Poppy-Approval": user_approval},
            ),
            json={"item_id": "itm_4Qa", "replacement_sku": "stormline-insulated-m"},
        )
        assert ok2.status_code == 200
        assert ok2.json()["return_id"] == receipt1["return_id"]


# ======================================================================
# 4. Interface 2 — MCP Server Conformance
# ======================================================================
@pytest.mark.asyncio
async def test_conformance_interface2_mcp_server() -> None:
    state = MockCompanyState()
    app = create_mock_company_app(state=state)
    agent = ConformanceAgentHarness(state)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE_URL) as client:
        # initialize
        init = await client.post(
            "/mcp",
            headers=agent.poppy_headers("POST", "/mcp"),
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        )
        assert init.status_code == 200
        assert init.json()["result"]["protocolVersion"] == "2025-06-18"

        # tools/list
        tools = await client.post(
            "/mcp",
            headers=agent.poppy_headers("POST", "/mcp"),
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        )
        tool_names = [t["name"] for t in tools.json()["result"]["tools"]]
        assert set(tool_names) == {"search_catalog", "list_orders", "initiate_exchange"}

        # Anonymous search_catalog
        search = await client.post(
            "/mcp",
            headers=agent.poppy_headers("POST", "/mcp"),
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "search_catalog", "arguments": {"query": "trail bar"}},
            },
        )
        assert search.json()["result"]["isError"] is False
        assert len(search.json()["result"]["structuredContent"]["products"]) == 1

        # Obtain MCP resource-bound token via refresh_token
        base_tokens = await _direct_sign_in(client, agent, scopes="orders:read orders:write")
        mcp_tok_resp = await client.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": base_tokens["refresh_token"],
                "resource": f"{BASE_URL}/mcp",
                "client_id": CLIENT_ID,
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": agent.client_assertion(),
            },
        )
        mcp_token = mcp_tok_resp.json()["access_token"]

        # list_orders with MCP token
        orders = await client.post(
            "/mcp",
            headers=agent.poppy_headers("POST", "/mcp", access_token=mcp_token),
            json={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "list_orders", "arguments": {}},
            },
        )
        assert orders.json()["result"]["isError"] is False
        assert len(orders.json()["result"]["structuredContent"]["orders"]) == 2

        # initiate_exchange -> Operations approval request
        ex1 = await client.post(
            "/mcp",
            headers=agent.poppy_headers("POST", "/mcp", access_token=mcp_token),
            json={
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "initiate_exchange",
                    "arguments": {
                        "order_id": "ord_7Hk2",
                        "item_id": "itm_4Qa",
                        "replacement_sku": "stormline-insulated-m",
                    },
                },
            },
        )
        res1 = ex1.json()["result"]
        assert res1["isError"] is True
        op = res1["structuredContent"]["operation"]

        # Re-call with _meta approval -> succeeds
        ex2 = await client.post(
            "/mcp",
            headers=agent.poppy_headers("POST", "/mcp", access_token=mcp_token),
            json={
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "initiate_exchange",
                    "arguments": {
                        "order_id": "ord_7Hk2",
                        "item_id": "itm_4Qa",
                        "replacement_sku": "stormline-insulated-m",
                    },
                    "_meta": {
                        "personalagentprotocol.org/approval": {
                            "operation_id": op["operation_id"],
                            "revision": op["revision"],
                            "approver": "user",
                            "approved_at": int(time.time()),
                            "input_type": "tap",
                        }
                    },
                },
            },
        )
        res2 = ex2.json()["result"]
        assert res2["isError"] is False
        assert res2["structuredContent"]["status"] == "completed"


# ======================================================================
# 5. Interface 3 — Company Agent Conversations Conformance
# ======================================================================
@pytest.mark.asyncio
async def test_conformance_interface3_conversations_sse_handoff_and_extensions() -> None:
    state = MockCompanyState()
    app = create_mock_company_app(state=state)
    agent = ConformanceAgentHarness(state)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE_URL) as client:
        # 1. Start conversation signed out asking about order -> triggers authorization event
        c1 = await client.post(
            "/poppy/conversations?wait=5",
            headers=agent.poppy_headers("POST", "/poppy/conversations"),
            json={
                "id": "req_start_1",
                "message": {
                    "author": {"type": "agent"},
                    "text": "The jacket from order #1042 isn't warm enough. Can we exchange it?",
                },
            },
        )
        assert c1.status_code == 201
        c1_data = c1.json()
        conv_id = c1_data["conversation_id"]
        assert any(e["type"] == "authorization" and e["error"] == "insufficient_scope" for e in c1_data["events"])
        cursor = c1_data["cursor"]

        # 2. Sign in and continue same conversation -> gets Operations approval + Disclosures
        tokens = await _direct_sign_in(client, agent, scopes="orders:read orders:write")
        tok = tokens["access_token"]

        m2 = await client.post(
            f"/poppy/conversations/{conv_id}/messages?cursor={cursor}&wait=5",
            headers=agent.poppy_headers(
                "POST", f"/poppy/conversations/{conv_id}/messages", access_token=tok
            ),
            json={
                "id": "req_msg_2",
                "message": {
                    "author": {"type": "human"},
                    "text": "I signed in. Please exchange my Stormline Jacket for the insulated version.",
                },
            },
        )
        assert m2.status_code == 202
        m2_events = m2.json()["events"]
        # Verify human author attribution preserved
        assert m2_events[0]["message"]["author"]["type"] == "human"
        company_msg = m2_events[1]["message"]
        assert company_msg["author"]["type"] == "agent"
        op = company_msg["extensions"]["operations"]["operation"]
        assert len(company_msg["extensions"]["disclosures"]["items"]) >= 1
        cursor = m2.json()["cursor"]

        # 3. Approve the operation in-conversation
        m3 = await client.post(
            f"/poppy/conversations/{conv_id}/messages?cursor={cursor}&wait=5",
            headers=agent.poppy_headers(
                "POST", f"/poppy/conversations/{conv_id}/messages", access_token=tok
            ),
            json={
                "id": "req_msg_3",
                "message": {
                    "author": {"type": "agent"},
                    "text": "The user approved the exchange.",
                    "extensions": {
                        "operations": {
                            "approval": {
                                "operation_id": op["operation_id"],
                                "revision": op["revision"],
                                "approver": "user",
                                "approved_at": int(time.time()),
                                "input_type": "tap",
                            }
                        }
                    },
                },
            },
        )
        assert m3.status_code == 202
        assert "confirmed" in m3.json()["events"][-1]["message"]["text"].lower()
        cursor = m3.json()["cursor"]

        # 4. Ask about trail bar -> Disclosures extension allergen notice
        m4 = await client.post(
            f"/poppy/conversations/{conv_id}/messages?cursor={cursor}&wait=5",
            headers=agent.poppy_headers(
                "POST", f"/poppy/conversations/{conv_id}/messages", access_token=tok
            ),
            json={
                "id": "req_msg_4",
                "message": {"author": {"type": "agent"}, "text": "Tell me about the trail bar."},
            },
        )
        assert "peanuts" in m4.json()["events"][-1]["message"]["extensions"]["disclosures"]["items"][0]["text"].lower()
        cursor = m4.json()["cursor"]

        # 5. Request human handoff via natural language -> Alex joins as responder=human
        m5 = await client.post(
            f"/poppy/conversations/{conv_id}/messages?cursor={cursor}&wait=5",
            headers=agent.poppy_headers(
                "POST", f"/poppy/conversations/{conv_id}/messages", access_token=tok
            ),
            json={
                "id": "req_msg_5",
                "message": {"author": {"type": "human"}, "text": "I'd like to speak to a human please."},
            },
        )
        assert m5.json()["responder"] == "human"
        assert m5.json()["events"][-1]["message"]["author"]["type"] == "human"
        assert m5.json()["events"][-1]["message"]["author"]["name"] == "Alex"

        # 6. SSE streaming on /events
        sse = await client.get(
            f"/poppy/conversations/{conv_id}/events",
            headers=agent.poppy_headers(
                "GET",
                f"/poppy/conversations/{conv_id}/events",
                access_token=tok,
                extra={"Accept": "text/event-stream", "Last-Event-ID": cursor},
            ),
        )
        assert sse.status_code == 200
        assert "text/event-stream" in sse.headers["content-type"]
        assert "event: working" in sse.text
        assert "Alex" in sse.text

        # 7. Close conversation & verify 409 conversation_closed
        close = await client.post(
            f"/poppy/conversations/{conv_id}/close",
            headers=agent.poppy_headers(
                "POST", f"/poppy/conversations/{conv_id}/close", access_token=tok
            ),
            json={"id": "req_close_1"},
        )
        assert close.status_code == 202

        after_close = await client.post(
            f"/poppy/conversations/{conv_id}/messages",
            headers=agent.poppy_headers(
                "POST", f"/poppy/conversations/{conv_id}/messages", access_token=tok
            ),
            json={"id": "req_after_close", "message": {"author": {"type": "agent"}, "text": "Hello?"}},
        )
        assert after_close.status_code == 409
        assert after_close.json()["error"] == "conversation_closed"


# ======================================================================
# 6. Interface 4 — Web Browsing (2-step & 3-step Browser Sign-In) + UCP
# ======================================================================
@pytest.mark.asyncio
async def test_conformance_interface4_web_browsing_and_ucp() -> None:
    state = MockCompanyState()
    app = create_mock_company_app(state=state)
    agent = ConformanceAgentHarness(state)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE_URL) as client:
        # Unauthenticated /account/orders returns 401
        unauth_orders = await client.get("/account/orders")
        assert unauth_orders.status_code == 401

        # Public /shop renders storefront
        shop = await client.get("/shop")
        assert shop.status_code == 200
        assert "Stormline Jacket" in shop.text

        # Sign in with poppy:browser-sign-in
        tokens = await _direct_sign_in(client, agent, scopes="orders:read poppy:browser-sign-in")
        tok = tokens["access_token"]

        # 2-step /poppy/browser-sign-in/code -> /poppy/browser-sign-in/redeem
        code_resp = await client.post(
            "/poppy/browser-sign-in/code",
            headers=agent.poppy_headers("POST", "/poppy/browser-sign-in/code", access_token=tok),
        )
        assert code_resp.status_code == 200
        code = code_resp.json()["code"]

        redeem = await client.get(
            f"/poppy/browser-sign-in/redeem?code={code}",
            follow_redirects=False,
        )
        assert redeem.status_code == 302
        assert redeem.headers["location"].endswith("/account/orders")
        assert "manzanita_poppy_session" in redeem.cookies

        # Follow cookie to /account/orders -> sees signed-in orders and Poppy Session ID
        orders_html = await client.get("/account/orders")
        assert orders_html.status_code == 200
        assert "ord_7Hk2" in orders_html.text
        assert agent.sid in orders_html.text

        # One-time code cannot be redeemed again
        reuse = await client.get(f"/poppy/browser-sign-in/redeem?code={code}")
        assert reuse.status_code == 400

        # Spec 3-step /poppy/browser-session flow in a fresh browser client
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE_URL) as browser:
            step1 = await browser.get("/poppy/browser-session")
            assert step1.status_code == 200
            match = re.search(r'name="code"\s+value="([^"]+)"', step1.text)
            assert match is not None
            bc = match.group(1)

            step2 = await client.post(
                "/poppy/browser-session/authorize",
                headers=agent.poppy_headers(
                    "POST", "/poppy/browser-session/authorize", access_token=tok
                ),
                json={"code": bc},
            )
            assert step2.status_code == 204

            step3 = await browser.post(
                "/poppy/browser-session",
                data={"code": bc},
                follow_redirects=False,
            )
            assert step3.status_code == 302
            assert "manzanita_poppy_session" in step3.cookies

            b_orders = await browser.get("/account/orders")
            assert b_orders.status_code == 200
            assert agent.sid in b_orders.text

        # UCP extension profile + checkout flow
        ucp_prof = (await client.get("/.well-known/ucp")).json()
        assert ucp_prof["business"]["name"] == "Manzanita Supply"

        chk = await client.post(
            "/ucp/checkout",
            headers=agent.poppy_headers("POST", "/ucp/checkout", access_token=tok),
            json={"line_items": [{"sku": "stormline-insulated-m", "quantity": 1}]},
        )
        assert chk.status_code == 201
        chk_data = chk.json()
        assert chk_data["status"] == "ready_for_complete"
        assert chk_data["totals"]["total"]["amount"] == "265.00"
        assert chk_data["shipping_address"]["city"] == "Portland"

        done = await client.post(
            f"/ucp/checkout/{chk_data['checkout_id']}/complete",
            headers=agent.poppy_headers(
                "POST", f"/ucp/checkout/{chk_data['checkout_id']}/complete", access_token=tok
            ),
            json={},
        )
        assert done.status_code == 200
        assert done.json()["status"] == "completed"
        assert done.json()["order_id"].startswith("ord_")
