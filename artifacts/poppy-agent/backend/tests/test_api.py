"""API, redaction, dependency-availability, and Poppy v1.0 integration tests."""

from __future__ import annotations

import sys
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from poppy_agent_web.app import POPPY_MOCK_COMPANY_AVAILABLE, create_app  # noqa: E402
from poppy_agent_web.protocol import POPPY_SDK_AVAILABLE  # noqa: E402
from poppy_agent_web.trace import REDACTED, TraceStore  # noqa: E402


@pytest.fixture()
def client() -> TestClient:
    app = create_app()
    return TestClient(app)


def test_health_and_client_metadata(client: TestClient) -> None:
    health = client.get("/api/health")
    assert health.status_code == 200
    body = health.json()
    assert body["protocol_version"] == "1.0"
    assert body["orchestrator_mode"] == "rule_based_demo"
    assert body["poppy_sdk_installed"] is POPPY_SDK_AVAILABLE
    assert body["poppy_mock_company_installed"] is POPPY_MOCK_COMPANY_AVAILABLE

    meta = client.get("/.well-known/oauth-client.json")
    assert meta.status_code == 200
    doc = meta.json()
    assert doc["client_id"].endswith("/.well-known/oauth-client.json")
    assert doc["jwks_uri"].endswith("/.well-known/jwks.json")
    assert doc["token_endpoint_auth_method"] == "private_key_jwt"


def test_trace_strict_redaction() -> None:
    store = TraceStore()
    entry = store.record(
        interface="oauth",
        summary="Token exchange",
        method="POST",
        url="https://example.com/oauth/token",
        request_headers={
            "Authorization": "Bearer eyJhbGciOiJFUzI1NiJ9.secretpayload.sig",
            "Poppy-Session": "eyJ0eXAiOiJwb3BweS1zZXNzaW9uK2p3dCJ9.payload.sig",
            "Poppy-Version": "1.0",
            "Poppy-Extensions": '"operations";v="3"',
        },
        request_body={
            "password": "super-secret-password",
            "code_verifier": "verifier-secret-value",
            "client_assertion": "eyJhbGciOiJFUzI1NiJ9.assertion_secret_body.sig",
            "scope": "orders:read",
        },
        status_code=200,
        response_body={
            "access_token": "at_raw_secret_token_value",
            "refresh_token": "rt_raw_secret_token_value",
            "token_type": "Bearer",
        },
    )
    assert entry.request_headers["Authorization"] == REDACTED
    assert entry.request_headers["Poppy-Session"] == REDACTED
    assert entry.request_headers["Poppy-Version"] == "1.0"
    assert entry.poppy_session_present is True
    assert entry.authorization_present is True

    dumped = entry.model_dump_json()
    for secret in (
        "secretpayload",
        "super-secret-password",
        "verifier-secret-value",
        "assertion_secret_body",
        "at_raw_secret_token_value",
        "rt_raw_secret_token_value",
    ):
        assert secret not in dumped


@pytest.mark.skipif(not POPPY_MOCK_COMPANY_AVAILABLE, reason="poppy_mock_company not installed")
def test_mounted_real_mock_company_endpoints(client: TestClient) -> None:
    res = client.get("/mock-company/.well-known/poppy.json")
    assert res.status_code == 200
    doc = res.json()
    assert doc["protocol_version"] == "1.0"
    assert doc["organization"]["name"] == "Manzanita Supply"

    as_res = client.get("/mock-company/.well-known/oauth-authorization-server")
    assert as_res.status_code == 200
    assert "authorization_endpoint" in as_res.json()


@pytest.mark.skipif(POPPY_SDK_AVAILABLE, reason="Tests explicit 503 when poppy_sdk is absent")
def test_missing_poppy_sdk_returns_explicit_503(client: TestClient) -> None:
    for method, path, payload in [
        ("GET", "/.well-known/jwks.json", None),
        ("POST", "/api/companies/discover", {"base_url": "/mock-company"}),
        ("POST", "/api/chat/send", {"message": "Browse winter gear via MCP"}),
        ("POST", "/api/lab/openapi", {"company_id": "manzanita-supply", "method": "GET", "path": "/api/products"}),
    ]:
        res = client.request(method, path, json=payload)
        assert res.status_code == 503, f"Expected 503 for {method} {path}, got {res.status_code}"
        body = res.json()
        assert body["error"] == "dependency_unavailable"
        assert body["dependency"] == "poppy_sdk"


@pytest.mark.skipif(
    not (POPPY_SDK_AVAILABLE and POPPY_MOCK_COMPANY_AVAILABLE),
    reason="Full end-to-end protocol tests require both poppy_sdk and poppy_mock_company",
)
def test_end_to_end_sdk_and_mock_company_flows(client: TestClient) -> None:
    # JWKS exported via real poppy_sdk
    jwks = client.get("/.well-known/jwks.json")
    assert jwks.status_code == 200
    assert len(jwks.json()["keys"]) == 1
    assert "d" not in jwks.json()["keys"][0]

    # Discovery against mounted Manzanita Supply
    disc = client.post("/api/companies/discover", json={"base_url": "/mock-company"})
    assert disc.status_code == 200
    assert disc.json()["company"]["name"] == "Manzanita Supply"

    # Sessions endpoint returns redacted status + claim metadata only (no raw JWT)
    sess_res = client.get("/api/sessions")
    assert sess_res.status_code == 200
    sess = sess_res.json()["sessions"][0]
    assert "sample_session_jwt" not in sess
    assert sess["session_header_redacted"] == REDACTED
    assert sess["session_claim_metadata"]["typ"] == "poppy-session+jwt"

    # Direct OAuth PKCE start + consent
    start = client.post(
        "/api/oauth/start",
        json={"company_id": "manzanita-supply", "scopes": ["orders:read", "orders:write"]},
    )
    assert start.status_code == 200
    auth_url = start.json()["authorization_url"]
    assert "code_challenge_method=S256" in auth_url
    parsed = urlparse(auth_url)
    q = parse_qs(parsed.query)
    assert "state" in q

    # MCP signed-out search via chat rule
    mcp_chat = client.post(
        "/api/chat/send",
        json={"message": "Browse winter gear via MCP"},
    )
    assert mcp_chat.status_code == 200
    assert mcp_chat.json()["replies"][0]["data_card"]["kind"] == "products"

    # Mediated Sign-In + Operations v3 exact-terms approval execution
    med = client.post(
        "/api/oauth/mediated",
        json={
            "company_id": "manzanita-supply",
            "email": "demo@manzanita.example",
            "password": "poppy-demo",
        },
    )
    assert med.status_code == 200
    ret_chat = client.post(
        "/api/chat/send",
        json={"message": "Return my Manzanita rain jacket for something warmer"},
    )
    assert ret_chat.status_code == 200
    op_card = next(
        (m["operation_card"] for m in ret_chat.json()["messages"] if m.get("operation_card")),
        None,
    )
    assert op_card is not None
    app_res = client.post(
        f"/api/operations/{op_card['operation_id']}/approve",
        json={"input_type": "tap"},
    )
    assert app_res.status_code == 200
    assert app_res.json()["operation"]["status"] == "approved"
    assert app_res.json()["operation"]["result"]["status"] == "completed"


def test_spa_frontend_served_at_root(client: TestClient) -> None:
    root_res = client.get("/")
    assert root_res.status_code == 200
    assert "Poppy Agent" in root_res.text
    assert '<div id="root"></div>' in root_res.text

    fallback_res = client.get("/sessions")
    assert fallback_res.status_code == 200
    assert '<div id="root"></div>' in fallback_res.text


@pytest.mark.asyncio
@pytest.mark.skipif(
    not (POPPY_SDK_AVAILABLE and POPPY_MOCK_COMPANY_AVAILABLE),
    reason="Requires poppy_sdk and poppy_mock_company",
)
async def test_openai_tool_calling_orchestrator_dispatches_poppy_tools() -> None:
    """Verify OpenAIChatRunner dispatches real Poppy MCP search tool without leaking secrets."""
    import types

    from poppy_agent_web.llm import OpenAIChatRunner

    app = create_app()
    orch = app.state.poppy_orchestrator

    calls = {"n": 0}

    async def _fake_create(**kwargs: object) -> object:
        calls["n"] += 1
        if calls["n"] == 1:
            tc = types.SimpleNamespace(
                id="call_1",
                function=types.SimpleNamespace(
                    name="search_catalog_mcp",
                    arguments='{"company_id": "manzanita-supply", "query": "jacket"}',
                ),
            )
            msg = types.SimpleNamespace(content=None, tool_calls=[tc])
            return types.SimpleNamespace(choices=[types.SimpleNamespace(message=msg)])
        # Ensure no raw bearer token or Poppy-Session JWT is ever sent to the model
        serialized = str(kwargs.get("messages"))
        assert "Poppy-Session" not in serialized
        assert "eyJhbGci" not in serialized
        msg = types.SimpleNamespace(
            content="I found the Stormline Insulated Jacket via Manzanita Supply's MCP catalog.",
            tool_calls=[],
        )
        return types.SimpleNamespace(choices=[types.SimpleNamespace(message=msg)])

    fake_client = types.SimpleNamespace(
        chat=types.SimpleNamespace(
            completions=types.SimpleNamespace(create=_fake_create)
        )
    )
    runner = OpenAIChatRunner(orch, client=fake_client)
    replies = await runner.run_turn("Find me a warm jacket at Manzanita", "http://testserver")
    assert len(replies) == 1
    assert "OpenAI" in replies[0].author_name
    assert "Stormline Insulated Jacket" in replies[0].text
    assert replies[0].data_card is not None
    assert replies[0].data_card["kind"] == "products"
