"""Unit tests for Operations, Disclosures, UCP extensions, and the poppy CLI."""

from __future__ import annotations

from datetime import UTC, datetime

import httpx
import pytest
from click.testing import CliRunner

from poppy_sdk.cli import main as cli_main
from poppy_sdk.crypto import KeyPair
from poppy_sdk.extensions.disclosures import extract_disclosures, format_disclosures
from poppy_sdk.extensions.operations import (
    OperationsClient,
    build_agent_approval,
    build_conversation_approval_extension,
    build_decline_payload,
    build_mcp_approval_meta,
    build_user_approval,
    check_operation_expired,
    format_poppy_approval_header,
    parse_api_decline,
    parse_api_operation,
    parse_conversation_decline,
    parse_conversation_operation,
    parse_mcp_decline,
    parse_mcp_operation,
    parse_poppy_approval_header,
    parse_web_operation_header,
)
from poppy_sdk.extensions.ucp import UCPClient
from poppy_sdk.models import (
    ConversationAuthor,
    ConversationMessage,
    DiscoveredCompany,
    Operation,
    OperationAlternative,
    OperationAlternativeRef,
    OperationStatusResponse,
    PoppyDiscoveryDocument,
    PoppyOrganization,
)
from poppy_sdk.session import SessionManager


def _sample_operation() -> Operation:
    return Operation(
        operation_id="exc_5Rt2",
        revision="1791487200-k3Jd9Qx2mW8v",
        summary="Exchange jacket for $70.00 more.",
        terms={"order_id": "ord_7Hk2", "price_difference": {"amount": "70.00", "currency": "USD"}},
        expires_at="2030-10-08T12:20:00Z",
    )


def test_operations_parsing_and_approval_builders() -> None:
    op = _sample_operation()
    assert check_operation_expired(op, now=datetime(2026, 1, 1, tzinfo=UTC)) is False
    assert check_operation_expired(op, now=datetime(2031, 1, 1, tzinfo=UTC)) is True

    # API parse
    api_op = parse_api_operation(403, {"error": "approval_required", "operation": op.model_dump()})
    assert api_op == op

    # MCP parse
    mcp_op = parse_mcp_operation({"isError": True, "structuredContent": {"operation": op.model_dump()}})
    assert mcp_op == op

    # Conversation parse
    conv_msg = ConversationMessage(
        role="company",
        author=ConversationAuthor(type="agent"),
        text="Approve?",
        extensions={"operations": {"operation": op.model_dump()}},
    )
    assert parse_conversation_operation(conv_msg) == op

    # Web header parse
    web_ref = parse_web_operation_header('sid="ses_123", ref="exc_5Rt2.rev1"')
    assert web_ref == ("ses_123", "exc_5Rt2.rev1")

    # User approval roundtrip
    user_apr = build_user_approval(op, input_type="voice", approved_at=1791487260, reference="apr_1")
    hdr = format_poppy_approval_header(user_apr)
    assert 'approver="user"' in hdr
    assert 'input_type="voice"' in hdr
    assert "approved_at=1791487260" in hdr
    parsed = parse_poppy_approval_header(hdr)
    assert parsed == user_apr

    # Agent approval omits input_type per ext-operations §6
    agent_apr = build_agent_approval(op, approved_at=1791487255, reference="apr_2")
    agent_hdr = format_poppy_approval_header(agent_apr)
    assert "input_type" not in agent_hdr
    mcp_meta = build_mcp_approval_meta(agent_apr)
    assert "input_type" not in mcp_meta["personalagentprotocol.org/approval"]
    conv_ext = build_conversation_approval_extension(agent_apr)
    assert conv_ext["operations"]["approval"]["approver"] == "agent"

    # Decline payload & parsers
    decline_payload = build_decline_payload(
        "exc_5Rt2",
        "1791487200-k3Jd9Qx2mW8v",
        reason="Policy denied",
        alternative=OperationAlternative(
            instructions="Visit website",
            references=[OperationAlternativeRef(type="web", url="https://shop.example/close")],
        ),
        include_error=True,
    )
    assert parse_api_decline(403, decline_payload) is not None
    assert parse_mcp_decline({"isError": True, "structuredContent": decline_payload}) is not None
    conv_decline_msg = ConversationMessage(
        role="company",
        extensions={
            "operations": {
                "declined": build_decline_payload("exc_5Rt2", "rev1", reason="No", include_error=False)
            }
        },
    )
    assert parse_conversation_decline(conv_decline_msg) is not None


@pytest.mark.asyncio
async def test_operations_website_client() -> None:
    kp = KeyPair.generate_es256()
    mgr = SessionManager(
        client_id="https://agent.example/agent.json", root_keypair=kp, master_secret=b"z" * 32
    )
    sess = mgr.start_session(user_handle="u1", company_id="https://auth.shop.example")
    op = _sample_operation()
    approved = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal approved
        if "Poppy-Approval" in request.headers:
            approved = True
            return httpx.Response(204)
        if approved:
            return httpx.Response(200, json={"operation_id": op.operation_id, "status": "performed"})
        return httpx.Response(403, json={"error": "approval_required", "operation": op.model_dump()})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        oc = OperationsClient("https://shop.example/poppy/operations", http_client=client)
        fetched = await oc.fetch_operation(sess, "ref_1")
        assert isinstance(fetched, Operation)
        assert await oc.submit_website_approval(sess, "ref_1", build_user_approval(fetched)) is True
        status = await oc.fetch_operation(sess, "ref_1")
        assert isinstance(status, OperationStatusResponse)
        assert status.status == "performed"


def test_disclosures_parser_and_formatter() -> None:
    company_msg = ConversationMessage(
        role="company",
        text="Trail bar is $18.",
        extensions={
            "disclosures": {
                "items": [
                    {"text": "Contains peanuts."},
                    {"text": "Made in a facility that processes tree nuts."},
                ]
            }
        },
    )
    items = extract_disclosures(company_msg)
    assert len(items) == 2
    assert "Disclosure 1: Contains peanuts." in format_disclosures(items, style="plain")
    assert "- **Disclosure:** Contains peanuts." in format_disclosures(items, style="markdown")

    # Non-company messages do not yield disclosures
    user_msg = ConversationMessage(
        role="user",
        extensions={"disclosures": {"items": [{"text": "Ignored"}]}},
    )
    assert extract_disclosures(user_msg) == []


@pytest.mark.asyncio
async def test_ucp_client_profile_ask_and_checkout() -> None:
    kp = KeyPair.generate_es256()
    mgr = SessionManager(
        client_id="https://agent.example/agent.json", root_keypair=kp, master_secret=b"u" * 32
    )
    sess = mgr.start_session(
        user_handle="u1",
        company_id="https://auth.shop.example",
        negotiated_extensions={"ucp": "1"},
    )
    company = DiscoveredCompany(
        base_url="https://shop.example",
        company_id="https://auth.shop.example",
        poppy_document=PoppyDiscoveryDocument(
            protocol_version="1.0",
            organization=PoppyOrganization(name="Shop", domain="shop.example"),
        ),
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/ucp":
            return httpx.Response(
                200,
                json={
                    "ucp": {
                        "version": "2026-01-11",
                        "capabilities": [{"name": "dev.ucp.shopping.checkout"}],
                        "services": {"dev.ucp.shopping": {"rest": {"endpoint": "https://shop.example/ucp"}}},
                    }
                },
            )
        assert 'profile="https://agent.example/ucp-profile.json"' in request.headers["UCP-Agent"]
        assert "Poppy-Session" in request.headers
        if request.url.path == "/ucp/ask":
            return httpx.Response(200, json={"answer": {"plain": "Yes, in stock."}})
        if request.url.path == "/ucp/checkouts" and request.method == "POST":
            return httpx.Response(
                201,
                json={
                    "id": "chk_1",
                    "status": "requires_escalation",
                    "continue_url": "https://shop.example/checkout/chk_1",
                },
            )
        if request.url.path == "/ucp/checkouts/chk_1/complete":
            return httpx.Response(200, json={"id": "chk_1", "status": "completed"})
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        ucp = UCPClient(
            platform_profile_url="https://agent.example/ucp-profile.json",
            http_client=client,
        )
        profile = await ucp.fetch_profile(company)
        assert profile.capabilities[0].name == "dev.ucp.shopping.checkout"

        ans = await ucp.ask("https://shop.example/ucp/ask", sess, "Is it in stock?")
        assert ans.plain_text == "Yes, in stock."

        chk = await ucp.create_checkout(
            "https://shop.example/ucp/checkouts",
            sess,
            line_items=[{"item": {"id": "sku_1"}, "quantity": 1}],
        )
        assert chk.requires_escalation is True
        assert chk.continue_url == "https://shop.example/checkout/chk_1"

        done = await ucp.complete_checkout(
            "https://shop.example/ucp/checkouts/chk_1/complete",
            sess,
            payment_data={"handler_id": "stripe", "token": "pm_1"},
        )
        assert done.is_completed is True


def test_cli_commands_help_and_version() -> None:
    runner = CliRunner()
    res = runner.invoke(cli_main, ["--version"])
    assert res.exit_code == 0
    assert "1.0.0" in res.output

    for sub in ("discover", "auth", "chat", "inspect", "conformance"):
        sub_res = runner.invoke(cli_main, [sub, "--help"])
        assert sub_res.exit_code == 0
