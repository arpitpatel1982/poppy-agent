"""Poppy v1.0 CLI (`poppy` command)."""

from __future__ import annotations

import asyncio
import json
import secrets
from typing import Any

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from poppy_sdk.crypto import KeyPair
from poppy_sdk.discovery import DiscoveryClient
from poppy_sdk.extensions.disclosures import extract_disclosures, format_disclosures
from poppy_sdk.extensions.operations import parse_conversation_operation
from poppy_sdk.interfaces.conversations import ConversationsClient
from poppy_sdk.interfaces.mcp import MCPClient
from poppy_sdk.interfaces.openapi import OpenAPIClient
from poppy_sdk.oauth import OAuthClient
from poppy_sdk.session import SessionManager

console = Console()


def _run(coro: Any) -> Any:
    return asyncio.run(coro)


def _ephemeral_session_manager(client_id: str) -> tuple[SessionManager, KeyPair]:
    root_kp = KeyPair.generate_es256()
    manager = SessionManager(
        client_id=client_id,
        root_keypair=root_kp,
        master_secret=secrets.token_bytes(32),
    )
    return manager, root_kp


@click.group()
@click.version_option(version="1.0.0", prog_name="poppy")
def main() -> None:
    """Personal Agent Protocol (Poppy) v1.0 CLI."""


@main.command()
@click.argument("url")
@click.option("--allow-http", is_flag=True, help="Allow http:// URLs for local development.")
@click.option("--json", "as_json", is_flag=True, help="Emit raw JSON output.")
def discover(url: str, allow_http: bool, as_json: bool) -> None:
    """Discover a Company's Poppy v1.0 metadata, OAuth server, and extensions."""
    client = DiscoveryClient(allow_insecure_http=allow_http)
    company = _run(client.discover(url))

    if as_json:
        click.echo(company.model_dump_json(indent=2))
        return

    doc = company.poppy_document
    console.print(
        Panel.fit(
            f"[bold]{doc.organization.name}[/bold] ({doc.organization.domain})\n"
            f"Protocol: {doc.protocol_version} | Company ID: {company.company_id}\n"
            f"Sign-In: {'enabled' if company.supports_sign_in else 'disabled'} | "
            f"Extensions: {company.poppy_extensions_header or 'none'}",
            title="Poppy Company Discovered",
        )
    )

    if company.supported_scopes:
        scope_table = Table(title="Supported Scopes")
        scope_table.add_column("Scope", style="cyan")
        scope_table.add_column("Description")
        desc_map = doc.auth.scopes if doc.auth else {}
        for scope in company.supported_scopes:
            scope_table.add_row(scope, desc_map.get(scope, ""))
        console.print(scope_table)

    if doc.apis:
        api_table = Table(title="APIs")
        api_table.add_column("Type", style="green")
        api_table.add_column("URL")
        api_table.add_column("Description")
        for api in doc.apis:
            api_table.add_row(api.type, api.url, api.description)
        console.print(api_table)


@main.command()
@click.argument("url")
@click.option(
    "--flow",
    type=click.Choice(["direct", "device", "mediated"]),
    default="direct",
    show_default=True,
    help="OAuth sign-in flow to initiate.",
)
@click.option("--scopes", default="", help="Space-separated scopes to request.")
@click.option(
    "--redirect-uri",
    default="http://127.0.0.1:8765/callback",
    show_default=True,
    help="Redirect URI for Direct Sign-In.",
)
@click.option(
    "--client-id",
    default="https://agent.local/.well-known/oauth-client.json",
    show_default=True,
)
@click.option("--allow-http", is_flag=True, help="Allow http:// URLs for local dev.")
def auth(
    url: str,
    flow: str,
    scopes: str,
    redirect_uri: str,
    client_id: str,
    allow_http: bool,
) -> None:
    """Start a Poppy v1.0 OAuth sign-in flow (direct, device, or mediated)."""
    discovery = DiscoveryClient(allow_insecure_http=allow_http)
    company = _run(discovery.discover(url))
    scope_list = [s for s in scopes.split(" ") if s] or company.supported_scopes[:2]
    if not scope_list:
        raise click.ClickException("No scopes specified and company advertises none.")

    _, root_kp = _ephemeral_session_manager(client_id)
    oauth = OAuthClient(client_id=client_id, root_keypair=root_kp)

    if flow == "direct":
        auth_url, pkce = oauth.build_authorization_url(
            company, redirect_uri=redirect_uri, scopes=scope_list
        )
        console.print(
            Panel(
                f"Open in user's browser:\n[link={auth_url}]{auth_url}[/link]\n\n"
                f"State: {pkce.state}\nScopes: {' '.join(pkce.scopes)}",
                title="Direct Sign-In (PKCE S256)",
            )
        )
    elif flow == "device":
        dev = _run(oauth.start_device_authorization(company, scopes=scope_list))
        console.print(
            Panel(
                f"Verification URI: {dev.verification_uri}\n"
                f"User Code: [bold]{dev.user_code}[/bold]\n"
                f"Expires in: {dev.expires_in}s (poll interval: {dev.interval}s)",
                title="Device Sign-In (RFC 8628)",
            )
        )
    else:
        cfg = oauth.get_mediated_sign_in_config(company)
        if cfg is None:
            raise click.ClickException("Company does not advertise mediated-sign-in v1.")
        creds: dict[str, str] = {}
        for field in cfg.fields:
            creds[field.name] = click.prompt(field.label, hide_input=field.secret)
        result = _run(
            oauth.mediated_sign_in(company, credentials=creds, scopes=scope_list)
        )
        console.print(result.model_dump_json(indent=2))


@main.command()
@click.argument("url")
@click.option("--message", "-m", required=True, help="Message to send to Company Agent.")
@click.option("--token", default=None, help="Optional OAuth access token.")
@click.option(
    "--client-id",
    default="https://agent.local/.well-known/oauth-client.json",
    show_default=True,
)
@click.option("--allow-http", is_flag=True, help="Allow http:// URLs for local dev.")
def chat(
    url: str,
    message: str,
    token: str | None,
    client_id: str,
    allow_http: bool,
) -> None:
    """Send a message to a Company Agent via /poppy/conversations."""
    discovery = DiscoveryClient(allow_insecure_http=allow_http)
    company = _run(discovery.discover(url))
    proto = company.get_conversation_protocol("poppy")
    if proto is None:
        raise click.ClickException("Company does not advertise a 'poppy' conversation endpoint.")

    manager, _ = _ephemeral_session_manager(client_id)
    session = manager.start_session(
        user_handle="cli-user",
        company_id=company.company_id,
        negotiated_extensions=company.negotiated_extensions,
    )
    if token:
        session.sign_in(token)

    conv_client = ConversationsClient(proto.endpoint)
    conv = _run(conv_client.create(session, text=message, wait=10))
    events = conv.events
    if not events:
        polled = _run(conv_client.poll_events(session, conv.conversation_id, wait=5))
        events = polled.events

    console.print(f"[bold]Conversation:[/bold] {conv.conversation_id}")
    for ev in events:
        if ev.type == "message" and ev.message:
            speaker = f"{ev.message.role or 'unknown'}/{ev.message.author.type}"
            console.print(f"[{speaker}] {ev.message.text or ''}")
            disclosures = extract_disclosures(ev.message)
            if disclosures:
                console.print(f"[yellow]{format_disclosures(disclosures)}[/yellow]")
            op = parse_conversation_operation(ev.message)
            if op:
                console.print(
                    f"[magenta]Approval required:[/magenta] {op.operation_id} ({op.summary or op.terms})"
                )


@main.command()
@click.argument("url")
@click.option(
    "--client-id",
    default="https://agent.local/.well-known/oauth-client.json",
    show_default=True,
)
@click.option("--allow-http", is_flag=True, help="Allow http:// URLs for local dev.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def inspect(url: str, client_id: str, allow_http: bool, as_json: bool) -> None:
    """Inspect a Company's OpenAPI operations, MCP tools, and capabilities."""
    async def _inspect() -> dict[str, Any]:
        discovery = DiscoveryClient(allow_insecure_http=allow_http)
        company = await discovery.discover(url)
        manager, _ = _ephemeral_session_manager(client_id)
        session = manager.start_session(
            user_handle="cli-inspector",
            company_id=company.company_id,
            negotiated_extensions=company.negotiated_extensions,
        )

        report: dict[str, Any] = {
            "organization": company.poppy_document.organization.model_dump(),
            "company_id": company.company_id,
            "negotiated_extensions": company.negotiated_extensions,
            "openapi_operations": [],
            "mcp_tools": [],
        }

        openapi_entry = company.get_api("openapi")
        if openapi_entry:
            oa = OpenAPIClient()
            schema = await oa.fetch_schema(openapi_entry.url)
            report["openapi_operations"] = oa.list_operations(schema)

        mcp_entry = company.get_api("mcp")
        if mcp_entry:
            mcp = MCPClient(mcp_entry.url)
            try:
                await mcp.initialize(session)
                report["mcp_tools"] = await mcp.list_tools(session)
            except Exception as exc:
                report["mcp_error"] = str(exc)

        return report

    result = _run(_inspect())
    if as_json:
        click.echo(json.dumps(result, indent=2))
        return

    console.print(
        Panel.fit(
            f"{result['organization']['name']} — {result['company_id']}\n"
            f"OpenAPI operations: {len(result['openapi_operations'])} | "
            f"MCP tools: {len(result['mcp_tools'])}",
            title="Poppy Inspection",
        )
    )


@main.command()
@click.argument("url")
@click.option(
    "--client-id",
    default="https://agent.local/.well-known/oauth-client.json",
    show_default=True,
)
@click.option("--allow-http", is_flag=True, help="Allow http:// URLs for local dev.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON report.")
def conformance(url: str, client_id: str, allow_http: bool, as_json: bool) -> None:
    """Run automated Poppy v1.0 conformance checks against a Company server."""
    async def _run_checks() -> list[dict[str, Any]]:
        checks: list[dict[str, Any]] = []
        discovery = DiscoveryClient(allow_insecure_http=allow_http)
        try:
            company = await discovery.discover(url)
            checks.append(
                {
                    "check": "discovery_and_oauth_metadata",
                    "passed": True,
                    "detail": f"company_id={company.company_id}, version={company.poppy_document.protocol_version}",
                }
            )
        except Exception as exc:
            checks.append(
                {
                    "check": "discovery_and_oauth_metadata",
                    "passed": False,
                    "detail": str(exc),
                }
            )
            return checks

        manager, _ = _ephemeral_session_manager(client_id)
        session = manager.start_session(
            user_handle="conformance-user",
            company_id=company.company_id,
            negotiated_extensions=company.negotiated_extensions,
        )

        # Check OpenAPI schema availability
        openapi_entry = company.get_api("openapi")
        if openapi_entry:
            try:
                oa = OpenAPIClient()
                schema = await oa.fetch_schema(openapi_entry.url)
                ops = oa.list_operations(schema)
                checks.append(
                    {
                        "check": "openapi_schema",
                        "passed": len(ops) > 0,
                        "detail": f"{len(ops)} operations discovered",
                    }
                )
            except Exception as exc:
                checks.append({"check": "openapi_schema", "passed": False, "detail": str(exc)})

        # Check MCP initialize + tools/list
        mcp_entry = company.get_api("mcp")
        if mcp_entry:
            try:
                mcp = MCPClient(mcp_entry.url)
                await mcp.initialize(session)
                tools = await mcp.list_tools(session)
                checks.append(
                    {
                        "check": "mcp_streamable_http",
                        "passed": True,
                        "detail": f"{len(tools)} tools listed",
                    }
                )
            except Exception as exc:
                checks.append({"check": "mcp_streamable_http", "passed": False, "detail": str(exc)})

        # Check Conversations create/poll/close
        conv_entry = company.get_conversation_protocol("poppy")
        if conv_entry:
            try:
                conv_client = ConversationsClient(conv_entry.endpoint)
                conv = await conv_client.create(session, text="Conformance probe", wait=5)
                await conv_client.close(session, conv.conversation_id)
                checks.append(
                    {
                        "check": "conversations_lifecycle",
                        "passed": True,
                        "detail": f"conversation_id={conv.conversation_id}",
                    }
                )
            except Exception as exc:
                checks.append({"check": "conversations_lifecycle", "passed": False, "detail": str(exc)})

        return checks

    results = _run(_run_checks())
    if as_json:
        click.echo(json.dumps(results, indent=2))
    else:
        table = Table(title="Poppy v1.0 Conformance Report")
        table.add_column("Check", style="cyan")
        table.add_column("Status")
        table.add_column("Detail")
        for row in results:
            status = "[green]PASS[/green]" if row["passed"] else "[red]FAIL[/red]"
            table.add_row(row["check"], status, row["detail"])
        console.print(table)

    if not all(r["passed"] for r in results):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
