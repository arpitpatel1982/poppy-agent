"""Unit tests for poppy_sdk.discovery."""

from __future__ import annotations

import httpx
import pytest

from poppy_sdk.discovery import (
    DiscoveryClient,
    format_poppy_extensions_header,
    is_version_compatible,
    negotiate_extensions,
    parse_poppy_extensions_header,
)
from poppy_sdk.models import PoppyDiscoveryError, PoppyExtensionEntry


def _make_standard_company_handler(
    *,
    domain: str = "shop.example",
    issuer: str = "https://auth.shop.example",
    protected_resources: list[str] | None = None,
    as_issuer_override: str | None = None,
    extra_auth_servers: list[str] | None = None,
    poppy_auth_issuer: str | None = None,
    redirect_from_www: bool = False,
) -> httpx.MockTransport:
    poppy_doc = {
        "protocol_version": "1.0",
        "organization": {"name": "Shop Example", "domain": domain},
        "auth": {
            "scopes": {"orders:read": "Read orders", "orders:write": "Modify orders"},
            "scope_hints": {
                "orders:read": {"changes": "none", "personal_data": True},
                "orders:write": {"changes": "irreversible", "personal_data": True},
            },
        },
        "agent": {
            "protocols": [
                {
                    "type": "poppy",
                    "endpoint": f"https://api.{domain}/poppy/conversations",
                    "description": "Support agent",
                }
            ]
        },
        "apis": [
            {
                "type": "openapi",
                "url": f"https://api.{domain}/openapi.json",
                "description": "Orders API",
            }
        ],
        "extensions": {
            "operations": [{"version": "3"}],
            "disclosures": [{"version": "1"}],
            "mediated-sign-in": [
                {
                    "version": "1",
                    "fields": [{"name": "email", "label": "Email", "secret": False}],
                    "scopes": ["orders:read"],
                }
            ],
        },
    }
    if poppy_auth_issuer is not None:
        poppy_doc["auth"]["issuer"] = poppy_auth_issuer

    auth_servers = [issuer] + (extra_auth_servers or [])
    pr_doc = {
        "resource": f"https://{domain}",
        "authorization_servers": auth_servers,
        "scopes_supported": ["orders:read", "orders:write"],
    }
    as_doc = {
        "issuer": as_issuer_override or issuer,
        "token_endpoint": f"{issuer}/oauth/token",
        "revocation_endpoint": f"{issuer}/oauth/revoke",
        "authorization_endpoint": f"{issuer}/oauth/authorize",
        "device_authorization_endpoint": f"{issuer}/oauth/device",
        "grant_types_supported": [
            "refresh_token",
            "authorization_code",
            "urn:ietf:params:oauth:grant-type:device_code",
        ],
        "scopes_supported": ["orders:read", "orders:write"],
        "protected_resources": (
            protected_resources if protected_resources is not None else [f"https://{domain}"]
        ),
    }

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if redirect_from_www and url == f"https://www.{domain}/.well-known/poppy.json":
            return httpx.Response(
                301, headers={"Location": f"https://{domain}/.well-known/poppy.json"}
            )
        if url == f"https://{domain}/.well-known/poppy.json":
            return httpx.Response(200, json=poppy_doc)
        if url == f"https://{domain}/.well-known/oauth-protected-resource":
            return httpx.Response(200, json=pr_doc)
        if url == f"{issuer}/.well-known/oauth-authorization-server":
            return httpx.Response(200, json=as_doc)
        return httpx.Response(404)

    return httpx.MockTransport(handler)


@pytest.mark.asyncio
async def test_discover_full_happy_path_and_redirect() -> None:
    transport = _make_standard_company_handler(redirect_from_www=True)
    async with httpx.AsyncClient(transport=transport) as client:
        dc = DiscoveryClient(http_client=client)
        company = await dc.discover("https://www.shop.example")

    assert company.company_id == "https://auth.shop.example"
    assert company.poppy_document.organization.domain == "shop.example"
    assert company.supports_sign_in is True
    assert company.negotiated_extensions == {"operations": "3", "disclosures": "1"}
    assert '"operations";v="3"' in (company.poppy_extensions_header or "")
    # mediated-sign-in must not be placed in Poppy-Extensions
    assert "mediated-sign-in" not in (company.poppy_extensions_header or "")


@pytest.mark.asyncio
async def test_discover_rejects_issuer_mismatch() -> None:
    transport = _make_standard_company_handler(as_issuer_override="https://evil.example")
    async with httpx.AsyncClient(transport=transport) as client:
        dc = DiscoveryClient(http_client=client)
        with pytest.raises(PoppyDiscoveryError, match="issuer"):
            await dc.discover("https://shop.example")


@pytest.mark.asyncio
async def test_discover_rejects_missing_protected_resource_backlink() -> None:
    transport = _make_standard_company_handler(
        protected_resources=["https://other.example"]
    )
    async with httpx.AsyncClient(transport=transport) as client:
        dc = DiscoveryClient(http_client=client)
        with pytest.raises(PoppyDiscoveryError, match="protected_resources"):
            await dc.discover("https://shop.example")


@pytest.mark.asyncio
async def test_discover_multiple_auth_servers_requires_auth_issuer() -> None:
    # Missing auth.issuer -> rejected
    transport_bad = _make_standard_company_handler(
        extra_auth_servers=["https://staff.shop.example"]
    )
    async with httpx.AsyncClient(transport=transport_bad) as client:
        with pytest.raises(PoppyDiscoveryError, match="auth.issuer"):
            await DiscoveryClient(http_client=client).discover("https://shop.example")

    # Specifying auth.issuer -> succeeds
    transport_ok = _make_standard_company_handler(
        extra_auth_servers=["https://staff.shop.example"],
        poppy_auth_issuer="https://auth.shop.example",
    )
    async with httpx.AsyncClient(transport=transport_ok) as client:
        company = await DiscoveryClient(http_client=client).discover("https://shop.example")
        assert company.company_id == "https://auth.shop.example"


@pytest.mark.asyncio
async def test_discover_signed_out_only_company_without_issuer() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://public.example/.well-known/poppy.json":
            return httpx.Response(
                200,
                json={
                    "protocol_version": "1.0",
                    "organization": {"name": "Public Info", "domain": "public.example"},
                    "web": {},
                },
            )
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        company = await DiscoveryClient(http_client=client).discover("https://public.example")
    assert company.company_id == "https://public.example"
    assert company.auth_server is None
    assert company.supports_sign_in is False


@pytest.mark.asyncio
async def test_discover_rejects_http_unless_allowed() -> None:
    with pytest.raises(PoppyDiscoveryError, match="HTTPS"):
        await DiscoveryClient(allow_insecure_http=False).discover("http://localhost:8000")


def test_version_compatibility_and_extension_negotiation() -> None:
    assert is_version_compatible("1.0", "1.0")
    assert is_version_compatible("1.2", "1.0")
    assert not is_version_compatible("2.0", "1.0")
    assert not is_version_compatible("0.3", "1.0")
    assert is_version_compatible("0.3", "0.3")
    assert not is_version_compatible("0.4", "0.3")

    hdr = format_poppy_extensions_header({"operations": "3", "disclosures": "1"})
    assert hdr == '"operations";v="3", "disclosures";v="1"'
    assert parse_poppy_extensions_header(hdr) == {"operations": "3", "disclosures": "1"}
    # Malformed header -> empty dict per Spec 3.4
    assert parse_poppy_extensions_header("not-valid-sf") == {}

    negotiated, header = negotiate_extensions(
        {
            "operations": [PoppyExtensionEntry(version="3")],
            "ucp": [PoppyExtensionEntry(version="2")],  # incompatible major
        },
        {"operations": "3", "ucp": "1"},
    )
    assert negotiated == {"operations": "3"}
    assert header == '"operations";v="3"'
