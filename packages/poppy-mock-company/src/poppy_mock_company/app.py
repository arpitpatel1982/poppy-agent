"""FastAPI application factory and standalone runner for Manzanita Supply (Poppy v1.0)."""

from __future__ import annotations

import os
from typing import Any

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

from poppy_mock_company.conversations_routes import create_conversations_router
from poppy_mock_company.data import ALL_SCOPES, SCOPE_HINTS
from poppy_mock_company.mcp_routes import create_mcp_router
from poppy_mock_company.oauth import MEDIATED_ALLOWED_SCOPES, create_oauth_router
from poppy_mock_company.openapi_routes import create_openapi_router
from poppy_mock_company.state import MockCompanyState
from poppy_mock_company.url_helpers import resolve_base_url, resolve_origin_and_domain
from poppy_mock_company.web_routes import create_web_router

LOGO_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64">
  <rect width="64" height="64" rx="14" fill="#245c3c"/>
  <path d="M12 46 L28 20 L38 35 L44 26 L54 46 Z" fill="#eef5f0"/>
</svg>"""


def create_mock_company_app(
    base_url: str = "",
    mount_prefix: str = "",
    *,
    state: MockCompanyState | None = None,
) -> FastAPI:
    """Create the Manzanita Supply Poppy v1.0 Mock Company FastAPI application.

    All emitted URLs dynamically respect the incoming request's base URL and mount_prefix,
    so the app works identically standalone and when mounted at e.g. `/mock-company`.
    """
    app = FastAPI(
        title="Manzanita Supply — Poppy v1.0 Mock Company",
        version="1.0.0",
        openapi_url=None,  # Served dynamically at GET /openapi.json
    )
    company_state = state or MockCompanyState()
    app.state.mock_company = company_state

    @app.get("/health")
    async def health() -> JSONResponse:
        return JSONResponse({"status": "ok", "organization": "Manzanita Supply", "protocol_version": "1.0"})

    @app.get("/static/logo.svg")
    async def logo_svg() -> Response:
        return Response(content=LOGO_SVG, media_type="image/svg+xml")

    @app.get("/.well-known/poppy.json")
    async def poppy_discovery(request: Request) -> JSONResponse:
        base = resolve_base_url(request, base_url, mount_prefix)
        _, domain = resolve_origin_and_domain(request, base_url, mount_prefix)
        doc: dict[str, Any] = {
            "protocol_version": "1.0",
            "organization": {
                "name": "Manzanita Supply",
                "domain": domain,
                "logo_uri": f"{base}/static/logo.svg",
            },
            "auth": {
                "issuer": base,
                "scopes": dict(ALL_SCOPES),
                "scope_hints": dict(SCOPE_HINTS),
            },
            "agent": {
                "protocols": [
                    {
                        "type": "poppy",
                        "endpoint": f"{base}/poppy/conversations",
                        "description": (
                            "Anything about your Manzanita Supply orders, returns, exchanges, "
                            "products, and outdoor gear recommendations"
                        ),
                    }
                ]
            },
            "apis": [
                {
                    "type": "openapi",
                    "url": f"{base}/openapi.json",
                    "description": "Outdoor gear catalog, orders, returns, and exchanges",
                },
                {
                    "type": "mcp",
                    "url": f"{base}/mcp",
                    "description": "Product search, order lookup, and item exchanges over MCP",
                },
            ],
            "web": {
                "browser_session_endpoint": f"{base}/poppy/browser-session",
                "browser_sign_in_code_endpoint": f"{base}/poppy/browser-sign-in/code",
                "storefront_url": f"{base}/shop",
                "unscoped": False,
            },
            "tasks": {
                "endpoint": f"{base}/poppy/tasks",
            },
            "extensions": {
                "operations": [
                    {
                        "version": "3",
                        "endpoint": f"{base}/poppy/operations",
                    }
                ],
                "disclosures": [{"version": "1"}],
                "ucp": [
                    {
                        "version": "1",
                        "checkout_endpoint": f"{base}/ucp/checkout",
                    }
                ],
                "mediated-sign-in": [
                    {
                        "version": "1",
                        "endpoint": f"{base}/oauth/mediated-sign-in",
                        "fields": [
                            {"name": "email", "label": "Email", "secret": False},
                            {"name": "password", "label": "Password", "secret": True},
                        ],
                        "scopes": list(MEDIATED_ALLOWED_SCOPES),
                    }
                ],
            },
        }
        return JSONResponse(doc)

    app.include_router(create_oauth_router(company_state, base_url, mount_prefix))
    app.include_router(create_openapi_router(company_state, base_url, mount_prefix))
    app.include_router(create_mcp_router(company_state, base_url, mount_prefix))
    app.include_router(create_conversations_router(company_state, base_url, mount_prefix))
    app.include_router(create_web_router(company_state, base_url, mount_prefix))

    return app


def main() -> None:
    """Run Manzanita Supply standalone with uvicorn."""
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8001"))
    base_url = os.environ.get("MOCK_COMPANY_BASE_URL", "")
    mount_prefix = os.environ.get("MOCK_COMPANY_MOUNT_PREFIX", "")
    app = create_mock_company_app(base_url=base_url, mount_prefix=mount_prefix)
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    main()
