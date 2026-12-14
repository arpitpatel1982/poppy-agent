# Poppy Agent — Architecture & Interface Contract

This document defines the shared boundaries and Python interfaces for **poppy-agent**, a competitive, AGPL-3.0 open-source Personal Agent implementing **Personal Agent Protocol (Poppy) v1.0**.

Authoritative protocol specifications are stored verbatim in `docs/spec/`:
- `docs/spec/poppy-1.0-spec.md` — Core Poppy v1.0 specification
- `docs/spec/ext-operations.md` — Operations extension (exact-terms user/agent approvals)
- `docs/spec/ext-disclosures.md` — Disclosures extension
- `docs/spec/ext-ucp.md` — UCP checkout extension
- `docs/spec/ext-mediated-sign-in.md` — Mediated Sign-In extension

## Workspace Layout & Package Ownership

1. **`packages/poppy-sdk/`** (`poppy_sdk`) — Core Poppy v1.0 Python SDK & CLI
   - Installable Python package (`packages/poppy-sdk/pyproject.toml`)
   - Modules:
     - `poppy_sdk.models` — Pydantic v2 models for discovery, OAuth metadata, sessions, conversations, operations, disclosures, UCP, mediated sign-in
     - `poppy_sdk.crypto` — ES256/EdDSA keypair management, JWK/JWKS export, pairwise per-company user ID derivation (HMAC-SHA256, zero PII), `private_key_jwt` client assertions, DPoP proofs
     - `poppy_sdk.discovery` — `DiscoveryClient` (`discover(base_url)` -> `DiscoveredCompany`, fetching `/.well-known/poppy.json`, `/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`, issuer & resource validation, `Poppy-Extensions` negotiation)
     - `poppy_sdk.session` — `SessionManager`, `PoppySession`, signed `Poppy-Session` header generation & `verify_session_header(...)`
     - `poppy_sdk.oauth` — `OAuthClient` (Direct Sign-In with PKCE S256 + state + `prompt=consent` + RFC 9207 `iss` + RFC 8707 `resource`, Device Sign-In RFC 8628, token refresh, RFC 7009 revocation, Mediated Sign-In extension)
     - `poppy_sdk.interfaces.openapi` — `OpenAPIClient` (schema fetch, session-signed + Bearer/DPoP calls, `Idempotency-Key`, Operations approval detection)
     - `poppy_sdk.interfaces.mcp` — `MCPClient` (JSON-RPC 2.0 `initialize`, `tools/list`, `tools/call` with Poppy session + OAuth headers + Operations extension)
     - `poppy_sdk.interfaces.conversations` — `ConversationsClient` (create/send/stream `/poppy/conversations`, human/AI speaker attribution, handoff, Direct Conversations, sign-in challenges, close)
     - `poppy_sdk.interfaces.web_browsing` — `WebBrowsingClient` (one-time-code browser sign-in flow, cookie session join, no-browse policy enforcement)
     - `poppy_sdk.extensions.operations` — Operations approval parsing, exact-terms `user`/`agent` approval & decline builders
     - `poppy_sdk.extensions.disclosures` — Disclosure extraction & formatting
     - `poppy_sdk.extensions.ucp` — UCP checkout extension models & helpers
     - `poppy_sdk.cli` — `poppy` CLI entrypoint (`discover`, `auth`, `chat`, `inspect`, `conformance`)

2. **`packages/poppy-mock-company/`** (`poppy_mock_company`) — Full Poppy v1.0 Mock Company Server ("Manzanita Supply")
   - Installable Python package (`packages/poppy-mock-company/pyproject.toml`)
   - Entrypoint: `poppy_mock_company.app:create_mock_company_app(base_url: str = "", mount_prefix: str = "") -> FastAPI`
   - Exposes:
     - `GET /.well-known/poppy.json`
     - `GET /.well-known/oauth-protected-resource`
     - `GET /.well-known/oauth-authorization-server`
     - OAuth 2.0: `GET/POST /oauth/authorize` (interactive HTML sign-in & scope consent page), `POST /oauth/token`, `POST /oauth/device_authorization`, `POST /oauth/revoke`, `POST /oauth/mediated-sign-in`
     - OpenAPI: `GET /openapi.json`, `GET /api/products`, `GET /api/orders`, `POST /api/orders/{order_id}/return` (returns Operations approval request until approved!)
     - MCP: `POST /mcp` (JSON-RPC 2.0: `initialize`, `tools/list`, `tools/call` for `search_catalog`, `list_orders`, `initiate_exchange`)
     - Company Agent Conversations: `POST /poppy/conversations`, `POST /poppy/conversations/{conv_id}/messages`, `GET /poppy/conversations/{conv_id}/events` (polling & SSE), `POST /poppy/conversations/{conv_id}/close`
     - Web Browsing: `POST /poppy/browser-sign-in/code`, `GET /poppy/browser-sign-in/redeem`, `GET /shop`, `GET /account/orders`
   - Also **`tests/conformance/`** — Automated end-to-end conformance & integration test suite running `poppy_sdk` against `poppy_mock_company`.

3. **`artifacts/poppy-agent/`** — FastAPI Agent Runtime & React Web UI (Replit Registered Artifact)
   - `artifacts/poppy-agent/backend/` — FastAPI server serving:
     - Agent API under `/api/...`
     - Agent Client Metadata at `/.well-known/oauth-client.json` and `/.well-known/jwks.json`
     - Mounted Mock Company (Manzanita Supply) at `/mock-company`
     - Built React frontend static files at `/` (from `artifacts/poppy-agent/frontend/dist`)
   - `artifacts/poppy-agent/frontend/` — Vite + React + TypeScript + Tailwind CSS UI
   - Runs on `PORT` env var (default `8000`) via `uvicorn`.

## Shared Conventions
- Python 3.13+, strict type annotations, Pydantic v2, `httpx.AsyncClient` for all HTTP calls.
- All code licensed under **GNU AGPL-3.0-or-later**.
- Never hardcode secrets or log raw access tokens/passwords in production logs.
- Every package must have passing `pytest` tests and clean imports without circular dependencies.
