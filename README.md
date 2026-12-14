# Poppy Agent (`poppy-agent`)

An open-source, self-hostable **Personal Agent** and Python SDK implementing the **[Personal Agent Protocol (Poppy) v1.0](https://personalagentprotocol.org/)**.

Poppy gives users and companies a structured middle ground between blocking agents altogether and handing over raw account passwords. Users sign in on a company's own OAuth page with scoped permissions, while the agent communicates across APIs, MCP servers, company agent conversations, and web pages inside a single cryptographically signed pairwise session.

---

## What's Included

| Component | Path | Description |
| --- | --- | --- |
| **Poppy v1.0 Python SDK & CLI** | `packages/poppy-sdk/` | Reusable Python 3.11+ library (`poppy_sdk`) + `poppy` CLI for discovery, pairwise signed sessions, OAuth 2.0, all 4 protocol interfaces, and extensions |
| **Mock Company Testbench** | `packages/poppy-mock-company/` | Full Poppy v1.0 mock company server (**Manzanita Supply**) exposing discovery, OAuth 2.0, OpenAPI, MCP, Conversations, Web Browsing, Operations v3, Disclosures, and UCP |
| **Conformance Test Suite** | `tests/conformance/` | Automated end-to-end protocol conformance tests exercising all 4 interfaces and extensions |
| **Personal Agent Web App** | `artifacts/poppy-agent/` | Interactive **FastAPI + React 19** Personal Agent with live discovery, OAuth consent flows, Operations v3 exact-terms approval dialogs, session/permission management, and Protocol Lab |
| **Protocol Reference Docs** | `docs/spec/` & `docs/ARCHITECTURE.md` | Bundled Poppy v1.0 specification reference and package architecture contract |

---

## Poppy v1.0 Spec Coverage

- **Discovery (§3):** `/.well-known/poppy.json`, RFC 9728 `/.well-known/oauth-protected-resource`, RFC 8414 `/.well-known/oauth-authorization-server`, issuer/resource backlink verification, `Poppy-Version` compatibility, and `Poppy-Extensions` negotiation.
- **Agent Identity & OAuth 2.0 (§4):** OAuth Client ID Metadata Document (`/.well-known/oauth-client.json`), JWKS (`/.well-known/jwks.json`), RFC 7523 `private_key_jwt` assertions, Direct Sign-In (Authorization Code + PKCE S256 + `state` + `prompt=consent` + RFC 9207 `iss` + RFC 8707 `resource`), Device Sign-In (RFC 8628), refresh token rotation, RFC 7009 revocation, incremental scopes, and Mediated Sign-In extension.
- **Signed Pairwise Sessions (§5):** Zero-PII deterministic per-company pairwise User IDs (HMAC-SHA256), per-user ES256 delegated keys (`poppy-delegation+jwt`), per-request `Poppy-Session` JWT signing and verification (`htm`, `htu`, `aud`, `ath`), and DPoP (RFC 9449) support.
- **Four Protocol Interfaces (§6–§8):**
  1. **OpenAPI REST API** (`OpenAPIClient` + `Idempotency-Key` + `Poppy-Approval`)
  2. **MCP Server** (`MCPClient` JSON-RPC 2.0 over HTTP with Poppy headers & `_meta` approvals)
  3. **Company Agent Conversations** (`ConversationsClient` for `/poppy/conversations`, SSE streaming & polling, human/AI speaker attribution, human handoff, Direct Conversations, mid-conversation sign-in challenges)
  4. **Web Browsing** (`WebBrowsingClient` for one-time-code / browser-session cookie joins and `web.disabled` policy enforcement)
- **Extensions:**
  - **Operations v3:** Exact-terms user & agent approvals (`Poppy-Approval` RFC 9651 header, MCP `_meta`, Conversation extension, Website endpoint) and declines.
  - **Disclosures v1:** Structured message disclosure extraction and rendering.
  - **UCP v1:** Universal Commerce Protocol checkout profile and session helpers.

---

## Quickstart

### Prerequisites
- Python 3.11+ (tested on 3.13) and [`uv`](https://docs.astral.sh/uv/)
- Node.js 20+ (tested on 24) and [`pnpm`](https://pnpm.io/)

### 1. Install Python packages & run the full test suite

```bash
uv venv .venv
uv pip install --python .venv/bin/python \
  -e packages/poppy-sdk \
  -e packages/poppy-mock-company \
  -e artifacts/poppy-agent/backend \
  pytest pytest-asyncio ruff

.venv/bin/pytest -v
```

### 2. Build the React UI & start the Personal Agent web app

```bash
cd artifacts/poppy-agent/frontend
pnpm install --ignore-workspace
pnpm run build
cd ../../..

PORT=8000 bash artifacts/poppy-agent/start.sh
```

Open `http://localhost:8000` in your browser. **Manzanita Supply** is mounted automatically at `/mock-company` so you can test discovery, Direct OAuth Sign-In, Operations v3 exact-terms approvals, MCP tools, Conversations, and signed-in Web Browsing immediately with zero external accounts.

> **Note on Chat Routing:** The bundled web UI ships with a deterministic, rule-based Poppy v1.0 demo orchestrator (`Poppy Demo Orchestrator (Rule-Based)`) so every protocol flow works offline with no API keys required.

### 3. Use the `poppy` CLI

```bash
.venv/bin/poppy --help
.venv/bin/poppy discover http://localhost:8000/mock-company --allow-http
.venv/bin/poppy inspect http://localhost:8000/mock-company --allow-http
.venv/bin/poppy conformance http://localhost:8000/mock-company --allow-http
```

---

## Security & Privacy

- **Zero-PII Pairwise IDs:** Every company sees a distinct, unlinkable pairwise `sub` derived via HMAC-SHA256.
- **No Raw Token Leakage:** The web runtime and protocol trace inspector redact `Authorization`, `Poppy-Session`, `DPoP`, and credential fields—exposing only claim metadata and configuration status.
- **Explicit Exact-Terms Approvals:** High-impact operations (such as order exchanges with price differences) pause for explicit user approval bound to the exact `operation_id` and `revision`.

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for local development setup, linting, testing, and pull request guidelines.

## License

Licensed under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)**. See [LICENSE](LICENSE) for the full text.
