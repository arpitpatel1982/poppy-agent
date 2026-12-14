"""Rule-based Poppy v1.0 protocol demo orchestrator backed exclusively by `poppy_sdk`.

No simulated or masquerading SDK fallback adapters are used: every protocol flow
requires `poppy_sdk` and raises `DependencyUnavailableError` (HTTP 503) if missing.
Demo chat routing uses deterministic keyword rules (no LLM connected).
"""

from __future__ import annotations

import time
import uuid
from typing import Any
from urllib.parse import urlencode, urlparse

import httpx
from fastapi import FastAPI

from .llm import OpenAIChatRunner, is_openai_configured
from .protocol import (
    DependencyUnavailableError,
    Operation,
    build_conversation_approval_extension,
    build_mcp_approval_meta,
    build_user_approval,
    extract_disclosures,
    format_poppy_approval_header,
    format_poppy_extensions_header,
    generate_pkce_pair,
    generate_state,
    require_poppy_sdk,
)
from .state import (
    AgentRuntimeState,
    AgentSessionRecord,
    ChatMessage,
    DiscoveredCompanyRecord,
    PendingOAuthState,
    PendingOperationRecord,
)

SUPPORTED_EXTENSIONS = {
    "operations": "3",
    "disclosures": "1",
}

ORCHESTRATOR_LABEL = "Poppy Demo Orchestrator (Rule-Based)"


class PoppyOrchestrator:
    """Executes real Poppy v1.0 protocol flows using `poppy_sdk` and deterministic demo rules."""

    def __init__(
        self,
        app: FastAPI,
        state: AgentRuntimeState,
        *,
        mock_company_mounted: bool = False,
    ) -> None:
        self.app = app
        self.state = state
        self.mock_company_mounted = mock_company_mounted

    def _is_local_url(self, url: str, origin: str) -> bool:
        parsed = urlparse(url)
        orig = urlparse(origin)
        if not parsed.scheme:
            return True
        if parsed.netloc == orig.netloc and parsed.path.startswith("/mock-company"):
            return True
        if parsed.hostname in ("localhost", "127.0.0.1", "testserver") and parsed.path.startswith(
            "/mock-company"
        ):
            return True
        return False

    async def traced_request(
        self,
        *,
        interface: str,
        summary: str,
        method: str,
        url: str,
        origin: str,
        headers: dict[str, str] | None = None,
        json_body: Any = None,
        form_body: dict[str, Any] | None = None,
        cookies: dict[str, str] | None = None,
    ) -> httpx.Response:
        """Perform an HTTP request (ASGI loopback for local /mock-company, real HTTP otherwise) and record a redacted trace."""
        req_headers = dict(headers or {})
        start = time.perf_counter()

        if self._is_local_url(url, origin):
            if not self.mock_company_mounted:
                raise DependencyUnavailableError(
                    "poppy_mock_company",
                    "poppy_mock_company is not installed, so /mock-company is unavailable.",
                )
            parsed = urlparse(url)
            base_origin = f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme else origin
            path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
            transport = httpx.ASGITransport(app=self.app)
            async with httpx.AsyncClient(
                transport=transport, base_url=base_origin, follow_redirects=False
            ) as client:
                resp = await client.request(
                    method,
                    path,
                    headers=req_headers,
                    json=json_body,
                    data=form_body,
                    cookies=cookies,
                )
        else:
            async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
                resp = await client.request(
                    method,
                    url,
                    headers=req_headers,
                    json=json_body,
                    data=form_body,
                    cookies=cookies,
                )

        res_body: Any
        ctype = resp.headers.get("content-type", "")
        if "json" in ctype:
            try:
                res_body = resp.json()
            except Exception:
                res_body = resp.text[:1000]
        else:
            res_body = resp.text[:1000] if resp.text else None

        self.state.traces.record(
            interface=interface,
            summary=summary,
            method=method,
            url=url,
            request_headers=req_headers,
            request_body=json_body if json_body is not None else form_body,
            status_code=resp.status_code,
            response_headers=dict(resp.headers),
            response_body=res_body,
            start_time=start,
        )
        return resp

    def _poppy_headers(
        self,
        *,
        company: DiscoveredCompanyRecord,
        session: AgentSessionRecord,
        method: str,
        url: str,
        extra: dict[str, str] | None = None,
    ) -> dict[str, str]:
        require_poppy_sdk()
        sdk_session = self.state.sdk_sessions[session.session_id]
        access_tok = session.access_token if session.signed_in else None
        headers = sdk_session.build_headers(
            method=method,
            url=url,
            access_token=access_tok,
        )
        if company.negotiated_extensions and format_poppy_extensions_header is not None:
            headers["Poppy-Extensions"] = format_poppy_extensions_header(
                company.negotiated_extensions
            )
        if extra:
            headers.update(extra)
        return headers

    async def discover_company(self, base_url: str, origin: str) -> DiscoveredCompanyRecord:
        """Discover /.well-known/poppy.json, RFC 9728 protected resource, and RFC 8414 OAuth metadata."""
        require_poppy_sdk()
        clean = base_url.strip().rstrip("/")
        if clean.startswith("/"):
            clean = f"{origin.rstrip('/')}{clean}"

        poppy_url = f"{clean}/.well-known/poppy.json"
        resp = await self.traced_request(
            interface="discovery",
            summary="Fetch poppy.json discovery document",
            method="GET",
            url=poppy_url,
            origin=origin,
        )
        if resp.status_code != 200:
            raise ValueError(f"Discovery failed at {poppy_url} (HTTP {resp.status_code})")
        poppy_doc = resp.json()

        pr_meta: dict[str, Any] = {}
        pr_resp = await self.traced_request(
            interface="discovery",
            summary="Fetch OAuth protected resource metadata",
            method="GET",
            url=f"{clean}/.well-known/oauth-protected-resource",
            origin=origin,
        )
        if pr_resp.status_code == 200:
            pr_meta = pr_resp.json()

        issuer = (
            (poppy_doc.get("auth") or {}).get("issuer")
            or (pr_meta.get("authorization_servers") or [None])[0]
            or clean
        )

        as_meta: dict[str, Any] = {}
        as_url = f"{issuer.rstrip('/')}/.well-known/oauth-authorization-server"
        as_resp = await self.traced_request(
            interface="discovery",
            summary="Fetch OAuth authorization server metadata",
            method="GET",
            url=as_url,
            origin=origin,
        )
        if as_resp.status_code == 200:
            as_meta = as_resp.json()

        company_exts = poppy_doc.get("extensions") or {}
        negotiated: dict[str, str] = {}
        for ext_name, my_ver in SUPPORTED_EXTENSIONS.items():
            entries = company_exts.get(ext_name) or []
            if any(str(e.get("version")) == my_ver for e in entries if isinstance(e, dict)):
                negotiated[ext_name] = my_ver

        apis = poppy_doc.get("apis") or []
        openapi_api = next((a for a in apis if a.get("type") == "openapi"), None)
        mcp_api = next((a for a in apis if a.get("type") == "mcp"), None)
        agent_protocols = (poppy_doc.get("agent") or {}).get("protocols") or []
        poppy_agent_proto = next((p for p in agent_protocols if p.get("type") == "poppy"), None)
        web_cfg = poppy_doc.get("web") or {}

        org = poppy_doc.get("organization") or {}
        company_name = org.get("name") or urlparse(clean).netloc or "Unknown Company"
        company_id = (
            "manzanita-supply" if "/mock-company" in clean else f"cmp_{uuid.uuid4().hex[:8]}"
        )
        for cid, existing in self.state.companies.items():
            if existing.base_url.rstrip("/") == clean:
                company_id = cid
                break

        record = DiscoveredCompanyRecord(
            company_id=company_id,
            name=company_name,
            base_url=clean,
            domain=org.get("domain") or urlparse(clean).netloc,
            issuer=issuer,
            protocol_version=str(poppy_doc.get("protocol_version", "1.0")),
            poppy_doc=poppy_doc,
            protected_resource_metadata=pr_meta,
            auth_server_metadata=as_meta,
            negotiated_extensions=negotiated,
            interfaces={
                "openapi": openapi_api,
                "mcp": mcp_api,
                "conversations": poppy_agent_proto,
                "web_browsing": web_cfg if web_cfg.get("browser_session_endpoint") else None,
            },
        )
        self.state.companies[company_id] = record
        self.state.get_or_create_session(record, origin)
        return record

    async def ensure_manzanita(self, origin: str) -> DiscoveredCompanyRecord:
        require_poppy_sdk()
        if not self.mock_company_mounted:
            raise DependencyUnavailableError(
                "poppy_mock_company",
                "poppy_mock_company is not installed. Install packages/poppy-mock-company to run Manzanita Supply.",
            )
        if "manzanita-supply" in self.state.companies:
            return self.state.companies["manzanita-supply"]
        return await self.discover_company(f"{origin.rstrip('/')}/mock-company", origin)

    def start_direct_oauth(
        self,
        *,
        company: DiscoveredCompanyRecord,
        scopes: list[str],
        origin: str,
    ) -> dict[str, Any]:
        """Prepare OAuth 2.0 Direct Sign-In URL using `poppy_sdk.oauth` PKCE S256 & state."""
        require_poppy_sdk()
        assert generate_pkce_pair is not None and generate_state is not None
        auth_endpoint = company.auth_server_metadata.get(
            "authorization_endpoint", f"{company.base_url}/oauth/authorize"
        )
        verifier, challenge = generate_pkce_pair()
        state_val = generate_state()
        redirect_uri = self.state.identity.redirect_uri(origin)
        client_id = self.state.identity.client_id(origin)

        self.state.pending_oauth[state_val] = PendingOAuthState(
            state=state_val,
            company_id=company.company_id,
            code_verifier=verifier,
            requested_scopes=scopes,
            redirect_uri=redirect_uri,
        )

        params = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": " ".join(scopes),
            "state": state_val,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "prompt": "consent",
        }
        return {
            "authorization_url": f"{auth_endpoint}?{urlencode(params)}",
            "state": state_val,
            "company_id": company.company_id,
            "company_name": company.name,
            "scopes": scopes,
            "scope_descriptions": (company.poppy_doc.get("auth") or {}).get("scopes") or {},
            "scope_hints": (company.poppy_doc.get("auth") or {}).get("scope_hints") or {},
        }

    async def complete_oauth_callback(
        self,
        *,
        code: str,
        state_val: str,
        iss: str | None,
        origin: str,
    ) -> AgentSessionRecord:
        require_poppy_sdk()
        pending = self.state.pending_oauth.pop(state_val, None)
        if not pending:
            raise ValueError("Unknown or expired OAuth state")
        company = self.state.companies.get(pending.company_id)
        if not company:
            raise ValueError("Company not found for OAuth state")

        if iss and iss.rstrip("/") != company.issuer.rstrip("/"):
            raise ValueError(f"Issuer mismatch: expected {company.issuer}, got {iss}")

        token_endpoint = company.auth_server_metadata.get(
            "token_endpoint", f"{company.base_url}/oauth/token"
        )
        client_assertion = self.state.identity.create_client_assertion(
            company.issuer, origin=origin
        )
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": pending.redirect_uri,
            "code_verifier": pending.code_verifier,
            "client_id": self.state.identity.client_id(origin),
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": client_assertion,
        }
        resp = await self.traced_request(
            interface="oauth",
            summary=f"Exchange OAuth authorization code at {company.name}",
            method="POST",
            url=token_endpoint,
            origin=origin,
            form_body=form,
        )
        if resp.status_code != 200:
            raise ValueError(f"Token exchange failed (HTTP {resp.status_code}): {resp.text}")

        data = resp.json()
        session = self.state.get_or_create_session(company, origin)
        session.signed_in = True
        session.access_token = data["access_token"]
        session.refresh_token = data.get("refresh_token")
        session.token_type = data.get("token_type", "Bearer")
        scope_str = data.get("scope") or " ".join(pending.requested_scopes)
        session.granted_scopes = [s for s in scope_str.split() if s]
        session.expires_at = time.time() + int(data.get("expires_in", 3600))
        return session

    async def mediated_sign_in(
        self,
        *,
        company: DiscoveredCompanyRecord,
        credentials: dict[str, str],
        scopes: list[str],
        origin: str,
    ) -> AgentSessionRecord:
        require_poppy_sdk()
        token_endpoint = company.auth_server_metadata.get(
            "token_endpoint", f"{company.base_url}/oauth/token"
        )
        client_assertion = self.state.identity.create_client_assertion(
            company.issuer, origin=origin
        )
        form: dict[str, Any] = {
            "grant_type": "https://personalagentprotocol.org/grant/mediated-sign-in",
            "scope": " ".join(scopes),
            "client_id": self.state.identity.client_id(origin),
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": client_assertion,
            **credentials,
        }
        resp = await self.traced_request(
            interface="oauth",
            summary=f"Mediated Sign-In grant at {company.name}",
            method="POST",
            url=token_endpoint,
            origin=origin,
            form_body=form,
        )
        if resp.status_code != 200:
            raise ValueError(f"Mediated Sign-In failed (HTTP {resp.status_code}): {resp.text}")
        data = resp.json()
        session = self.state.get_or_create_session(company, origin)
        session.signed_in = True
        session.access_token = data["access_token"]
        session.refresh_token = data.get("refresh_token")
        session.token_type = data.get("token_type", "Bearer")
        scope_str = data.get("scope") or " ".join(scopes)
        session.granted_scopes = [s for s in scope_str.split() if s]
        session.expires_at = time.time() + int(data.get("expires_in", 3600))
        return session

    async def refresh_session(self, session: AgentSessionRecord, origin: str) -> AgentSessionRecord:
        require_poppy_sdk()
        company = self.state.companies[session.company_id]
        if not session.refresh_token:
            raise ValueError("Session has no refresh token")
        token_endpoint = company.auth_server_metadata.get(
            "token_endpoint", f"{company.base_url}/oauth/token"
        )
        client_assertion = self.state.identity.create_client_assertion(
            company.issuer, origin=origin
        )
        resp = await self.traced_request(
            interface="oauth",
            summary=f"Refresh access token at {company.name}",
            method="POST",
            url=token_endpoint,
            origin=origin,
            form_body={
                "grant_type": "refresh_token",
                "refresh_token": session.refresh_token,
                "client_id": self.state.identity.client_id(origin),
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": client_assertion,
            },
        )
        if resp.status_code != 200:
            raise ValueError(f"Token refresh failed (HTTP {resp.status_code})")
        data = resp.json()
        session.access_token = data["access_token"]
        if data.get("refresh_token"):
            session.refresh_token = data["refresh_token"]
        session.expires_at = time.time() + int(data.get("expires_in", 3600))
        session.signed_in = True
        return session

    async def revoke_session(self, session: AgentSessionRecord, origin: str) -> AgentSessionRecord:
        require_poppy_sdk()
        company = self.state.companies[session.company_id]
        revoke_endpoint = company.auth_server_metadata.get(
            "revocation_endpoint", f"{company.base_url}/oauth/revoke"
        )
        token_to_revoke = session.refresh_token or session.access_token
        if token_to_revoke:
            client_assertion = self.state.identity.create_client_assertion(
                company.issuer, origin=origin
            )
            await self.traced_request(
                interface="oauth",
                summary=f"Revoke refresh token at {company.name} (RFC 7009)",
                method="POST",
                url=revoke_endpoint,
                origin=origin,
                form_body={
                    "token": token_to_revoke,
                    "token_type_hint": "refresh_token",
                    "client_id": self.state.identity.client_id(origin),
                    "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                    "client_assertion": client_assertion,
                },
            )
        session.signed_in = False
        session.access_token = None
        session.refresh_token = None
        session.granted_scopes = []
        session.expires_at = None
        return session

    async def call_openapi(
        self,
        *,
        company: DiscoveredCompanyRecord,
        method: str,
        path: str,
        origin: str,
        body: Any = None,
        approval_header: str | None = None,
    ) -> dict[str, Any]:
        session = self.state.get_or_create_session(company, origin)
        url = path if path.startswith("http") else f"{company.base_url}/{path.lstrip('/')}"
        extra: dict[str, str] = {}
        if method.upper() in ("POST", "PUT", "PATCH"):
            extra["Idempotency-Key"] = str(uuid.uuid4())
        if approval_header:
            extra["Poppy-Approval"] = approval_header
        headers = self._poppy_headers(
            company=company, session=session, method=method, url=url, extra=extra
        )
        resp = await self.traced_request(
            interface="openapi",
            summary=f"OpenAPI {method.upper()} {path}",
            method=method,
            url=url,
            origin=origin,
            headers=headers,
            json_body=body,
        )
        try:
            payload = resp.json()
        except Exception:
            payload = {"raw": resp.text}
        return {"status_code": resp.status_code, "url": url, "body": payload}

    async def call_mcp(
        self,
        *,
        company: DiscoveredCompanyRecord,
        rpc_method: str,
        params: dict[str, Any] | None,
        origin: str,
    ) -> dict[str, Any]:
        session = self.state.get_or_create_session(company, origin)
        mcp_info = company.interfaces.get("mcp") or {}
        url = mcp_info.get("url") or f"{company.base_url}/mcp"
        headers = self._poppy_headers(
            company=company, session=session, method="POST", url=url
        )
        rpc_payload = {
            "jsonrpc": "2.0",
            "id": uuid.uuid4().hex[:8],
            "method": rpc_method,
            "params": params or {},
        }
        resp = await self.traced_request(
            interface="mcp",
            summary=f"MCP {rpc_method}"
            + (f" ({params.get('name')})" if params and params.get("name") else ""),
            method="POST",
            url=url,
            origin=origin,
            headers=headers,
            json_body=rpc_payload,
        )
        try:
            payload = resp.json()
        except Exception:
            payload = {"raw": resp.text}
        return {"status_code": resp.status_code, "url": url, "body": payload}

    async def call_conversation(
        self,
        *,
        company: DiscoveredCompanyRecord,
        action: str,
        origin: str,
        conversation_id: str | None = None,
        text: str | None = None,
        extensions: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        session = self.state.get_or_create_session(company, origin)
        conv_info = company.interfaces.get("conversations") or {}
        endpoint = (
            conv_info.get("endpoint") or f"{company.base_url}/poppy/conversations"
        ).rstrip("/")

        if action == "start" or (action == "send" and not conversation_id):
            url = endpoint
            req_body = {
                "id": f"msg_{uuid.uuid4().hex[:10]}",
                "message": {
                    "author": {"type": "agent"},
                    "text": text or "Hello!",
                    "context": {"locale": "en-US", "user_available": True},
                    **({"extensions": extensions} if extensions else {}),
                },
            }
            headers = self._poppy_headers(
                company=company, session=session, method="POST", url=url
            )
            resp = await self.traced_request(
                interface="conversations",
                summary=f"Start Company Agent conversation at {company.name}",
                method="POST",
                url=url,
                origin=origin,
                headers=headers,
                json_body=req_body,
            )
        elif action == "send":
            url = f"{endpoint}/{conversation_id}/messages"
            req_body = {
                "id": f"msg_{uuid.uuid4().hex[:10]}",
                "message": {
                    "author": {"type": "agent"},
                    "text": text or "",
                    **({"extensions": extensions} if extensions else {}),
                },
            }
            headers = self._poppy_headers(
                company=company, session=session, method="POST", url=url
            )
            resp = await self.traced_request(
                interface="conversations",
                summary=f"Send message to conversation {conversation_id}",
                method="POST",
                url=url,
                origin=origin,
                headers=headers,
                json_body=req_body,
            )
        elif action == "handoff":
            url = f"{endpoint}/{conversation_id}/handoff"
            headers = self._poppy_headers(
                company=company, session=session, method="POST", url=url
            )
            resp = await self.traced_request(
                interface="conversations",
                summary=f"Request human specialist handoff ({conversation_id})",
                method="POST",
                url=url,
                origin=origin,
                headers=headers,
                json_body={"id": f"hnd_{uuid.uuid4().hex[:10]}"},
            )
        elif action == "close":
            url = f"{endpoint}/{conversation_id}/close"
            headers = self._poppy_headers(
                company=company, session=session, method="POST", url=url
            )
            resp = await self.traced_request(
                interface="conversations",
                summary=f"Close conversation {conversation_id}",
                method="POST",
                url=url,
                origin=origin,
                headers=headers,
                json_body={"id": f"cls_{uuid.uuid4().hex[:10]}"},
            )
        else:
            url = f"{endpoint}/{conversation_id}/events"
            headers = self._poppy_headers(
                company=company, session=session, method="GET", url=url
            )
            resp = await self.traced_request(
                interface="conversations",
                summary=f"Read conversation events ({conversation_id})",
                method="GET",
                url=url,
                origin=origin,
                headers=headers,
            )

        try:
            payload = resp.json()
        except Exception:
            payload = {"raw": resp.text}
        if isinstance(payload, dict) and payload.get("conversation_id"):
            self.state.active_conversations[company.company_id] = payload["conversation_id"]
        return {"status_code": resp.status_code, "url": url, "body": payload}

    async def browser_sign_in(
        self,
        *,
        company: DiscoveredCompanyRecord,
        origin: str,
        target: str = "orders",
    ) -> dict[str, Any]:
        session = self.state.get_or_create_session(company, origin)
        url = f"{company.base_url}/poppy/browser-sign-in/code"
        headers = self._poppy_headers(
            company=company, session=session, method="POST", url=url
        )
        resp = await self.traced_request(
            interface="web_browsing",
            summary=f"Mint one-time browser sign-in code at {company.name}",
            method="POST",
            url=url,
            origin=origin,
            headers=headers,
            json_body={"target": target},
        )
        try:
            payload = resp.json()
        except Exception:
            payload = {"raw": resp.text}
        if resp.status_code == 200 and isinstance(payload, dict) and payload.get("redeem_url"):
            sep = "&" if "?" in payload["redeem_url"] else "?"
            payload["open_url"] = f"{payload['redeem_url']}{sep}target={target}"
        return {"status_code": resp.status_code, "url": url, "body": payload}

    def _register_operation(
        self,
        *,
        op: dict[str, Any],
        company: DiscoveredCompanyRecord,
        interface: str,
        request_context: dict[str, Any],
    ) -> PendingOperationRecord:
        rec = PendingOperationRecord(
            operation_id=op["operation_id"],
            revision=op["revision"],
            company_id=company.company_id,
            company_name=company.name,
            interface=interface,
            summary=op.get("summary", ""),
            terms=op.get("terms") or {},
            expires_at=op.get("expires_at"),
            status="pending",
            request_context=request_context,
        )
        self.state.pending_operations[rec.operation_id] = rec
        return rec

    async def approve_operation(
        self, operation_id: str, origin: str, input_type: str = "tap"
    ) -> dict[str, Any]:
        require_poppy_sdk()
        assert build_user_approval is not None
        assert format_poppy_approval_header is not None
        assert build_mcp_approval_meta is not None
        assert build_conversation_approval_extension is not None

        op_rec = self.state.pending_operations.get(operation_id)
        if not op_rec:
            raise ValueError(f"Operation {operation_id} not found")
        company = self.state.companies[op_rec.company_id]

        assert Operation is not None
        sdk_operation = Operation(
            operation_id=op_rec.operation_id,
            revision=op_rec.revision,
            terms=op_rec.terms,
            expires_at=op_rec.expires_at or "",
            summary=op_rec.summary,
        )
        approval = build_user_approval(
            sdk_operation,
            input_type=input_type,
        )

        if op_rec.interface == "openapi":
            approval_hdr = format_poppy_approval_header(approval)
            res = await self.call_openapi(
                company=company,
                method=op_rec.request_context.get("method", "POST"),
                path=op_rec.request_context.get("path", "/api/orders/ord_7Hk2/return"),
                origin=origin,
                body=op_rec.request_context.get("body"),
                approval_header=approval_hdr,
            )
            op_rec.status = "approved"
            op_rec.result = res["body"]
        elif op_rec.interface == "mcp":
            res = await self.call_mcp(
                company=company,
                rpc_method="tools/call",
                params={
                    "name": op_rec.request_context.get("tool_name", "initiate_exchange"),
                    "arguments": op_rec.request_context.get("arguments", {}),
                    "_meta": build_mcp_approval_meta(approval),
                },
                origin=origin,
            )
            op_rec.status = "approved"
            op_rec.result = res["body"]
        else:
            conv_id = op_rec.request_context.get("conversation_id")
            res = await self.call_conversation(
                company=company,
                action="send",
                origin=origin,
                conversation_id=conv_id,
                text="The user approved the exact operation terms.",
                extensions=build_conversation_approval_extension(approval),
            )
            op_rec.status = "approved"
            op_rec.result = res["body"]

        for msg in self.state.chat_history:
            if msg.operation_card and msg.operation_card.get("operation_id") == operation_id:
                msg.operation_card["status"] = "approved"

        confirm_msg = ChatMessage(
            role="company",
            author_type="agent",
            author_name=f"{company.name} (Verified Execution)",
            company_id=company.company_id,
            company_name=company.name,
            text=(
                f"Exact-terms approval ({op_rec.operation_id} / rev {op_rec.revision}) verified and executed "
                f"by {company.name}."
            ),
            data_card={"title": "Executed Operation Result", "kind": "kv", "data": op_rec.result},
        )
        self.state.chat_history.append(confirm_msg)
        return {"operation": op_rec.model_dump(), "message": confirm_msg.model_dump()}

    def decline_operation(self, operation_id: str) -> dict[str, Any]:
        op_rec = self.state.pending_operations.get(operation_id)
        if not op_rec:
            raise ValueError(f"Operation {operation_id} not found")
        op_rec.status = "declined"
        for msg in self.state.chat_history:
            if msg.operation_card and msg.operation_card.get("operation_id") == operation_id:
                msg.operation_card["status"] = "declined"
        msg = ChatMessage(
            role="assistant",
            author_type="agent",
            author_name=ORCHESTRATOR_LABEL,
            company_id=op_rec.company_id,
            company_name=op_rec.company_name,
            text=f"Declined operation {op_rec.operation_id}. No approval was sent and {op_rec.company_name} performed no action.",
        )
        self.state.chat_history.append(msg)
        return {"operation": op_rec.model_dump(), "message": msg.model_dump()}

    async def handle_chat_message(self, user_text: str, origin: str) -> list[ChatMessage]:
        """Route chat through OpenAI tool-calling when OPENAI_API_KEY is configured, else deterministic rule-based demo."""
        require_poppy_sdk()
        user_msg = ChatMessage(
            role="user",
            author_type="human",
            author_name="You",
            text=user_text,
        )
        self.state.chat_history.append(user_msg)
        if is_openai_configured():
            runner = OpenAIChatRunner(self)
            return await runner.run_turn(user_text, origin)
        lower = user_text.lower()

        company = await self.ensure_manzanita(origin)
        session = self.state.get_or_create_session(company, origin)
        replies: list[ChatMessage] = []

        # Rule 1: Catalog search via MCP (works signed-out)
        if any(
            w in lower for w in ("search", "browse", "catalog", "mcp", "winter gear", "winter jacket")
        ):
            res = await self.call_mcp(
                company=company,
                rpc_method="tools/call",
                params={"name": "search_catalog", "arguments": {"query": "insulated"}},
                origin=origin,
            )
            products = (
                res["body"].get("result", {}).get("structuredContent", {}).get("products", [])
            )
            reply = ChatMessage(
                role="assistant",
                author_type="agent",
                author_name=ORCHESTRATOR_LABEL,
                company_id=company.company_id,
                company_name=company.name,
                text=(
                    f"[Demo rule: MCP search] Queried {company.name}'s MCP server (`search_catalog`) "
                    f"with a signed-out Poppy Session (pairwise User ID `{session.pairwise_user_id}`)."
                ),
                data_card={
                    "title": "Manzanita Supply — MCP Catalog Results",
                    "kind": "products",
                    "items": products,
                },
            )
            self.state.chat_history.append(reply)
            replies.append(reply)
            return replies

        # Rule 2: Browser sign-in / open storefront
        if any(w in lower for w in ("browser", "website", "storefront", "open manzanita")):
            if not session.signed_in or "poppy:browser-sign-in" not in session.granted_scopes:
                oauth_data = self.start_direct_oauth(
                    company=company,
                    scopes=["orders:read", "orders:write", "poppy:browser-sign-in"],
                    origin=origin,
                )
                reply = ChatMessage(
                    role="assistant",
                    author_type="agent",
                    author_name=ORCHESTRATOR_LABEL,
                    company_id=company.company_id,
                    company_name=company.name,
                    text=(
                        f"[Demo rule: Web Browsing] Opening {company.name} signed in requires the "
                        "`poppy:browser-sign-in` scope. Complete Direct Sign-In below:"
                    ),
                    oauth_card=oauth_data,
                )
                self.state.chat_history.append(reply)
                replies.append(reply)
                return replies

            b_res = await self.browser_sign_in(company=company, origin=origin, target="orders")
            open_url = b_res["body"].get("open_url") or f"{company.base_url}/account/orders"
            reply = ChatMessage(
                role="assistant",
                author_type="agent",
                author_name=ORCHESTRATOR_LABEL,
                company_id=company.company_id,
                company_name=company.name,
                text=(
                    f"[Demo rule: Web Browsing] Authorized a one-time browser join code with {company.name}. "
                    "Open the link below to view your orders in a signed-in browser session:"
                ),
                browser_link={
                    "label": "Open Manzanita Supply Orders (Signed-In)",
                    "url": open_url,
                },
            )
            self.state.chat_history.append(reply)
            replies.append(reply)
            return replies

        # Rule 3: Human specialist handoff
        if any(w in lower for w in ("human", "specialist", "representative", "person")):
            conv_id = self.state.active_conversations.get(company.company_id)
            if not conv_id:
                start_res = await self.call_conversation(
                    company=company,
                    action="start",
                    origin=origin,
                    text="The user would like to speak with a human gear specialist.",
                )
                conv_id = start_res["body"].get("conversation_id")
            h_res = await self.call_conversation(
                company=company,
                action="handoff",
                origin=origin,
                conversation_id=conv_id,
            )
            events = h_res["body"].get("events") or []
            company_evt = next(
                (
                    e["message"]
                    for e in reversed(events)
                    if e.get("message", {}).get("role") == "company"
                ),
                None,
            )
            disclosures = (
                [d.text for d in extract_disclosures(company_evt)]
                if company_evt and extract_disclosures is not None
                else []
            )
            author = (company_evt or {}).get("author") or {"type": "human", "name": "Human Specialist"}
            reply = ChatMessage(
                role="company",
                author_type=author.get("type", "human"),
                author_name=author.get("name", "Human Specialist"),
                company_id=company.company_id,
                company_name=company.name,
                text=(company_evt or {}).get(
                    "text", "Connected to a human specialist at Manzanita Supply."
                ),
                disclosures=disclosures,
            )
            self.state.chat_history.append(reply)
            replies.append(reply)
            return replies

        # Rule 4: Show orders via OpenAPI
        if any(w in lower for w in ("order", "orders", "purchase", "bought")) and not any(
            w in lower for w in ("return", "exchange", "warmer")
        ):
            if not session.signed_in or "orders:read" not in session.granted_scopes:
                oauth_data = self.start_direct_oauth(
                    company=company,
                    scopes=["orders:read", "orders:write", "poppy:browser-sign-in"],
                    origin=origin,
                )
                reply = ChatMessage(
                    role="assistant",
                    author_type="agent",
                    author_name=ORCHESTRATOR_LABEL,
                    company_id=company.company_id,
                    company_name=company.name,
                    text=(
                        f"[Demo rule: OpenAPI orders] Checking {company.name} orders requires `orders:read`. "
                        "Approve OAuth Direct Sign-In below:"
                    ),
                    oauth_card=oauth_data,
                )
                self.state.chat_history.append(reply)
                replies.append(reply)
                return replies

            res = await self.call_openapi(
                company=company, method="GET", path="/api/orders", origin=origin
            )
            orders = res["body"].get("orders", [])
            reply = ChatMessage(
                role="assistant",
                author_type="agent",
                author_name=ORCHESTRATOR_LABEL,
                company_id=company.company_id,
                company_name=company.name,
                text=f"[Demo rule: OpenAPI orders] Retrieved {len(orders)} orders from {company.name}.",
                data_card={
                    "title": "Manzanita Supply — Your Orders",
                    "kind": "orders",
                    "items": orders,
                },
            )
            self.state.chat_history.append(reply)
            replies.append(reply)
            return replies

        # Rule 5: Return / exchange rain jacket for something warmer (Operations v3)
        if any(w in lower for w in ("return", "exchange", "warmer", "jacket")):
            if not session.signed_in or "orders:write" not in session.granted_scopes:
                oauth_data = self.start_direct_oauth(
                    company=company,
                    scopes=["orders:read", "orders:write", "poppy:browser-sign-in"],
                    origin=origin,
                )
                reply = ChatMessage(
                    role="assistant",
                    author_type="agent",
                    author_name=ORCHESTRATOR_LABEL,
                    company_id=company.company_id,
                    company_name=company.name,
                    text=(
                        f"[Demo rule: Operations v3 exchange] Discovered {company.name} "
                        f"(Poppy v{company.protocol_version}). Approve OAuth Direct Sign-In to initiate an exchange:"
                    ),
                    oauth_card=oauth_data,
                )
                self.state.chat_history.append(reply)
                replies.append(reply)
                return replies

            api_res = await self.call_openapi(
                company=company,
                method="POST",
                path="/api/orders/ord_7Hk2/return",
                origin=origin,
                body={"item_id": "itm_4Qa", "replacement_sku": "stormline-insulated-m"},
            )
            body = api_res["body"]
            if api_res["status_code"] == 403 and isinstance(body, dict) and body.get("error") == "approval_required":
                op = body["operation"]
                op_rec = self._register_operation(
                    op=op,
                    company=company,
                    interface="openapi",
                    request_context={
                        "method": "POST",
                        "path": "/api/orders/ord_7Hk2/return",
                        "body": {"item_id": "itm_4Qa", "replacement_sku": "stormline-insulated-m"},
                    },
                )
                reply = ChatMessage(
                    role="company",
                    author_type="agent",
                    author_name=f"{company.name} (Operations Extension v3)",
                    company_id=company.company_id,
                    company_name=company.name,
                    text=(
                        f"{company.name} paused the exchange (`HTTP 403 approval_required`) and returned "
                        "the exact terms for your review. No action is taken until you approve this revision:"
                    ),
                    operation_card=op_rec.model_dump(),
                )
                self.state.chat_history.append(reply)
                replies.append(reply)
                return replies

            reply = ChatMessage(
                role="assistant",
                author_type="agent",
                author_name=ORCHESTRATOR_LABEL,
                company_id=company.company_id,
                company_name=company.name,
                text="Exchange response from Manzanita Supply:",
                data_card={"title": "Exchange Response", "kind": "kv", "data": body},
            )
            self.state.chat_history.append(reply)
            replies.append(reply)
            return replies

        # Default rule: forward to Company Agent /poppy/conversations
        conv_id = self.state.active_conversations.get(company.company_id)
        conv_res = await self.call_conversation(
            company=company,
            action="send" if conv_id else "start",
            origin=origin,
            conversation_id=conv_id,
            text=user_text,
        )
        events = conv_res["body"].get("events") or []
        company_evt = next(
            (
                e["message"]
                for e in reversed(events)
                if e.get("message", {}).get("role") == "company"
            ),
            None,
        )
        ext = (company_evt or {}).get("extensions") or {}
        disclosures = (
            [d.text for d in extract_disclosures(company_evt)]
            if company_evt and extract_disclosures is not None
            else []
        )
        op_card = None
        if (ext.get("operations") or {}).get("operation"):
            op_rec = self._register_operation(
                op=ext["operations"]["operation"],
                company=company,
                interface="conversations",
                request_context={"conversation_id": conv_res["body"].get("conversation_id")},
            )
            op_card = op_rec.model_dump()

        author = (company_evt or {}).get("author") or {
            "type": "agent",
            "name": f"{company.name} Agent",
        }
        reply = ChatMessage(
            role="company",
            author_type=author.get("type", "agent"),
            author_name=author.get("name", f"{company.name} Agent"),
            company_id=company.company_id,
            company_name=company.name,
            text=(company_evt or {}).get("text", "No reply received from Company Agent."),
            disclosures=disclosures,
            operation_card=op_card,
        )
        self.state.chat_history.append(reply)
        replies.append(reply)
        return replies
