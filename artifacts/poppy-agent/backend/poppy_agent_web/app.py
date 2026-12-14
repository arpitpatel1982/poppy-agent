"""FastAPI application factory for the Poppy v1.0 Personal Agent Web Runtime."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .llm import get_openai_config, is_openai_configured
from .orchestrator import ORCHESTRATOR_LABEL, PoppyOrchestrator
from .protocol import POPPY_SDK_AVAILABLE, DependencyUnavailableError
from .state import AgentRuntimeState, ChatMessage

try:
    from poppy_mock_company.app import (  # type: ignore[import-not-found]
        create_mock_company_app as _pkg_mock_company_app,
    )

    POPPY_MOCK_COMPANY_AVAILABLE = True
except ImportError:
    _pkg_mock_company_app = None
    POPPY_MOCK_COMPANY_AVAILABLE = False


class DiscoverRequest(BaseModel):
    base_url: str


class OAuthStartRequest(BaseModel):
    company_id: str = "manzanita-supply"
    scopes: list[str] = Field(
        default_factory=lambda: ["orders:read", "orders:write", "poppy:browser-sign-in"]
    )


class MediatedSignInRequest(BaseModel):
    company_id: str = "manzanita-supply"
    email: str
    password: str
    scopes: list[str] = Field(default_factory=lambda: ["orders:read", "orders:write"])


class ChatSendRequest(BaseModel):
    message: str


class OperationDecisionRequest(BaseModel):
    input_type: str = "tap"


class LabOpenAPIRequest(BaseModel):
    company_id: str = "manzanita-supply"
    method: str = "GET"
    path: str = "/api/products"
    body: Any = None
    approval_header: str | None = None


class LabMCPRequest(BaseModel):
    company_id: str = "manzanita-supply"
    method: str = "tools/list"
    params: dict[str, Any] = Field(default_factory=dict)


class LabConversationRequest(BaseModel):
    company_id: str = "manzanita-supply"
    action: str = "start"
    conversation_id: str | None = None
    text: str | None = None
    extensions: dict[str, Any] | None = None


class LabBrowserSignInRequest(BaseModel):
    company_id: str = "manzanita-supply"
    target: str = "orders"


def _request_origin(request: Request) -> str:
    scheme = request.headers.get("x-forwarded-proto", request.url.scheme)
    host = request.headers.get("host", request.url.netloc)
    return f"{scheme}://{host}"


def create_app(frontend_dist: Path | None = None) -> FastAPI:
    app = FastAPI(
        title="Poppy Personal Agent Runtime",
        version="1.0.0",
        description="Open-source Personal Agent runtime implementing Poppy v1.0 (AGPL-3.0-or-later).",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.exception_handler(DependencyUnavailableError)
    async def _dependency_unavailable_handler(
        _request: Request, exc: DependencyUnavailableError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=503,
            content={
                "error": "dependency_unavailable",
                "dependency": exc.dependency,
                "detail": exc.detail,
            },
        )

    state = AgentRuntimeState()
    mock_mounted = False

    # Mount the real Manzanita Supply mock company when installed (no simulated fallback)
    if _pkg_mock_company_app is not None:
        mock_app = _pkg_mock_company_app(mount_prefix="/mock-company")
        app.mount("/mock-company", mock_app)
        mock_mounted = True

    orchestrator = PoppyOrchestrator(
        app=app, state=state, mock_company_mounted=mock_mounted
    )
    app.state.poppy_state = state
    app.state.poppy_orchestrator = orchestrator

    # --- Personal Agent Identity Metadata (Poppy v1.0 §4.1) ---
    @app.get("/.well-known/oauth-client.json")
    async def oauth_client_metadata(request: Request) -> dict[str, Any]:
        return state.identity.client_metadata_document(origin=_request_origin(request))

    @app.get("/.well-known/jwks.json")
    async def jwks_metadata() -> dict[str, Any]:
        return state.identity.jwks_document()

    # --- Health ---
    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        _, _, model_name = get_openai_config()
        openai_ready = is_openai_configured()
        return {
            "status": "ok" if (POPPY_SDK_AVAILABLE and mock_mounted) else "degraded",
            "protocol_version": "1.0",
            "orchestrator_mode": "openai" if openai_ready else "rule_based_demo",
            "llm_model": model_name if openai_ready else None,
            "poppy_sdk_installed": POPPY_SDK_AVAILABLE,
            "poppy_mock_company_installed": mock_mounted,
            "companies_discovered": len(state.companies),
            "active_sessions": len(state.sessions),
        }

    # --- Companies & Discovery ---
    @app.get("/api/companies")
    async def list_companies(request: Request) -> dict[str, Any]:
        origin = _request_origin(request)
        if not state.companies and POPPY_SDK_AVAILABLE and mock_mounted:
            await orchestrator.ensure_manzanita(origin)
        return {
            "companies": [c.model_dump() for c in state.companies.values()],
            "poppy_sdk_installed": POPPY_SDK_AVAILABLE,
            "poppy_mock_company_installed": mock_mounted,
        }

    @app.post("/api/companies/discover")
    async def discover_company(payload: DiscoverRequest, request: Request) -> dict[str, Any]:
        origin = _request_origin(request)
        try:
            record = await orchestrator.discover_company(payload.base_url, origin)
        except DependencyUnavailableError:
            raise
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"company": record.model_dump()}

    # --- OAuth 2.0 Direct Sign-In & Mediated Sign-In ---
    @app.post("/api/oauth/start")
    async def oauth_start(payload: OAuthStartRequest, request: Request) -> dict[str, Any]:
        origin = _request_origin(request)
        if payload.company_id not in state.companies:
            await orchestrator.ensure_manzanita(origin)
        company = state.companies.get(payload.company_id)
        if not company:
            raise HTTPException(status_code=404, detail="Company not found")
        return orchestrator.start_direct_oauth(
            company=company, scopes=payload.scopes, origin=origin
        )

    @app.get("/oauth/callback")
    async def oauth_callback(
        request: Request,
        code: str | None = None,
        state_param: str | None = Query(default=None, alias="state"),
        iss: str | None = None,
        error: str | None = None,
    ) -> RedirectResponse:
        origin = _request_origin(request)
        if error:
            state.chat_history.append(
                ChatMessage(
                    role="assistant",
                    author_type="agent",
                    author_name=ORCHESTRATOR_LABEL,
                    text=f"OAuth sign-in was declined or returned an error (`{error}`). Session remains signed out.",
                )
            )
            return RedirectResponse(
                url=f"/?{urlencode({'oauth_status': 'error', 'error': error})}",
                status_code=302,
            )
        if not code or not state_param:
            return RedirectResponse(
                url="/?oauth_status=error&error=missing_code_or_state",
                status_code=302,
            )
        try:
            session = await orchestrator.complete_oauth_callback(
                code=code, state_val=state_param, iss=iss, origin=origin
            )
            state.chat_history.append(
                ChatMessage(
                    role="assistant",
                    author_type="agent",
                    author_name=ORCHESTRATOR_LABEL,
                    company_id=session.company_id,
                    company_name=session.company_name,
                    text=(
                        f"Signed in to {session.company_name} via OAuth 2.0 Direct Sign-In (PKCE S256 + RFC 9207 issuer verified). "
                        f"Granted scopes: {', '.join(session.granted_scopes)}."
                    ),
                )
            )
            return RedirectResponse(
                url=f"/?{urlencode({'oauth_status': 'success', 'company_id': session.company_id})}",
                status_code=302,
            )
        except Exception as exc:
            return RedirectResponse(
                url=f"/?{urlencode({'oauth_status': 'error', 'error': str(exc)})}",
                status_code=302,
            )

    @app.post("/api/oauth/mediated")
    async def oauth_mediated(payload: MediatedSignInRequest, request: Request) -> dict[str, Any]:
        origin = _request_origin(request)
        if payload.company_id not in state.companies:
            await orchestrator.ensure_manzanita(origin)
        company = state.companies.get(payload.company_id)
        if not company:
            raise HTTPException(status_code=404, detail="Company not found")
        try:
            session = await orchestrator.mediated_sign_in(
                company=company,
                credentials={"email": payload.email, "password": payload.password},
                scopes=payload.scopes,
                origin=origin,
            )
        except DependencyUnavailableError:
            raise
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"session": state.session_public_view(session, origin)}

    # --- Sessions & Permissions ---
    @app.get("/api/sessions")
    async def list_sessions(request: Request) -> dict[str, Any]:
        origin = _request_origin(request)
        if not state.companies and POPPY_SDK_AVAILABLE and mock_mounted:
            await orchestrator.ensure_manzanita(origin)
        return {
            "sessions": [
                state.session_public_view(s, origin) for s in state.sessions.values()
            ]
        }

    @app.post("/api/sessions/{session_id}/refresh")
    async def refresh_session(session_id: str, request: Request) -> dict[str, Any]:
        origin = _request_origin(request)
        sess = state.sessions.get(session_id)
        if not sess:
            raise HTTPException(status_code=404, detail="Session not found")
        try:
            updated = await orchestrator.refresh_session(sess, origin)
        except DependencyUnavailableError:
            raise
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"session": state.session_public_view(updated, origin)}

    @app.post("/api/sessions/{session_id}/revoke")
    async def revoke_session(session_id: str, request: Request) -> dict[str, Any]:
        origin = _request_origin(request)
        sess = state.sessions.get(session_id)
        if not sess:
            raise HTTPException(status_code=404, detail="Session not found")
        updated = await orchestrator.revoke_session(sess, origin)
        return {"session": state.session_public_view(updated, origin)}

    # --- Rule-Based Demo Chat ---
    @app.get("/api/chat/history")
    async def chat_history() -> dict[str, Any]:
        return {"messages": [m.model_dump() for m in state.chat_history]}

    @app.post("/api/chat/send")
    async def chat_send(payload: ChatSendRequest, request: Request) -> dict[str, Any]:
        origin = _request_origin(request)
        replies = await orchestrator.handle_chat_message(payload.message, origin)
        return {
            "replies": [r.model_dump() for r in replies],
            "messages": [m.model_dump() for m in state.chat_history],
        }

    @app.post("/api/chat/reset")
    async def chat_reset() -> dict[str, Any]:
        state.chat_history.clear()
        return {"status": "cleared"}

    # --- Operations Extension Exact-Terms Approval / Decline ---
    @app.post("/api/operations/{operation_id}/approve")
    async def approve_operation(
        operation_id: str,
        request: Request,
        payload: OperationDecisionRequest | None = None,
    ) -> dict[str, Any]:
        origin = _request_origin(request)
        try:
            return await orchestrator.approve_operation(
                operation_id,
                origin=origin,
                input_type=(payload.input_type if payload else "tap"),
            )
        except DependencyUnavailableError:
            raise
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/operations/{operation_id}/decline")
    async def decline_operation(operation_id: str) -> dict[str, Any]:
        try:
            return orchestrator.decline_operation(operation_id)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    # --- Protocol Lab ---
    @app.post("/api/lab/openapi")
    async def lab_openapi(payload: LabOpenAPIRequest, request: Request) -> dict[str, Any]:
        origin = _request_origin(request)
        if payload.company_id not in state.companies:
            await orchestrator.ensure_manzanita(origin)
        company = state.companies.get(payload.company_id)
        if not company:
            raise HTTPException(status_code=404, detail="Company not found")
        return await orchestrator.call_openapi(
            company=company,
            method=payload.method,
            path=payload.path,
            origin=origin,
            body=payload.body,
            approval_header=payload.approval_header,
        )

    @app.post("/api/lab/mcp")
    async def lab_mcp(payload: LabMCPRequest, request: Request) -> dict[str, Any]:
        origin = _request_origin(request)
        if payload.company_id not in state.companies:
            await orchestrator.ensure_manzanita(origin)
        company = state.companies.get(payload.company_id)
        if not company:
            raise HTTPException(status_code=404, detail="Company not found")
        return await orchestrator.call_mcp(
            company=company,
            rpc_method=payload.method,
            params=payload.params,
            origin=origin,
        )

    @app.post("/api/lab/conversation")
    async def lab_conversation(
        payload: LabConversationRequest, request: Request
    ) -> dict[str, Any]:
        origin = _request_origin(request)
        if payload.company_id not in state.companies:
            await orchestrator.ensure_manzanita(origin)
        company = state.companies.get(payload.company_id)
        if not company:
            raise HTTPException(status_code=404, detail="Company not found")
        return await orchestrator.call_conversation(
            company=company,
            action=payload.action,
            origin=origin,
            conversation_id=payload.conversation_id,
            text=payload.text,
            extensions=payload.extensions,
        )

    @app.post("/api/lab/browser-signin")
    async def lab_browser_signin(
        payload: LabBrowserSignInRequest, request: Request
    ) -> dict[str, Any]:
        origin = _request_origin(request)
        if payload.company_id not in state.companies:
            await orchestrator.ensure_manzanita(origin)
        company = state.companies.get(payload.company_id)
        if not company:
            raise HTTPException(status_code=404, detail="Company not found")
        return await orchestrator.browser_sign_in(
            company=company, origin=origin, target=payload.target
        )

    # --- Protocol Traces ---
    @app.get("/api/traces")
    async def list_traces(interface: str | None = None, limit: int = 100) -> dict[str, Any]:
        entries = state.traces.list(interface=interface, limit=limit)
        return {"traces": [e.model_dump() for e in entries], "total": len(entries)}

    @app.delete("/api/traces")
    async def clear_traces() -> dict[str, Any]:
        state.traces.clear()
        return {"status": "cleared"}

    # --- Static React Frontend (SPA fallback) ---
    dist_dir = (
        frontend_dist
        if frontend_dist is not None
        else Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"
    )
    if dist_dir.exists() and (dist_dir / "index.html").exists():
        assets_dir = dist_dir / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="frontend-assets")

        @app.get("/{full_path:path}")
        async def spa_fallback(full_path: str) -> FileResponse:
            candidate = dist_dir / full_path
            if full_path and candidate.exists() and candidate.is_file():
                return FileResponse(str(candidate))
            return FileResponse(str(dist_dir / "index.html"))
    else:

        @app.get("/")
        async def dev_root() -> JSONResponse:
            return JSONResponse(
                {
                    "name": "Poppy Personal Agent Runtime",
                    "protocol_version": "1.0",
                    "poppy_sdk_installed": POPPY_SDK_AVAILABLE,
                    "poppy_mock_company_installed": mock_mounted,
                }
            )

    return app
