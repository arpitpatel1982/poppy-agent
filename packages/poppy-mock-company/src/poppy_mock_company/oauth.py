"""OAuth 2.0 Authorization Server & Metadata routes for Manzanita Supply."""

from __future__ import annotations

import base64
import hashlib
import html
import secrets
import time
from urllib.parse import urlencode, urlparse

import jwt
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from poppy_mock_company.data import ALL_SCOPES, DEMO_MFA_USER, DEMO_USER
from poppy_mock_company.state import (
    AuthCodeRecord,
    DeviceCodeRecord,
    MediatedSignInRecord,
    MockCompanyState,
    random_id,
)
from poppy_mock_company.url_helpers import build_url, resolve_base_url

MEDIATED_GRANT_TYPE = "https://personalagentprotocol.org/grant/mediated-sign-in"
DEVICE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code"
MEDIATED_ALLOWED_SCOPES = ["orders:read", "orders:write"]


def _verify_pkce_s256(code_verifier: str, code_challenge: str) -> bool:
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return secrets.compare_digest(computed, code_challenge)


def _extract_client_id_from_assertion(
    form_data: dict[str, str],
    expected_issuer: str,
    state: MockCompanyState,
) -> tuple[str | None, str | None]:
    """Validate optional RFC 7523 private_key_jwt client_assertion if present."""
    client_id = form_data.get("client_id")
    assertion = form_data.get("client_assertion")
    assertion_type = form_data.get("client_assertion_type")

    if assertion:
        if assertion_type and assertion_type != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer":
            return None, "invalid_client"
        try:
            header = jwt.get_unverified_header(assertion)
            claims = jwt.decode(assertion, options={"verify_signature": False})
        except jwt.InvalidTokenError:
            return None, "invalid_client"

        iss = claims.get("iss")
        sub = claims.get("sub")
        aud = claims.get("aud")
        exp = claims.get("exp")
        iat = claims.get("iat")
        if not iss or iss != sub:
            return None, "invalid_client"
        if client_id and client_id != iss:
            return None, "invalid_client"
        if aud != expected_issuer:
            return None, "invalid_client"
        now = time.time()
        if not isinstance(exp, (int, float)) or exp < now - 30:
            return None, "invalid_client"
        if isinstance(iat, (int, float)) and exp - iat > 305:
            return None, "invalid_client"

        # If client JWKS is registered in state.trusted_jwks, cryptographically verify
        if iss in state.trusted_jwks:
            jwks = state.trusted_jwks[iss]
            kid = header.get("kid")
            key_dict = next(
                (k for k in jwks.get("keys", []) if kid is None or k.get("kid") == kid), None
            )
            if key_dict is None:
                return None, "invalid_client"
            try:
                pub = jwt.PyJWK(key_dict).key
                jwt.decode(
                    assertion,
                    pub,
                    algorithms=[header.get("alg", "ES256")],
                    audience=expected_issuer,
                )
            except jwt.InvalidTokenError:
                return None, "invalid_client"
        return str(iss), None

    return client_id, None


def _friendly_client_name(client_id: str) -> str:
    parsed = urlparse(client_id)
    if parsed.netloc:
        return f"Personal Agent ({parsed.netloc})"
    return client_id or "Personal Agent"


def _parse_scopes(scope_str: str | None) -> list[str]:
    if not scope_str:
        return []
    return [s for s in scope_str.strip().split() if s]


def _append_query(url: str, params: dict[str, str]) -> str:
    sep = "&" if "?" in url else "?"
    return f"{url}{sep}{urlencode(params)}"


def create_oauth_router(
    state: MockCompanyState,
    configured_base_url: str = "",
    mount_prefix: str = "",
) -> APIRouter:
    router = APIRouter(tags=["oauth"])

    @router.get("/.well-known/oauth-protected-resource")
    async def oauth_protected_resource(request: Request) -> JSONResponse:
        base = resolve_base_url(request, configured_base_url, mount_prefix)
        return JSONResponse(
            {
                "resource": base,
                "authorization_servers": [base],
                "scopes_supported": list(ALL_SCOPES.keys()),
            }
        )

    @router.get("/.well-known/oauth-protected-resource/mcp")
    @router.get("/mcp/.well-known/oauth-protected-resource")
    async def mcp_protected_resource(request: Request) -> JSONResponse:
        base = resolve_base_url(request, configured_base_url, mount_prefix)
        return JSONResponse(
            {
                "resource": f"{base}/mcp",
                "authorization_servers": [base],
                "scopes_supported": ["orders:read", "orders:write"],
            }
        )

    @router.get("/.well-known/oauth-authorization-server")
    async def oauth_authorization_server(request: Request) -> JSONResponse:
        base = resolve_base_url(request, configured_base_url, mount_prefix)
        return JSONResponse(
            {
                "issuer": base,
                "authorization_endpoint": f"{base}/oauth/authorize",
                "token_endpoint": f"{base}/oauth/token",
                "device_authorization_endpoint": f"{base}/oauth/device_authorization",
                "revocation_endpoint": f"{base}/oauth/revoke",
                "grant_types_supported": [
                    "authorization_code",
                    "refresh_token",
                    DEVICE_GRANT_TYPE,
                    MEDIATED_GRANT_TYPE,
                ],
                "response_types_supported": ["code"],
                "scopes_supported": list(ALL_SCOPES.keys()),
                "protected_resources": [base, f"{base}/mcp"],
                "token_endpoint_auth_methods_supported": ["private_key_jwt", "none"],
                "token_endpoint_auth_signing_alg_values_supported": ["ES256", "PS384"],
                "code_challenge_methods_supported": ["S256"],
                "authorization_response_iss_parameter_supported": True,
            }
        )

    @router.get("/oauth/authorize", response_class=HTMLResponse)
    async def authorize_get(
        request: Request,
        response_type: str = "code",
        client_id: str = "",
        redirect_uri: str = "",
        scope: str = "",
        state_param: str = "",
        code_challenge: str = "",
        code_challenge_method: str = "S256",
        resource: str = "",
        prompt: str = "",
    ) -> HTMLResponse:
        # FastAPI reserves `state` as query param name only if aliased; read from query_params directly
        q = request.query_params
        state_val = q.get("state", state_param)
        requested_scopes = _parse_scopes(scope)
        if response_type != "code" or not client_id or not redirect_uri:
            return HTMLResponse(
                "<h1>Invalid Authorization Request</h1><p>Missing required OAuth parameters.</p>",
                status_code=400,
            )
        if not requested_scopes or any(s not in ALL_SCOPES for s in requested_scopes):
            return HTMLResponse(
                "<h1>Invalid Scope</h1><p>One or more requested scopes are unknown.</p>",
                status_code=400,
            )

        action_url = build_url(request, "/oauth/authorize", configured_base_url, mount_prefix)
        agent_name = html.escape(_friendly_client_name(client_id))

        scope_items_html = "\n".join(
            f"""
            <label class="scope-row">
              <input type="checkbox" name="approved_scopes" value="{html.escape(s)}" checked />
              <div>
                <div class="scope-name">{html.escape(s)}</div>
                <div class="scope-desc">{html.escape(ALL_SCOPES[s])}</div>
              </div>
            </label>
            """
            for s in requested_scopes
        )

        page = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Sign in to Manzanita Supply</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #f4f6f3; color: #1c2820; margin: 0; padding: 32px 16px; }}
    .card {{ max-width: 460px; margin: 0 auto; background: #fff; border: 1px solid #d7dfd8; border-radius: 14px; padding: 28px; box-shadow: 0 8px 24px rgba(20, 40, 28, 0.08); }}
    .brand {{ font-size: 13px; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase; color: #2f6b48; margin-bottom: 6px; }}
    h1 {{ font-size: 22px; margin: 0 0 8px; }}
    .subtitle {{ font-size: 14px; color: #4a5a50; margin: 0 0 20px; line-height: 1.5; }}
    .agent-badge {{ background: #eef5f0; border: 1px solid #cde0d3; border-radius: 8px; padding: 10px 12px; font-size: 13px; margin-bottom: 18px; }}
    .field {{ margin-bottom: 14px; }}
    .field label {{ display: block; font-size: 13px; font-weight: 600; margin-bottom: 5px; }}
    .field input[type="email"], .field input[type="password"] {{ width: 100%; box-sizing: border-box; padding: 10px 12px; border: 1px solid #c5d1c8; border-radius: 8px; font-size: 14px; }}
    .scopes-title {{ font-size: 13px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: #4a5a50; margin: 18px 0 10px; }}
    .scope-row {{ display: flex; gap: 10px; align-items: flex-start; padding: 10px; border: 1px solid #e3eae4; border-radius: 8px; margin-bottom: 8px; cursor: pointer; }}
    .scope-name {{ font-weight: 600; font-size: 14px; font-family: ui-monospace, SFMono-Regular, monospace; }}
    .scope-desc {{ font-size: 12px; color: #526258; margin-top: 2px; }}
    .actions {{ display: flex; gap: 10px; margin-top: 20px; }}
    button {{ flex: 1; padding: 11px 16px; border-radius: 8px; font-size: 14px; font-weight: 600; cursor: pointer; border: none; }}
    .btn-approve {{ background: #245c3c; color: #fff; }}
    .btn-deny {{ background: #eef1ef; color: #2b3830; border: 1px solid #cfd8d1; }}
    .hint {{ font-size: 12px; color: #5b6b61; margin-top: 14px; text-align: center; }}
  </style>
</head>
<body>
  <div class="card">
    <div class="brand">Manzanita Supply</div>
    <h1>Authorize Personal Agent</h1>
    <p class="subtitle">Continue only if you just asked <strong>{agent_name}</strong> to connect to your Manzanita Supply account.</p>
    <div class="agent-badge">Client ID: <code>{html.escape(client_id)}</code></div>
    <form method="post" action="{html.escape(action_url)}">
      <input type="hidden" name="response_type" value="{html.escape(response_type)}" />
      <input type="hidden" name="client_id" value="{html.escape(client_id)}" />
      <input type="hidden" name="redirect_uri" value="{html.escape(redirect_uri)}" />
      <input type="hidden" name="scope" value="{html.escape(scope)}" />
      <input type="hidden" name="state" value="{html.escape(state_val)}" />
      <input type="hidden" name="code_challenge" value="{html.escape(code_challenge)}" />
      <input type="hidden" name="code_challenge_method" value="{html.escape(code_challenge_method)}" />
      <input type="hidden" name="resource" value="{html.escape(resource)}" />

      <div class="field">
        <label for="email">Email</label>
        <input id="email" name="email" type="email" value="{DEMO_USER['email']}" required />
      </div>
      <div class="field">
        <label for="password">Password</label>
        <input id="password" name="password" type="password" value="{DEMO_USER['password']}" required />
      </div>

      <div class="scopes-title">Requested Permissions</div>
      {scope_items_html}

      <div class="actions">
        <button type="submit" name="decision" value="deny" class="btn-deny">Deny</button>
        <button type="submit" name="decision" value="approve" class="btn-approve">Approve Access</button>
      </div>
      <div class="hint">Demo account prefilled: {DEMO_USER['email']} / {DEMO_USER['password']}</div>
    </form>
  </div>
</body>
</html>"""
        return HTMLResponse(page, headers={"Cache-Control": "no-store"})

    @router.post("/oauth/authorize")
    async def authorize_post(request: Request):
        form = await request.form()
        client_id = str(form.get("client_id", ""))
        redirect_uri = str(form.get("redirect_uri", ""))
        scope_raw = str(form.get("scope", ""))
        state_val = str(form.get("state", ""))
        code_challenge = str(form.get("code_challenge", "")) or None
        code_challenge_method = str(form.get("code_challenge_method", "S256")) or None
        resource = str(form.get("resource", "")) or None
        decision = str(form.get("decision", "approve")).lower()
        email = str(form.get("email", DEMO_USER["email"]))
        password = str(form.get("password", DEMO_USER["password"]))

        issuer = resolve_base_url(request, configured_base_url, mount_prefix)

        if not client_id or not redirect_uri:
            return JSONResponse({"error": "invalid_request"}, status_code=400)

        if decision == "deny":
            params = {"error": "access_denied", "iss": issuer}
            if state_val:
                params["state"] = state_val
            return RedirectResponse(_append_query(redirect_uri, params), status_code=302)

        # Verify credentials
        if email != DEMO_USER["email"] or password != DEMO_USER["password"]:
            return HTMLResponse(
                "<h1>Sign-In Failed</h1><p>Invalid Manzanita Supply email or password.</p>",
                status_code=401,
            )

        requested_scopes = _parse_scopes(scope_raw)
        approved_list = [str(v) for v in form.getlist("approved_scopes")]
        granted_scopes = (
            [s for s in approved_list if s in requested_scopes and s in ALL_SCOPES]
            if approved_list
            else [s for s in requested_scopes if s in ALL_SCOPES]
        )

        # Spec 4.7: Poppy sign-in grants at least one scope; zero approved ends as decline
        if not granted_scopes:
            params = {"error": "access_denied", "iss": issuer}
            if state_val:
                params["state"] = state_val
            return RedirectResponse(_append_query(redirect_uri, params), status_code=302)

        code = random_id("ac", 18)
        state.auth_codes[code] = AuthCodeRecord(
            code=code,
            client_id=client_id,
            redirect_uri=redirect_uri,
            scopes=granted_scopes,
            account_id=DEMO_USER["account_id"],
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            resource=resource,
            expires_at=time.time() + 300,
        )

        params = {"code": code, "iss": issuer}
        if state_val:
            params["state"] = state_val
        return RedirectResponse(_append_query(redirect_uri, params), status_code=302)

    @router.post("/oauth/device_authorization")
    async def device_authorization(request: Request) -> JSONResponse:
        form = await _read_form_or_json(request)
        issuer = resolve_base_url(request, configured_base_url, mount_prefix)
        client_id, err = _extract_client_id_from_assertion(form, issuer, state)
        if err or not client_id:
            return JSONResponse({"error": "invalid_client"}, status_code=401)

        requested_scopes = _parse_scopes(form.get("scope"))
        if not requested_scopes or any(s not in ALL_SCOPES for s in requested_scopes):
            return JSONResponse({"error": "invalid_scope"}, status_code=400)

        device_code = random_id("dc", 18)
        part1 = secrets.token_hex(2).upper()
        part2 = secrets.token_hex(2).upper()
        user_code = f"{part1}-{part2}"

        rec = DeviceCodeRecord(
            device_code=device_code,
            user_code=user_code,
            client_id=client_id,
            scopes=requested_scopes,
            expires_at=time.time() + 600,
            interval=1,
        )
        state.device_codes[device_code] = rec
        state.user_code_to_device_code[user_code] = device_code

        verification_uri = build_url(request, "/oauth/device", configured_base_url, mount_prefix)
        return JSONResponse(
            {
                "device_code": device_code,
                "user_code": user_code,
                "verification_uri": verification_uri,
                "verification_uri_complete": f"{verification_uri}?user_code={user_code}",
                "expires_in": 600,
                "interval": rec.interval,
            }
        )

    @router.get("/oauth/device", response_class=HTMLResponse)
    async def device_verify_get(request: Request, user_code: str = "") -> HTMLResponse:
        action_url = build_url(request, "/oauth/device", configured_base_url, mount_prefix)
        page = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Device Sign-In — Manzanita Supply</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #f4f6f3; color: #1c2820; padding: 32px 16px; }}
    .card {{ max-width: 420px; margin: 0 auto; background: #fff; border: 1px solid #d7dfd8; border-radius: 14px; padding: 28px; }}
    input {{ width: 100%; box-sizing: border-box; padding: 10px; font-size: 16px; letter-spacing: 0.1em; border: 1px solid #c5d1c8; border-radius: 8px; margin: 10px 0 18px; }}
    .actions {{ display: flex; gap: 10px; }}
    button {{ flex: 1; padding: 11px; border-radius: 8px; border: none; font-weight: 600; cursor: pointer; }}
    .approve {{ background: #245c3c; color: #fff; }}
    .deny {{ background: #eef1ef; color: #2b3830; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>Manzanita Supply Device Sign-In</h1>
    <p>Confirm the code shown in your Personal Agent:</p>
    <form method="post" action="{html.escape(action_url)}">
      <input name="user_code" value="{html.escape(user_code)}" placeholder="XXXX-XXXX" required />
      <div class="actions">
        <button type="submit" name="decision" value="deny" class="deny">Deny</button>
        <button type="submit" name="decision" value="approve" class="approve">Approve</button>
      </div>
    </form>
  </div>
</body>
</html>"""
        return HTMLResponse(page, headers={"Cache-Control": "no-store"})

    @router.post("/oauth/device")
    async def device_verify_post(request: Request) -> JSONResponse:
        form = await _read_form_or_json(request)
        user_code = form.get("user_code", "").strip().upper()
        decision = form.get("decision", "approve").strip().lower()
        device_code = state.user_code_to_device_code.get(user_code)
        if not device_code or device_code not in state.device_codes:
            return JSONResponse({"error": "invalid_request", "message": "Unknown user_code"}, status_code=400)
        rec = state.device_codes[device_code]
        if rec.expires_at < time.time():
            return JSONResponse({"error": "expired_token"}, status_code=400)
        if decision == "deny":
            rec.status = "denied"
            return JSONResponse({"status": "denied", "user_code": user_code})
        rec.status = "approved"
        rec.account_id = DEMO_USER["account_id"]
        rec.granted_scopes = list(rec.scopes)
        return JSONResponse({"status": "approved", "user_code": user_code, "scopes": rec.granted_scopes})

    def _handle_mediated_sign_in(
        form: dict[str, str],
        client_id: str,
    ) -> JSONResponse:
        sign_in_id = form.get("sign_in_id")
        if sign_in_id:
            rec = state.mediated_sign_ins.get(sign_in_id)
            if rec is None or rec.client_id != client_id:
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
            if rec.expires_at < time.time():
                state.mediated_sign_ins.pop(sign_in_id, None)
                return JSONResponse({"error": "expired_token"}, status_code=400)
            code = form.get("one_time_code", "").strip()
            if code != rec.expected_code:
                rec.attempts += 1
                if rec.attempts >= 3:
                    state.mediated_sign_ins.pop(sign_in_id, None)
                    return JSONResponse({"error": "invalid_grant"}, status_code=400)
                return JSONResponse(
                    {
                        "error": "code_required",
                        "sign_in_id": rec.sign_in_id,
                        "sent_to": "Text to the phone number ending in 71",
                        "expires_in": max(1, int(rec.expires_at - time.time())),
                    },
                    status_code=400,
                )
            state.mediated_sign_ins.pop(sign_in_id, None)
            at, rt = state.issue_tokens(
                client_id=client_id,
                account_id=rec.account_id,
                scopes=rec.scopes,
                resource=form.get("resource") or None,
            )
            return JSONResponse(
                {
                    "access_token": at.token,
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "refresh_token": rt.token,
                    "scope": " ".join(at.scopes),
                }
            )

        requested_scopes = _parse_scopes(form.get("scope"))
        if not requested_scopes or any(s not in MEDIATED_ALLOWED_SCOPES for s in requested_scopes):
            return JSONResponse({"error": "invalid_scope"}, status_code=400)

        email = form.get("email", "").strip()
        password = form.get("password", "")

        if email == DEMO_MFA_USER["email"] and password == DEMO_MFA_USER["password"]:
            sid = random_id("sgn", 8)
            state.mediated_sign_ins[sid] = MediatedSignInRecord(
                sign_in_id=sid,
                client_id=client_id,
                account_id=DEMO_MFA_USER["account_id"],
                scopes=requested_scopes,
                expected_code=DEMO_MFA_USER["otp_code"],
                expires_at=time.time() + 600,
            )
            return JSONResponse(
                {
                    "error": "code_required",
                    "sign_in_id": sid,
                    "sent_to": "Text to the phone number ending in 71",
                    "expires_in": 600,
                },
                status_code=400,
            )

        if email != DEMO_USER["email"] or password != DEMO_USER["password"]:
            return JSONResponse({"error": "invalid_grant"}, status_code=400)

        at, rt = state.issue_tokens(
            client_id=client_id,
            account_id=DEMO_USER["account_id"],
            scopes=requested_scopes,
            resource=form.get("resource") or None,
        )
        return JSONResponse(
            {
                "access_token": at.token,
                "token_type": "Bearer",
                "expires_in": 3600,
                "refresh_token": rt.token,
                "scope": " ".join(at.scopes),
            }
        )

    @router.post("/oauth/mediated-sign-in")
    async def mediated_sign_in_direct(request: Request) -> JSONResponse:
        form = await _read_form_or_json(request)
        issuer = resolve_base_url(request, configured_base_url, mount_prefix)
        client_id, err = _extract_client_id_from_assertion(form, issuer, state)
        if err:
            return JSONResponse({"error": "invalid_client"}, status_code=401)
        return _handle_mediated_sign_in(form, client_id or "https://agent.example/agent.json")

    @router.post("/oauth/token")
    async def token_endpoint(request: Request) -> JSONResponse:
        form = await _read_form_or_json(request)
        grant_type = form.get("grant_type", "")
        issuer = resolve_base_url(request, configured_base_url, mount_prefix)

        client_id, err = _extract_client_id_from_assertion(form, issuer, state)
        if err:
            return JSONResponse({"error": "invalid_client"}, status_code=401)

        if grant_type == "authorization_code":
            code = form.get("code", "")
            redirect_uri = form.get("redirect_uri", "")
            code_verifier = form.get("code_verifier", "")
            resource = form.get("resource") or None

            rec = state.auth_codes.get(code)
            if rec is None or rec.used or rec.expires_at < time.time():
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
            if client_id and rec.client_id != client_id:
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
            if redirect_uri and rec.redirect_uri != redirect_uri:
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
            if rec.code_challenge:
                if not code_verifier or not _verify_pkce_s256(code_verifier, rec.code_challenge):
                    return JSONResponse({"error": "invalid_grant"}, status_code=400)

            rec.used = True
            valid_resources = {issuer, f"{issuer}/mcp"}
            if resource and resource not in valid_resources:
                return JSONResponse({"error": "invalid_target"}, status_code=400)
            target_resource = f"{issuer}/mcp" if resource == f"{issuer}/mcp" else None

            at, rt = state.issue_tokens(
                client_id=rec.client_id,
                account_id=rec.account_id,
                scopes=rec.scopes,
                resource=target_resource,
            )
            return JSONResponse(
                {
                    "access_token": at.token,
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "refresh_token": rt.token,
                    "scope": " ".join(at.scopes),
                }
            )

        if grant_type == "refresh_token":
            rt_str = form.get("refresh_token", "")
            rt_rec = state.refresh_tokens.get(rt_str)
            if rt_rec is None or rt_rec.revoked:
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
            if client_id and rt_rec.client_id != client_id:
                return JSONResponse({"error": "invalid_grant"}, status_code=400)

            requested_scopes = _parse_scopes(form.get("scope"))
            if requested_scopes:
                if any(s not in rt_rec.scopes for s in requested_scopes):
                    return JSONResponse({"error": "invalid_scope"}, status_code=400)
                granted = requested_scopes
            else:
                granted = list(rt_rec.scopes)

            resource = form.get("resource") or None
            valid_resources = {issuer, f"{issuer}/mcp"}
            if resource and resource not in valid_resources:
                return JSONResponse({"error": "invalid_target"}, status_code=400)
            target_resource = f"{issuer}/mcp" if resource == f"{issuer}/mcp" else None

            at, new_rt = state.issue_tokens(
                client_id=rt_rec.client_id,
                account_id=rt_rec.account_id,
                scopes=granted,
                resource=target_resource,
                existing_refresh_token=rt_str,
            )
            return JSONResponse(
                {
                    "access_token": at.token,
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "refresh_token": new_rt.token,
                    "scope": " ".join(at.scopes),
                }
            )

        if grant_type == DEVICE_GRANT_TYPE:
            device_code = form.get("device_code", "")
            rec = state.device_codes.get(device_code)
            if rec is None:
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
            if client_id and rec.client_id != client_id:
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
            if rec.expires_at < time.time():
                return JSONResponse({"error": "expired_token"}, status_code=400)
            if rec.status == "pending":
                return JSONResponse({"error": "authorization_pending"}, status_code=400)
            if rec.status == "denied":
                return JSONResponse({"error": "access_denied"}, status_code=400)

            # Approved — issue tokens once and consume device code
            state.device_codes.pop(device_code, None)
            state.user_code_to_device_code.pop(rec.user_code, None)
            at, rt = state.issue_tokens(
                client_id=rec.client_id,
                account_id=rec.account_id or DEMO_USER["account_id"],
                scopes=rec.granted_scopes or rec.scopes,
            )
            return JSONResponse(
                {
                    "access_token": at.token,
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "refresh_token": rt.token,
                    "scope": " ".join(at.scopes),
                }
            )

        if grant_type == MEDIATED_GRANT_TYPE:
            if not client_id:
                return JSONResponse({"error": "invalid_client"}, status_code=401)
            return _handle_mediated_sign_in(form, client_id)

        return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)

    @router.post("/oauth/revoke")
    async def revoke_endpoint(request: Request) -> JSONResponse:
        form = await _read_form_or_json(request)
        issuer = resolve_base_url(request, configured_base_url, mount_prefix)
        _, err = _extract_client_id_from_assertion(form, issuer, state)
        if err:
            return JSONResponse({"error": "invalid_client"}, status_code=401)

        token_str = form.get("token", "")
        if token_str:
            state.revoke_refresh_token(token_str)
        return JSONResponse({"revoked": True}, status_code=200)

    return router


async def _read_form_or_json(request: Request) -> dict[str, str]:
    content_type = request.headers.get("content-type", "").lower()
    if "application/json" in content_type:
        data = await request.json()
        if isinstance(data, dict):
            return {str(k): str(v) for k, v in data.items() if v is not None}
        return {}
    form = await request.form()
    return {str(k): str(v) for k, v in form.items()}
