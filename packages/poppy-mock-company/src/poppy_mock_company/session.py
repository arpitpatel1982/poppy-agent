"""Poppy-Session JWT verification, Poppy-Version, Poppy-Extensions, and Poppy-Approval helpers."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import jwt
from fastapi import Request
from fastapi.responses import JSONResponse

from poppy_mock_company.state import AccessTokenRecord, MockCompanyState, PoppySessionRecord
from poppy_mock_company.url_helpers import resolve_base_url


class PoppyProtocolError(Exception):
    """Structured protocol error turned into an HTTP response."""

    def __init__(
        self,
        status_code: int,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(str(body or headers))
        self.status_code = status_code
        self.body = body
        self.headers = headers or {}

    def to_response(self) -> JSONResponse:
        return JSONResponse(
            status_code=self.status_code,
            content=self.body if self.body is not None else {},
            headers=self.headers,
        )


@dataclass
class VerifiedRequestContext:
    session: PoppySessionRecord | None
    access_token: AccessTokenRecord | None
    extensions: dict[str, str]
    poppy_version: str | None


def compute_jwk_thumbprint(jwk_dict: dict[str, Any]) -> str:
    """Compute RFC 7638 SHA-256 JWK thumbprint (base64url without padding)."""
    kty = jwk_dict.get("kty")
    if kty == "EC":
        required = {"crv": jwk_dict["crv"], "kty": "EC", "x": jwk_dict["x"], "y": jwk_dict["y"]}
    elif kty == "RSA":
        required = {"e": jwk_dict["e"], "kty": "RSA", "n": jwk_dict["n"]}
    elif kty == "OKP":
        required = {"crv": jwk_dict["crv"], "kty": "OKP", "x": jwk_dict["x"]}
    else:
        raise ValueError(f"Unsupported JWK kty: {kty}")
    canonical = json.dumps(required, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(canonical).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def compute_ath(access_token: str) -> str:
    """Compute RFC 9449 / Poppy 5.2 access token hash (base64url SHA-256)."""
    digest = hashlib.sha256(access_token.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def parse_poppy_extensions(header_value: str | None) -> dict[str, str]:
    """Parse RFC 9651 List of Strings with `;v="..."` parameter.

    Example: `"operations";v="3", "disclosures";v="1", "ucp";v="1"`
    Returns {"operations": "3", "disclosures": "1", "ucp": "1"}.
    Malformed headers return {} per Poppy v1.0 §3.4.
    """
    if not header_value or not header_value.strip():
        return {}
    result: dict[str, str] = {}
    pattern = re.compile(r'"([^"]+)"\s*;\s*v\s*=\s*"([^"]+)"')
    parts = [p.strip() for p in header_value.split(",") if p.strip()]
    for part in parts:
        match = pattern.fullmatch(part)
        if not match:
            return {}
        name, ver = match.group(1), match.group(2)
        result[name] = ver
    return result


def parse_poppy_approval(header_value: str | None) -> dict[str, Any] | None:
    """Parse RFC 9651 Dictionary Structured Field for Poppy-Approval.

    Example:
        operation_id="exc_5Rt2", revision="1791487200-abc", approver="user",
        approved_at=1791487260, input_type="tap", reference="apr_01"
    """
    if not header_value or not header_value.strip():
        return None
    result: dict[str, Any] = {}
    token_re = re.compile(r'([a-z0-9_\-\.]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|(-?\d+))')
    parts = [p.strip() for p in header_value.split(",") if p.strip()]
    for part in parts:
        m = token_re.fullmatch(part)
        if not m:
            return None
        key = m.group(1)
        if m.group(2) is not None:
            result[key] = m.group(2).replace('\\"', '"').replace("\\\\", "\\")
        else:
            result[key] = int(m.group(3))
    if "operation_id" not in result or "revision" not in result or "approver" not in result:
        return None
    return result


def extract_bearer_token(request: Request) -> str | None:
    auth = request.headers.get("authorization", "").strip()
    if not auth:
        return None
    parts = auth.split(" ", 1)
    if len(parts) != 2:
        return None
    scheme, token = parts[0].lower(), parts[1].strip()
    if scheme not in ("bearer", "dpop") or not token:
        return None
    return token


def _urls_match_htu(request: Request, htu: str, configured_base_url: str, mount_prefix: str) -> bool:
    """Compare htu (without query/fragment) against the incoming request URL."""
    parsed_htu = urlparse(htu)
    if parsed_htu.query or parsed_htu.fragment:
        return False

    # Build expected URL from dynamic base + request path
    base = resolve_base_url(request, configured_base_url, mount_prefix)
    parsed_base = urlparse(base)

    # request.url.path already includes mount_prefix when mounted in Starlette/FastAPI
    req_path = request.url.path
    expected_full = f"{parsed_base.scheme}://{parsed_base.netloc}{req_path}"
    if htu == expected_full:
        return True

    # Also allow matching the raw request URL (e.g., direct ASGI test client)
    raw_url = f"{request.url.scheme}://{request.url.netloc}{request.url.path}"
    if htu == raw_url:
        return True

    # If configured_base_url has a mount_prefix not in raw request.url.path, check joined form
    if base.rstrip("/") + req_path == htu:
        return True

    return False


def _verify_delegated_session_jwt(
    *,
    token_str: str,
    request: Request,
    state: MockCompanyState,
    raw_access_token: str | None,
    configured_base_url: str,
    mount_prefix: str,
) -> dict[str, Any]:
    """Verify a Poppy v1.0 Session JWT (section 5.2 & 5.3)."""
    try:
        header = jwt.get_unverified_header(token_str)
    except jwt.InvalidTokenError as exc:
        raise PoppyProtocolError(
            400, {"error": "invalid_session", "error_description": f"Malformed Session JWT: {exc}"}
        ) from exc

    if header.get("typ") != "poppy-session+jwt":
        raise PoppyProtocolError(
            400, {"error": "invalid_session", "error_description": "Invalid Session JWT typ"}
        )
    if header.get("alg") != "ES256":
        raise PoppyProtocolError(
            400, {"error": "invalid_session", "error_description": "Session JWT alg must be ES256"}
        )

    dlg_compact = header.get("poppy_dlg")
    if not isinstance(dlg_compact, str) or not dlg_compact:
        raise PoppyProtocolError(
            400, {"error": "invalid_session", "error_description": "Missing poppy_dlg delegation"}
        )

    # Parse delegation header & claims
    try:
        dlg_header = jwt.get_unverified_header(dlg_compact)
        dlg_claims = jwt.decode(dlg_compact, options={"verify_signature": False})
    except jwt.InvalidTokenError as exc:
        raise PoppyProtocolError(
            400, {"error": "invalid_session", "error_description": f"Malformed delegation: {exc}"}
        ) from exc

    if dlg_header.get("typ") != "poppy-delegation+jwt":
        raise PoppyProtocolError(
            400, {"error": "invalid_session", "error_description": "Invalid delegation typ"}
        )
    if dlg_header.get("alg") not in ("ES256", "PS384"):
        raise PoppyProtocolError(
            400, {"error": "invalid_session", "error_description": "Unsupported delegation alg"}
        )

    dlg_iss = dlg_claims.get("iss")
    dlg_iat = dlg_claims.get("iat")
    dlg_exp = dlg_claims.get("exp")
    if not isinstance(dlg_iss, str) or not isinstance(dlg_iat, (int, float)) or not isinstance(dlg_exp, (int, float)):
        raise PoppyProtocolError(
            400, {"error": "invalid_session", "error_description": "Missing delegation claims"}
        )
    now = time.time()
    if dlg_exp < now - 30:
        raise PoppyProtocolError(
            400, {"error": "invalid_session", "error_description": "Delegation expired"}
        )
    if dlg_exp - dlg_iat > 86400 + 5:
        raise PoppyProtocolError(
            400,
            {"error": "invalid_session", "error_description": "Delegation lifetime exceeds 24h"},
        )

    # If the client's JWKS was registered in state.trusted_jwks, verify delegation signature
    if dlg_iss in state.trusted_jwks:
        jwks = state.trusted_jwks[dlg_iss]
        dlg_kid = dlg_header.get("kid")
        matching_key = None
        for k in jwks.get("keys", []):
            if dlg_kid is None or k.get("kid") == dlg_kid:
                matching_key = k
                break
        if matching_key is None:
            raise PoppyProtocolError(
                400, {"error": "invalid_session", "error_description": "Unknown delegation kid"}
            )
        try:
            pub_key = jwt.PyJWK(matching_key).key
            jwt.decode(
                dlg_compact,
                pub_key,
                algorithms=[dlg_header["alg"]],
                options={"verify_aud": False},
            )
        except jwt.InvalidTokenError as exc:
            raise PoppyProtocolError(
                400,
                {"error": "invalid_session", "error_description": f"Invalid delegation sig: {exc}"},
            ) from exc

    cnf = dlg_claims.get("cnf")
    if not isinstance(cnf, dict) or not isinstance(cnf.get("jwk"), dict):
        raise PoppyProtocolError(
            400, {"error": "invalid_session", "error_description": "Missing delegation cnf.jwk"}
        )
    delegated_jwk = cnf["jwk"]
    if "d" in delegated_jwk:
        raise PoppyProtocolError(
            400,
            {"error": "invalid_session", "error_description": "Delegated JWK contains private key"},
        )

    try:
        expected_kid = compute_jwk_thumbprint(delegated_jwk)
    except Exception as exc:
        raise PoppyProtocolError(
            400, {"error": "invalid_session", "error_description": f"Invalid delegated JWK: {exc}"}
        ) from exc

    if header.get("kid") != expected_kid:
        raise PoppyProtocolError(
            400,
            {
                "error": "invalid_session",
                "error_description": "Session JWT kid does not match delegated key thumbprint",
            },
        )

    try:
        delegated_pub = jwt.PyJWK(delegated_jwk).key
        claims = jwt.decode(
            token_str,
            delegated_pub,
            algorithms=["ES256"],
            options={"verify_aud": False},
        )
    except jwt.InvalidTokenError as exc:
        raise PoppyProtocolError(
            400,
            {"error": "invalid_session", "error_description": f"Invalid Session JWT sig: {exc}"},
        ) from exc

    # Verify required claims
    for required_claim in ("iss", "aud", "sid", "sub", "htm", "htu", "iat", "jti"):
        if required_claim not in claims:
            raise PoppyProtocolError(
                400,
                {
                    "error": "invalid_session",
                    "error_description": f"Missing Session JWT claim: {required_claim}",
                },
            )

    if claims["iss"] != dlg_iss:
        raise PoppyProtocolError(
            400, {"error": "invalid_session", "error_description": "Session iss != delegation iss"}
        )

    expected_aud = resolve_base_url(request, configured_base_url, mount_prefix)
    if claims["aud"] != expected_aud:
        # Also allow origin-only audience if base URL has mount_prefix or trailing differences
        parsed_base = urlparse(expected_aud)
        origin_aud = f"{parsed_base.scheme}://{parsed_base.netloc}"
        if claims["aud"] not in (expected_aud, origin_aud):
            raise PoppyProtocolError(
                400,
                {
                    "error": "invalid_session",
                    "error_description": f"Session aud mismatch: got {claims['aud']}, expected {expected_aud}",
                },
            )

    if claims["htm"].upper() != request.method.upper():
        raise PoppyProtocolError(
            400, {"error": "invalid_session", "error_description": "Session htm mismatch"}
        )

    if not _urls_match_htu(request, str(claims["htu"]), configured_base_url, mount_prefix):
        raise PoppyProtocolError(
            400, {"error": "invalid_session", "error_description": "Session htu mismatch"}
        )

    iat = claims["iat"]
    if not isinstance(iat, (int, float)) or abs(now - iat) > 300:
        raise PoppyProtocolError(
            400, {"error": "invalid_session", "error_description": "Session iat outside window"}
        )

    # Verify ath binding to access token
    if raw_access_token is not None:
        expected_ath = compute_ath(raw_access_token)
        if claims.get("ath") != expected_ath:
            raise PoppyProtocolError(
                400, {"error": "invalid_session", "error_description": "Session ath mismatch"}
            )
    else:
        if "ath" in claims and claims["ath"] is not None:
            raise PoppyProtocolError(
                400,
                {
                    "error": "invalid_session",
                    "error_description": "Session ath must be absent when signed out",
                },
            )

    return claims


def verify_poppy_request(
    request: Request,
    state: MockCompanyState,
    *,
    configured_base_url: str = "",
    mount_prefix: str = "",
    require_session: bool = True,
    require_auth: bool = False,
    required_scopes: list[str] | None = None,
    expected_resource: str | None = None,
    resource_metadata_url: str | None = None,
) -> VerifiedRequestContext:
    """Verify Poppy-Session, Poppy-Version, Poppy-Extensions, and optional Bearer token."""
    raw_session = request.headers.get("poppy-session")
    poppy_version = request.headers.get("poppy-version")
    extensions = parse_poppy_extensions(request.headers.get("poppy-extensions"))
    raw_access_token = extract_bearer_token(request)

    session_record: PoppySessionRecord | None = None
    access_record: AccessTokenRecord | None = None

    # 1. Check Poppy-Version whenever a Session header is present or required
    if raw_session is not None or require_session:
        if not poppy_version or not re.fullmatch(r"1\.\d+", poppy_version.strip()):
            raise PoppyProtocolError(400, {"error": "version_unsupported"})

    # 2. Verify Session header if present or required
    if raw_session is None:
        if require_session:
            raise PoppyProtocolError(
                400,
                {"error": "invalid_session", "error_description": "Missing Poppy-Session header"},
            )
    else:
        claims = _verify_delegated_session_jwt(
            token_str=raw_session.strip(),
            request=request,
            state=state,
            raw_access_token=raw_access_token,
            configured_base_url=configured_base_url,
            mount_prefix=mount_prefix,
        )

    # 3. Validate access token if present or required
    if raw_access_token is not None:
        access_record = state.get_active_access_token(
            raw_access_token, expected_resource=expected_resource
        )
        if access_record is None:
            challenge = 'Bearer realm="manzanita", error="invalid_token"'
            if resource_metadata_url:
                challenge += f', resource_metadata="{resource_metadata_url}"'
            raise PoppyProtocolError(
                401,
                {"error": "invalid_token"},
                headers={"WWW-Authenticate": challenge},
            )
        # Ensure token was issued to the same client_id as Session iss
        if raw_session is not None and access_record.client_id != claims["iss"]:
            raise PoppyProtocolError(
                400,
                {
                    "error": "invalid_session",
                    "error_description": "Access token client_id does not match Session iss",
                },
            )
    elif require_auth:
        scope_str = " ".join(required_scopes or [])
        challenge = 'Bearer realm="manzanita"'
        if scope_str:
            challenge += f', scope="{scope_str}"'
        if resource_metadata_url:
            challenge += f', resource_metadata="{resource_metadata_url}"'
        raise PoppyProtocolError(
            401,
            {"error": "unauthorized", "scope": scope_str},
            headers={"WWW-Authenticate": challenge},
        )

    # 4. Enforce required scopes
    if required_scopes and access_record is not None:
        missing = [s for s in required_scopes if s not in access_record.scopes]
        if missing:
            scope_str = " ".join(required_scopes)
            challenge = f'Bearer realm="manzanita", error="insufficient_scope", scope="{scope_str}"'
            if resource_metadata_url:
                challenge += f', resource_metadata="{resource_metadata_url}"'
            raise PoppyProtocolError(
                403,
                {"error": "insufficient_scope", "scope": scope_str},
                headers={"WWW-Authenticate": challenge},
            )

    # 5. Look up or create Session record
    if raw_session is not None:
        session_record, session_err = state.get_or_create_session(
            client_id=str(claims["iss"]),
            sid=str(claims["sid"]),
            sub=str(claims["sub"]),
            agent_id=claims.get("agent_id"),
            poppy_version=poppy_version.strip() if poppy_version else "1.0",
            extensions=extensions,
            account_id=access_record.account_id if access_record else None,
        )
        if session_err == "session_ended":
            raise PoppyProtocolError(400, {"error": "session_ended"})

    return VerifiedRequestContext(
        session=session_record,
        access_token=access_record,
        extensions=extensions,
        poppy_version=poppy_version.strip() if poppy_version else None,
    )
