"""Poppy v1.0 Session management, Poppy-Session header signing, and verification."""

from __future__ import annotations

import time
from typing import Any

import httpx
import jwt

from poppy_sdk.crypto import (
    KeyPair,
    compute_ath,
    create_delegation_jwt,
    create_dpop_proof,
    derive_pairwise_agent_id,
    derive_pairwise_user_id,
    generate_random_id,
    jwk_thumbprint,
    normalize_htu,
    public_key_from_jwk,
    verify_delegation_jwt,
)
from poppy_sdk.discovery import (
    AGENT_PROTOCOL_VERSION,
    format_poppy_extensions_header,
)
from poppy_sdk.models import (
    ClientMetadataDocument,
    PoppySessionClaims,
    PoppySessionHeader,
    SessionError,
    VerifiedSession,
)


class PoppySession:
    """An active Poppy v1.0 Session for one User at one Company."""

    def __init__(
        self,
        *,
        client_id: str,
        company_id: str,
        sid: str,
        sub: str,
        delegated_keypair: KeyPair,
        delegation_jwt: str,
        delegation_exp: int,
        agent_id: str | None = None,
        protocol_version: str = AGENT_PROTOCOL_VERSION,
        negotiated_extensions: dict[str, str] | None = None,
        anonymous: bool = False,
    ) -> None:
        self.client_id = client_id
        self.company_id = company_id
        self.sid = sid
        self.sub = sub
        self.agent_id = agent_id
        self.delegated_keypair = delegated_keypair
        self.delegation_jwt = delegation_jwt
        self.delegation_exp = delegation_exp
        self.protocol_version = protocol_version
        self.negotiated_extensions = dict(negotiated_extensions or {})
        self.anonymous = anonymous

        self.access_token: str | None = None
        self.token_type: str = "Bearer"
        self.refresh_token: str | None = None
        self.granted_scopes: list[str] = []
        self.dpop_keypair: KeyPair | None = None
        self.ended: bool = False

    @property
    def is_signed_in(self) -> bool:
        return self.access_token is not None

    @property
    def poppy_extensions_header(self) -> str | None:
        if not self.negotiated_extensions:
            return None
        return format_poppy_extensions_header(self.negotiated_extensions)

    def sign_in(
        self,
        access_token: str,
        *,
        token_type: str = "Bearer",
        refresh_token: str | None = None,
        scopes: list[str] | None = None,
        dpop_keypair: KeyPair | None = None,
    ) -> None:
        """Attach an OAuth access token to this Session (Spec 5.4)."""
        if self.anonymous:
            raise SessionError(
                "invalid_session",
                "Cannot attach an access token to an anonymous browsing Session (Spec 5.1/5.4)",
                status_code=400,
            )
        if self.ended:
            raise SessionError(
                "session_ended", "Cannot sign in on an ended Session", status_code=400
            )
        self.access_token = access_token
        self.token_type = token_type
        if refresh_token is not None:
            self.refresh_token = refresh_token
        if scopes is not None:
            self.granted_scopes = list(scopes)
        if dpop_keypair is not None:
            self.dpop_keypair = dpop_keypair

    def sign_out(self) -> None:
        """Clear account tokens while allowing the Session to continue signed out (Spec 5.5)."""
        self.access_token = None
        self.refresh_token = None
        self.granted_scopes = []

    def end(self) -> None:
        """Mark the Session ended so its sid is no longer used (Spec 5.5)."""
        self.ended = True

    def sign_session_header(
        self,
        method: str,
        url: str,
        *,
        access_token: str | None = None,
        signed_out: bool = False,
        now: int | None = None,
    ) -> str:
        """Sign a per-request Poppy-Session JWT per Spec 5.2."""
        if self.ended:
            raise SessionError(
                "session_ended",
                f"Session {self.sid} has ended; start a new Session",
                status_code=400,
            )
        iat = int(time.time()) if now is None else int(now)
        if iat >= self.delegation_exp:
            raise SessionError(
                "invalid_session",
                "Delegation has expired; rotate delegated key before signing",
                status_code=400,
            )

        effective_token = None if signed_out else (access_token or self.access_token)
        if self.anonymous and effective_token is not None:
            raise SessionError(
                "invalid_session",
                "Anonymous Sessions MUST NOT carry an access token",
                status_code=400,
            )

        headers = {
            "typ": "poppy-session+jwt",
            "alg": "ES256",
            "kid": self.delegated_keypair.thumbprint,
            "poppy_dlg": self.delegation_jwt,
        }
        payload: dict[str, Any] = {
            "iss": self.client_id,
            "aud": self.company_id,
            "sid": self.sid,
            "sub": self.sub,
            "htm": method.upper(),
            "htu": normalize_htu(url),
            "iat": iat,
            "jti": generate_random_id(),
        }
        if self.agent_id is not None:
            payload["agent_id"] = self.agent_id
        if effective_token is not None:
            payload["ath"] = compute_ath(effective_token)

        return jwt.encode(
            payload,
            self.delegated_keypair.private_key,
            algorithm="ES256",
            headers=headers,
        )

    def build_headers(
        self,
        method: str,
        url: str,
        *,
        access_token: str | None = None,
        signed_out: bool = False,
        extra_headers: dict[str, str] | None = None,
        dpop_nonce: str | None = None,
        now: int | None = None,
    ) -> dict[str, str]:
        """Build complete Poppy request headers (Poppy-Session, Poppy-Version, Poppy-Extensions, Authorization, DPoP)."""
        effective_token = None if signed_out else (access_token or self.access_token)
        session_jwt = self.sign_session_header(
            method,
            url,
            access_token=effective_token,
            signed_out=signed_out,
            now=now,
        )
        headers: dict[str, str] = {
            "Poppy-Session": session_jwt,
            "Poppy-Version": self.protocol_version,
        }
        ext_hdr = self.poppy_extensions_header
        if ext_hdr:
            headers["Poppy-Extensions"] = ext_hdr

        if effective_token is not None:
            scheme = self.token_type or "Bearer"
            headers["Authorization"] = f"{scheme} {effective_token}"
            if scheme.lower() == "dpop" and self.dpop_keypair is not None:
                headers["DPoP"] = create_dpop_proof(
                    method,
                    url,
                    self.dpop_keypair,
                    access_token=effective_token,
                    nonce=dpop_nonce,
                    now=now,
                )

        if extra_headers:
            headers.update(extra_headers)
        return headers


class SessionManager:
    """Manages pairwise User IDs, per-User delegated keys, and PoppySessions."""

    def __init__(
        self,
        *,
        client_id: str,
        root_keypair: KeyPair,
        master_secret: bytes,
        delegation_lifetime_seconds: int = 21600,
    ) -> None:
        self.client_id = client_id
        self.root_keypair = root_keypair
        self.master_secret = master_secret
        self.delegation_lifetime_seconds = delegation_lifetime_seconds

        # Per-User-ID delegated keypairs (Spec 5.2: one delegated key per User ID only)
        self._delegated_keys: dict[str, tuple[KeyPair, str, int]] = {}
        self._sessions: dict[str, PoppySession] = {}

    def _get_or_create_delegation(self, user_id: str) -> tuple[KeyPair, str, int]:
        now = int(time.time())
        cached = self._delegated_keys.get(user_id)
        if cached is not None:
            kp, dlg_jwt, exp = cached
            if now < exp - 60:
                return kp, dlg_jwt, exp

        delegated_kp = KeyPair.generate_es256()
        exp = now + self.delegation_lifetime_seconds
        dlg_jwt = create_delegation_jwt(
            self.client_id,
            self.root_keypair,
            delegated_kp,
            lifetime_seconds=self.delegation_lifetime_seconds,
            now=now,
        )
        self._delegated_keys[user_id] = (delegated_kp, dlg_jwt, exp)
        return delegated_kp, dlg_jwt, exp

    def start_session(
        self,
        *,
        user_handle: str,
        company_id: str,
        agent_handle: str | None = None,
        protocol_version: str = AGENT_PROTOCOL_VERSION,
        negotiated_extensions: dict[str, str] | None = None,
        anonymous: bool = False,
    ) -> PoppySession:
        """Start a new PoppySession for a User at a Company."""
        if anonymous:
            sub = generate_random_id(prefix="anon_")
            agent_id = None
        else:
            sub = derive_pairwise_user_id(self.master_secret, user_handle, company_id)
            agent_id = (
                derive_pairwise_agent_id(self.master_secret, agent_handle, company_id)
                if agent_handle
                else None
            )

        delegated_kp, dlg_jwt, exp = self._get_or_create_delegation(sub)
        sid = generate_random_id(prefix="ses_")
        session = PoppySession(
            client_id=self.client_id,
            company_id=company_id,
            sid=sid,
            sub=sub,
            agent_id=agent_id,
            delegated_keypair=delegated_kp,
            delegation_jwt=dlg_jwt,
            delegation_exp=exp,
            protocol_version=protocol_version,
            negotiated_extensions=negotiated_extensions,
            anonymous=anonymous,
        )
        self._sessions[sid] = session
        return session

    def get_session(self, sid: str) -> PoppySession | None:
        return self._sessions.get(sid)

    def end_session(self, sid: str) -> None:
        session = self._sessions.get(sid)
        if session is not None:
            session.end()

    def sign_in_session(
        self,
        sid: str,
        access_token: str,
        *,
        token_type: str = "Bearer",
        refresh_token: str | None = None,
        scopes: list[str] | None = None,
        dpop_keypair: KeyPair | None = None,
    ) -> PoppySession:
        session = self._sessions.get(sid)
        if session is None:
            raise SessionError("invalid_session", f"Unknown session {sid}", status_code=400)
        session.sign_in(
            access_token,
            token_type=token_type,
            refresh_token=refresh_token,
            scopes=scopes,
            dpop_keypair=dpop_keypair,
        )
        return session

    def sign_out_session(self, sid: str) -> PoppySession:
        session = self._sessions.get(sid)
        if session is None:
            raise SessionError("invalid_session", f"Unknown session {sid}", status_code=400)
        session.sign_out()
        return session


def verify_session_header(
    header_value: str,
    *,
    jwks: dict[str, Any],
    expected_aud: str,
    expected_method: str,
    expected_url: str,
    access_token: str | None = None,
    max_age_seconds: int = 300,
    future_skew_seconds: int = 30,
    now: int | None = None,
    seen_jtis: set[str] | None = None,
) -> VerifiedSession:
    """Verify a Poppy-Session JWT header per Poppy v1.0 Section 5.2 & 5.3.

    Verification order:
    1. Parse header: typ == "poppy-session+jwt", alg == "ES256", kid, poppy_dlg present.
    2. Verify delegation JWT (poppy_dlg) against client JWKS (typ, iss, exp <= 24h, cnf.jwk).
    3. Verify Session JWT signature using delegated key from delegation's cnf.jwk and check
       that Session JWT kid == RFC 7638 thumbprint of cnf.jwk.
    4. Validate claims: iss matches delegation iss, aud matches expected_aud character-for-character,
       htm & htu match request, iat within acceptance window, jti replay check, and ath matches
       access_token (or is absent when no access_token).
    """
    if not header_value:
        raise SessionError("invalid_session", "Missing Poppy-Session header", status_code=400)

    try:
        unverified_header = jwt.get_unverified_header(header_value)
    except jwt.PyJWTError as exc:
        raise SessionError(
            "invalid_session", f"Malformed Poppy-Session header: {exc}", status_code=400
        ) from exc

    if unverified_header.get("typ") != "poppy-session+jwt":
        raise SessionError(
            "invalid_session",
            f"Invalid Session JWT typ: {unverified_header.get('typ')!r}",
            status_code=400,
        )
    if unverified_header.get("alg") != "ES256":
        raise SessionError(
            "invalid_session",
            f"Invalid Session JWT alg: {unverified_header.get('alg')!r} (must be ES256)",
            status_code=400,
        )

    poppy_dlg = unverified_header.get("poppy_dlg")
    if not isinstance(poppy_dlg, str) or not poppy_dlg:
        raise SessionError(
            "invalid_session",
            "Session JWT missing required poppy_dlg delegation",
            status_code=400,
        )

    kid = unverified_header.get("kid")
    if not isinstance(kid, str) or not kid:
        raise SessionError("invalid_session", "Session JWT missing kid", status_code=400)

    # Verify delegation first
    delegation_claims, delegated_jwk = verify_delegation_jwt(
        poppy_dlg, jwks, now=now
    )

    # Check kid matches delegated key's RFC 7638 thumbprint
    expected_kid = jwk_thumbprint(delegated_jwk)
    if kid != expected_kid:
        raise SessionError(
            "invalid_session",
            f"Session JWT kid {kid!r} does not match delegated key thumbprint {expected_kid!r}",
            status_code=400,
        )

    # Verify Session JWT signature using delegated public key
    try:
        delegated_pub = public_key_from_jwk(delegated_jwk)
        raw_claims = jwt.decode(
            header_value,
            delegated_pub,
            algorithms=["ES256"],
            options={"verify_aud": False, "verify_exp": False},
        )
    except (jwt.PyJWTError, ValueError) as exc:
        raise SessionError(
            "invalid_session", f"Session JWT signature invalid: {exc}", status_code=400
        ) from exc

    # Validate required claims
    try:
        claims = PoppySessionClaims.model_validate(raw_claims)
    except Exception as exc:
        raise SessionError(
            "invalid_session", f"Session JWT missing required claims: {exc}", status_code=400
        ) from exc

    if claims.iss != delegation_claims.iss:
        raise SessionError(
            "invalid_session",
            f"Session JWT iss {claims.iss!r} != delegation iss {delegation_claims.iss!r}",
            status_code=400,
        )

    if claims.aud != expected_aud:
        raise SessionError(
            "invalid_session",
            f"Session JWT aud {claims.aud!r} != expected {expected_aud!r}",
            status_code=400,
        )

    if claims.htm.upper() != expected_method.upper():
        raise SessionError(
            "invalid_session",
            f"Session JWT htm {claims.htm!r} != expected {expected_method!r}",
            status_code=400,
        )

    expected_htu = normalize_htu(expected_url)
    if claims.htu != expected_htu:
        raise SessionError(
            "invalid_session",
            f"Session JWT htu {claims.htu!r} != expected {expected_htu!r}",
            status_code=400,
        )

    current_time = int(time.time()) if now is None else int(now)
    if current_time - claims.iat > max_age_seconds:
        raise SessionError("invalid_session", "Session JWT iat is too old", status_code=400)
    if claims.iat - current_time > future_skew_seconds:
        raise SessionError("invalid_session", "Session JWT iat is in the future", status_code=400)

    if seen_jtis is not None:
        if claims.jti in seen_jtis:
            raise SessionError("invalid_session", "Session JWT jti replayed", status_code=400)
        seen_jtis.add(claims.jti)

    if access_token is not None:
        expected_ath = compute_ath(access_token)
        if claims.ath != expected_ath:
            raise SessionError(
                "invalid_session",
                "Session JWT ath does not match request access token",
                status_code=400,
            )
    else:
        if claims.ath is not None:
            raise SessionError(
                "invalid_session",
                "Session JWT MUST NOT contain ath when no access token is sent",
                status_code=400,
            )

    header_model = PoppySessionHeader(
        typ="poppy-session+jwt",
        alg="ES256",
        kid=kid,
        poppy_dlg=poppy_dlg,
    )
    return VerifiedSession(
        header=header_model,
        claims=claims,
        delegation=delegation_claims,
        delegated_jwk=delegated_jwk,
    )


async def verify_session_header_remote(
    header_value: str,
    *,
    expected_aud: str,
    expected_method: str,
    expected_url: str,
    access_token: str | None = None,
    http_client: httpx.AsyncClient | None = None,
    max_age_seconds: int = 300,
    now: int | None = None,
    seen_jtis: set[str] | None = None,
) -> VerifiedSession:
    """Fetch client metadata (CIMD) & JWKS from the JWT's iss, then verify Poppy-Session."""
    try:
        unverified_claims = jwt.decode(
            header_value, options={"verify_signature": False, "verify_aud": False}
        )
    except jwt.PyJWTError as exc:
        raise SessionError("invalid_session", f"Malformed Session JWT: {exc}", status_code=400) from exc

    client_id = unverified_claims.get("iss")
    if not isinstance(client_id, str) or not client_id:
        raise SessionError("invalid_session", "Session JWT missing iss", status_code=400)

    async def _fetch_jwks(client: httpx.AsyncClient) -> dict[str, Any]:
        # Spec 5.3: fetch client metadata without following redirects
        cimd_resp = await client.get(client_id, follow_redirects=False)
        if cimd_resp.status_code != 200:
            raise SessionError(
                "invalid_session",
                f"Failed to fetch client metadata from {client_id}: HTTP {cimd_resp.status_code}",
                status_code=400,
            )
        cimd = ClientMetadataDocument.model_validate(cimd_resp.json())
        if cimd.client_id != client_id:
            raise SessionError(
                "invalid_session", "Client metadata client_id mismatch", status_code=400
            )
        jwks_resp = await client.get(cimd.jwks_uri, follow_redirects=False)
        if jwks_resp.status_code != 200:
            raise SessionError(
                "invalid_session",
                f"Failed to fetch JWKS from {cimd.jwks_uri}: HTTP {jwks_resp.status_code}",
                status_code=400,
            )
        return jwks_resp.json()

    if http_client is not None:
        jwks = await _fetch_jwks(http_client)
    else:
        async with httpx.AsyncClient(timeout=10.0) as client:
            jwks = await _fetch_jwks(client)

    return verify_session_header(
        header_value,
        jwks=jwks,
        expected_aud=expected_aud,
        expected_method=expected_method,
        expected_url=expected_url,
        access_token=access_token,
        max_age_seconds=max_age_seconds,
        now=now,
        seen_jtis=seen_jtis,
    )
