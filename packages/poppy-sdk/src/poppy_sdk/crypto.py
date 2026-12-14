"""Cryptographic primitives for Poppy v1.0.

Covers:
- ES256 (P-256) and EdDSA (Ed25519) keypair generation, PEM/JWK persistence, JWKS export
- RFC 7638 JWK thumbprints
- Deterministic pairwise per-company User ID & Agent ID derivation (HMAC-SHA256, zero PII)
- RFC 7523 private_key_jwt client assertions
- RFC 9449 DPoP proof generation
- Poppy 1.0 Section 5.2 Delegated Key JWT creation & verification
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from jwt.algorithms import ECAlgorithm, OKPAlgorithm, RSAAlgorithm

from poppy_sdk.models import PoppyDelegationClaims, SessionError

MAX_CLIENT_ASSERTION_LIFETIME = 300  # 5 minutes (Spec 4.1)
MAX_DELEGATION_LIFETIME = 86400  # 24 hours (Spec 5.2)

PRIVATE_JWK_MEMBERS = frozenset({"d", "p", "q", "dp", "dq", "qi", "oth", "k"})
FORBIDDEN_DELEGATION_CLAIMS = frozenset({"sub", "aud", "sid", "agent_id"})


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def generate_random_id(prefix: str = "", nbytes: int = 16) -> str:
    """Generate a URL-safe base64 ID matching Spec 8.2 ([A-Za-z0-9_-], 1..256 chars)."""
    token = _b64url_encode(secrets.token_bytes(nbytes))
    return f"{prefix}{token}" if prefix else token


def compute_ath(access_token: str) -> str:
    """Compute base64url(SHA-256(access_token)) per RFC 9449 §4.2 / Spec 5.2."""
    digest = hashlib.sha256(access_token.encode("ascii")).digest()
    return _b64url_encode(digest)


def normalize_htu(url: str) -> str:
    """Strip query and fragment from a URL for htu claim per RFC 9449 §4.2."""
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))


def jwk_thumbprint(jwk: dict[str, Any]) -> str:
    """Compute RFC 7638 SHA-256 JWK thumbprint (base64url, no padding)."""
    kty = jwk.get("kty")
    if kty == "EC":
        required = {k: jwk[k] for k in ("crv", "kty", "x", "y")}
    elif kty == "OKP":
        required = {k: jwk[k] for k in ("crv", "kty", "x")}
    elif kty == "RSA":
        required = {k: jwk[k] for k in ("e", "kty", "n")}
    else:
        raise ValueError(f"Unsupported JWK kty for thumbprint: {kty!r}")
    canonical = json.dumps(required, separators=(",", ":"), sort_keys=True).encode(
        "utf-8"
    )
    return _b64url_encode(hashlib.sha256(canonical).digest())


def _public_key_to_jwk(public_key: Any, alg: str) -> dict[str, Any]:
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        jwk_dict = json.loads(ECAlgorithm.to_jwk(public_key))
    elif isinstance(public_key, ed25519.Ed25519PublicKey):
        jwk_dict = json.loads(OKPAlgorithm.to_jwk(public_key))
    elif isinstance(public_key, rsa.RSAPublicKey):
        jwk_dict = json.loads(RSAAlgorithm.to_jwk(public_key))
    else:
        raise TypeError(f"Unsupported public key type: {type(public_key)!r}")
    for priv_key in PRIVATE_JWK_MEMBERS:
        jwk_dict.pop(priv_key, None)
    return jwk_dict


def public_key_from_jwk(jwk: dict[str, Any]) -> Any:
    """Deserialize a public JWK dict into a cryptography public key."""
    if PRIVATE_JWK_MEMBERS.intersection(jwk.keys()):
        raise ValueError("Public JWK MUST NOT contain private key members")
    kty = jwk.get("kty")
    raw = json.dumps(jwk)
    if kty == "EC":
        return ECAlgorithm.from_jwk(raw)
    if kty == "OKP":
        return OKPAlgorithm.from_jwk(raw)
    if kty == "RSA":
        return RSAAlgorithm.from_jwk(raw)
    raise ValueError(f"Unsupported JWK kty: {kty!r}")


class KeyPair:
    """Asymmetric signing keypair (ES256 or EdDSA) with JWK & PEM persistence."""

    def __init__(
        self,
        private_key: ec.EllipticCurvePrivateKey | ed25519.Ed25519PrivateKey,
        alg: Literal["ES256", "EdDSA"],
        kid: str | None = None,
    ) -> None:
        self.private_key = private_key
        self.public_key = private_key.public_key()
        self.alg: Literal["ES256", "EdDSA"] = alg
        self._bare_jwk = _public_key_to_jwk(self.public_key, alg)
        self.thumbprint = jwk_thumbprint(self._bare_jwk)
        self.kid = kid or self.thumbprint

    @classmethod
    def generate_es256(cls, kid: str | None = None) -> KeyPair:
        """Generate a new P-256 (ES256) keypair."""
        private_key = ec.generate_private_key(ec.SECP256R1())
        return cls(private_key, alg="ES256", kid=kid)

    @classmethod
    def generate_eddsa(cls, kid: str | None = None) -> KeyPair:
        """Generate a new Ed25519 (EdDSA) keypair."""
        private_key = ed25519.Ed25519PrivateKey.generate()
        return cls(private_key, alg="EdDSA", kid=kid)

    def public_jwk(
        self,
        *,
        include_kid: bool = True,
        include_use_and_alg: bool = False,
    ) -> dict[str, Any]:
        """Export the public key as a JWK dict (never contains private members)."""
        jwk = dict(self._bare_jwk)
        if include_kid:
            jwk["kid"] = self.kid
        if include_use_and_alg:
            jwk["use"] = "sig"
            jwk["alg"] = self.alg
        return jwk

    def to_pem(self) -> bytes:
        """Serialize private key to PKCS8 PEM bytes."""
        return self.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

    @classmethod
    def from_pem(cls, pem_bytes: bytes, kid: str | None = None) -> KeyPair:
        """Load an ES256 or EdDSA KeyPair from PKCS8 PEM bytes."""
        key = serialization.load_pem_private_key(pem_bytes, password=None)
        if isinstance(key, ec.EllipticCurvePrivateKey):
            return cls(key, alg="ES256", kid=kid)
        if isinstance(key, ed25519.Ed25519PrivateKey):
            return cls(key, alg="EdDSA", kid=kid)
        raise ValueError(f"Unsupported private key type in PEM: {type(key)!r}")

    def save(self, path: str | Path) -> None:
        """Persist the private key as PEM with 0600 permissions."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(self.to_pem())
        try:
            target.chmod(0o600)
        except OSError:
            pass

    @classmethod
    def load(cls, path: str | Path, kid: str | None = None) -> KeyPair:
        """Load a KeyPair from a PEM file."""
        return cls.from_pem(Path(path).read_bytes(), kid=kid)

    @classmethod
    def load_or_generate(
        cls,
        path: str | Path,
        alg: Literal["ES256", "EdDSA"] = "ES256",
        kid: str | None = None,
    ) -> KeyPair:
        """Load a KeyPair from disk if present, otherwise generate and persist it."""
        target = Path(path)
        if target.exists():
            return cls.load(target, kid=kid)
        kp = cls.generate_es256(kid=kid) if alg == "ES256" else cls.generate_eddsa(kid=kid)
        kp.save(target)
        return kp


def export_jwks(keypairs: Sequence[KeyPair]) -> dict[str, Any]:
    """Export a sequence of KeyPairs as an RFC 7517 JWKS document."""
    return {
        "keys": [
            kp.public_jwk(include_kid=True, include_use_and_alg=True) for kp in keypairs
        ]
    }


def derive_pairwise_user_id(
    master_secret: bytes,
    internal_user_handle: str,
    company_identifier: str,
    *,
    prefix: str = "usr_",
) -> str:
    """Derive a deterministic, opaque pairwise User ID scoped to a Company identifier.

    Per Poppy Spec 5.1:
    - Stable for the same (user, company_identifier) pair.
    - Distinct across different Companies so Companies cannot correlate Users.
    - MUST NOT contain or be derived from PII; pass an opaque internal_user_handle.
    - Output uses URL-safe base64 alphabet ([A-Za-z0-9_-]).
    """
    if not master_secret:
        raise ValueError("master_secret must be non-empty")
    if not internal_user_handle:
        raise ValueError("internal_user_handle must be non-empty")
    if not company_identifier:
        raise ValueError("company_identifier must be non-empty")
    msg = f"poppy:v1:user:{internal_user_handle}\x00{company_identifier}".encode()
    digest = hmac.new(master_secret, msg, hashlib.sha256).digest()
    return f"{prefix}{_b64url_encode(digest[:18])}"


def derive_pairwise_agent_id(
    master_secret: bytes,
    internal_agent_handle: str,
    company_identifier: str,
    *,
    prefix: str = "agt_",
) -> str:
    """Derive a deterministic, opaque pairwise Agent ID scoped to a Company identifier."""
    if not master_secret:
        raise ValueError("master_secret must be non-empty")
    if not internal_agent_handle:
        raise ValueError("internal_agent_handle must be non-empty")
    if not company_identifier:
        raise ValueError("company_identifier must be non-empty")
    msg = f"poppy:v1:agent:{internal_agent_handle}\x00{company_identifier}".encode()
    digest = hmac.new(master_secret, msg, hashlib.sha256).digest()
    return f"{prefix}{_b64url_encode(digest[:18])}"


def create_client_assertion(
    client_id: str,
    issuer: str,
    keypair: KeyPair,
    *,
    lifetime_seconds: int = MAX_CLIENT_ASSERTION_LIFETIME,
    now: int | None = None,
) -> str:
    """Create an RFC 7523 private_key_jwt client assertion per Poppy Spec 4.1.

    Rules enforced:
    - aud MUST be the Company's issuer as a single string.
    - exp MUST be at most 5 minutes (300s) after iat.
    - Includes unique, unguessable jti and iat.
    """
    if lifetime_seconds <= 0 or lifetime_seconds > MAX_CLIENT_ASSERTION_LIFETIME:
        raise ValueError(
            f"Client assertion lifetime must be 1..{MAX_CLIENT_ASSERTION_LIFETIME} seconds"
        )
    iat = int(time.time()) if now is None else int(now)
    payload = {
        "iss": client_id,
        "sub": client_id,
        "aud": issuer,
        "iat": iat,
        "exp": iat + lifetime_seconds,
        "jti": generate_random_id(),
    }
    headers = {"kid": keypair.kid, "typ": "JWT"}
    return jwt.encode(payload, keypair.private_key, algorithm=keypair.alg, headers=headers)


def create_dpop_proof(
    method: str,
    url: str,
    keypair: KeyPair,
    *,
    access_token: str | None = None,
    nonce: str | None = None,
    now: int | None = None,
) -> str:
    """Create an RFC 9449 DPoP proof JWT."""
    iat = int(time.time()) if now is None else int(now)
    headers = {
        "typ": "dpop+jwt",
        "alg": keypair.alg,
        "jwk": keypair.public_jwk(include_kid=False, include_use_and_alg=False),
    }
    payload: dict[str, Any] = {
        "htm": method.upper(),
        "htu": normalize_htu(url),
        "iat": iat,
        "jti": generate_random_id(),
    }
    if access_token is not None:
        payload["ath"] = compute_ath(access_token)
    if nonce is not None:
        payload["nonce"] = nonce
    return jwt.encode(payload, keypair.private_key, algorithm=keypair.alg, headers=headers)


def create_delegation_jwt(
    client_id: str,
    root_keypair: KeyPair,
    delegated_keypair: KeyPair,
    *,
    lifetime_seconds: int = 21600,
    now: int | None = None,
) -> str:
    """Create a Poppy 1.0 Section 5.2 delegation JWT vouching for a delegated key.

    Rules enforced:
    - typ MUST be "poppy-delegation+jwt".
    - exp MUST be at most 24 hours (86400s) after iat.
    - cnf.jwk contains ONLY the public delegated key (no private members).
    - Contains NO User ID, Agent ID, or Company identifier.
    """
    if lifetime_seconds <= 0 or lifetime_seconds > MAX_DELEGATION_LIFETIME:
        raise ValueError(
            f"Delegation lifetime must be 1..{MAX_DELEGATION_LIFETIME} seconds"
        )
    iat = int(time.time()) if now is None else int(now)
    headers = {
        "typ": "poppy-delegation+jwt",
        "alg": root_keypair.alg,
        "kid": root_keypair.kid,
    }
    payload = {
        "iss": client_id,
        "cnf": {
            "jwk": delegated_keypair.public_jwk(
                include_kid=False, include_use_and_alg=False
            )
        },
        "iat": iat,
        "exp": iat + lifetime_seconds,
        "jti": generate_random_id(),
    }
    return jwt.encode(
        payload, root_keypair.private_key, algorithm=root_keypair.alg, headers=headers
    )


def verify_delegation_jwt(
    delegation_jwt: str,
    jwks: dict[str, Any],
    *,
    expected_iss: str | None = None,
    now: int | None = None,
    leeway_seconds: int = 5,
) -> tuple[PoppyDelegationClaims, dict[str, Any]]:
    """Verify a Poppy 1.0 Section 5.2 delegation JWT against a client's JWKS."""
    try:
        unverified_header = jwt.get_unverified_header(delegation_jwt)
    except jwt.PyJWTError as exc:
        raise SessionError("invalid_session", f"Malformed delegation header: {exc}", status_code=400) from exc

    if unverified_header.get("typ") != "poppy-delegation+jwt":
        raise SessionError(
            "invalid_session",
            f"Invalid delegation typ: {unverified_header.get('typ')!r}",
            status_code=400,
        )

    alg = unverified_header.get("alg")
    if alg not in ("ES256", "PS384", "EdDSA"):
        raise SessionError(
            "invalid_session",
            f"Unsupported delegation alg: {alg!r}",
            status_code=400,
        )

    kid = unverified_header.get("kid")
    keys = jwks.get("keys", [])
    matching_jwk = next((k for k in keys if k.get("kid") == kid), None)
    if matching_jwk is None:
        raise SessionError(
            "invalid_session",
            f"Delegation signing key kid={kid!r} not found in JWKS",
            status_code=400,
        )

    try:
        pub_key = public_key_from_jwk(matching_jwk)
        claims = jwt.decode(
            delegation_jwt,
            pub_key,
            algorithms=[alg],
            options={"verify_aud": False, "verify_exp": False},
        )
    except (jwt.PyJWTError, ValueError) as exc:
        raise SessionError(
            "invalid_session", f"Delegation signature invalid: {exc}", status_code=400
        ) from exc

    current_time = int(time.time()) if now is None else int(now)
    iat = claims.get("iat")
    exp = claims.get("exp")
    if not isinstance(iat, int) or not isinstance(exp, int):
        raise SessionError("invalid_session", "Delegation missing integer iat/exp", status_code=400)
    if exp - iat > MAX_DELEGATION_LIFETIME or exp <= iat:
        raise SessionError(
            "invalid_session",
            "Delegation lifetime exceeds 24 hours or is non-positive",
            status_code=400,
        )
    if current_time > exp + leeway_seconds:
        raise SessionError("invalid_session", "Delegation has expired", status_code=400)

    if expected_iss is not None and claims.get("iss") != expected_iss:
        raise SessionError(
            "invalid_session",
            f"Delegation iss {claims.get('iss')!r} != expected {expected_iss!r}",
            status_code=400,
        )

    if FORBIDDEN_DELEGATION_CLAIMS.intersection(claims.keys()):
        raise SessionError(
            "invalid_session",
            "Delegation MUST NOT contain user, session, or company claims",
            status_code=400,
        )

    cnf = claims.get("cnf")
    if not isinstance(cnf, dict) or not isinstance(cnf.get("jwk"), dict):
        raise SessionError("invalid_session", "Delegation missing cnf.jwk", status_code=400)

    delegated_jwk = cnf["jwk"]
    if PRIVATE_JWK_MEMBERS.intersection(delegated_jwk.keys()):
        raise SessionError(
            "invalid_session",
            "Delegation cnf.jwk MUST NOT contain private key members",
            status_code=400,
        )

    return PoppyDelegationClaims.model_validate(claims), delegated_jwk
