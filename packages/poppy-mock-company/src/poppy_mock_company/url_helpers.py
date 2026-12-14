"""Dynamic URL resolution supporting standalone and mounted FastAPI deployments."""

from __future__ import annotations

from urllib.parse import urlparse

from fastapi import Request


def normalize_prefix(prefix: str) -> str:
    """Normalize a mount prefix to '' or '/segment' with no trailing slash."""
    cleaned = prefix.strip()
    if not cleaned or cleaned == "/":
        return ""
    if not cleaned.startswith("/"):
        cleaned = "/" + cleaned
    return cleaned.rstrip("/")


def resolve_base_url(
    request: Request,
    configured_base_url: str = "",
    mount_prefix: str = "",
) -> str:
    """Resolve the external base URL (including mount prefix) without trailing slash.

    Works identically when:
    - Run standalone on http://localhost:8001
    - Mounted inside a parent FastAPI app at /mock-company (via root_path or mount_prefix)
    - Served behind a reverse proxy setting X-Forwarded-Proto / X-Forwarded-Host
    - Explicitly configured with base_url
    """
    norm_mount = normalize_prefix(mount_prefix)

    if configured_base_url:
        base = configured_base_url.rstrip("/")
        if norm_mount and not base.endswith(norm_mount):
            base = f"{base}{norm_mount}"
        return base

    forwarded_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip()
    forwarded_host = request.headers.get("x-forwarded-host", "").split(",")[0].strip()

    scheme = forwarded_proto or request.url.scheme or "http"
    host = forwarded_host or request.headers.get("host") or request.url.netloc

    root_path = normalize_prefix(str(request.scope.get("root_path", "")))
    effective_prefix = root_path or norm_mount

    return f"{scheme}://{host}{effective_prefix}".rstrip("/")


def resolve_origin_and_domain(
    request: Request,
    configured_base_url: str = "",
    mount_prefix: str = "",
) -> tuple[str, str]:
    """Return (origin_without_path, domain_with_optional_nondefault_port)."""
    base = resolve_base_url(request, configured_base_url, mount_prefix)
    parsed = urlparse(base)
    domain = parsed.netloc.lower()
    if parsed.scheme == "https" and domain.endswith(":443"):
        domain = domain[:-4]
    elif parsed.scheme == "http" and domain.endswith(":80"):
        domain = domain[:-3]
    origin = f"{parsed.scheme}://{domain}"
    return origin, domain


def build_url(
    request: Request,
    path: str,
    configured_base_url: str = "",
    mount_prefix: str = "",
) -> str:
    """Join the dynamically resolved base URL with a relative path."""
    base = resolve_base_url(request, configured_base_url, mount_prefix)
    if not path.startswith("/"):
        path = "/" + path
    return f"{base}{path}"
