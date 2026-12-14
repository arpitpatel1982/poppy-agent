"""Poppy v1.0 Discovery Client, metadata validation, and extension negotiation."""

from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

import httpx

from poppy_sdk.models import (
    DiscoveredCompany,
    OAuthAuthorizationServerMetadata,
    OAuthProtectedResourceMetadata,
    PoppyDiscoveryDocument,
    PoppyDiscoveryError,
    PoppyExtensionEntry,
)

AGENT_PROTOCOL_VERSION = "1.0"

DEFAULT_SUPPORTED_EXTENSIONS: dict[str, str] = {
    "operations": "3",
    "disclosures": "1",
    "ucp": "1",
}

_EXT_ITEM_RE = re.compile(r'"([^"]+)"\s*;\s*v\s*=\s*"([^"]+)"')


def is_version_compatible(
    company_version: str, agent_version: str = AGENT_PROTOCOL_VERSION
) -> bool:
    """Check Poppy version compatibility per Spec 3.4.

    Two versions are compatible when they have the same major version and,
    before 1.0, the same minor version.
    """
    try:
        c_major, c_minor = (int(x) for x in company_version.split(".", 1))
        a_major, a_minor = (int(x) for x in agent_version.split(".", 1))
    except (ValueError, AttributeError):
        return False
    if c_major != a_major:
        return False
    if c_major == 0:
        return c_minor == a_minor
    return True


def _version_tuple(version: str) -> tuple[int, int]:
    major, minor = version.split(".", 1)
    return int(major), int(minor)


def format_poppy_extensions_header(extensions: dict[str, str]) -> str:
    """Format an RFC 9651 List of Strings with `v` parameter for Poppy-Extensions.

    Example: `"operations";v="3", "disclosures";v="1"`
    """
    parts = [f'"{name}";v="{version}"' for name, version in extensions.items()]
    return ", ".join(parts)


def parse_poppy_extensions_header(header_value: str | None) -> dict[str, str]:
    """Parse an RFC 9651 Poppy-Extensions header into `{extension_name: version}`."""
    if not header_value:
        return {}
    result: dict[str, str] = {}
    for item in header_value.split(","):
        item = item.strip()
        if not item:
            continue
        match = _EXT_ITEM_RE.fullmatch(item)
        if not match:
            # Per Spec 3.4: when Poppy-Extensions fails to parse, request declares no extensions.
            return {}
        result[match.group(1)] = match.group(2)
    return result


def negotiate_extensions(
    company_extensions: dict[str, list[PoppyExtensionEntry]],
    agent_supported: dict[str, str] | None = None,
) -> tuple[dict[str, str], str | None]:
    """Negotiate extensions supported by both Company and Personal Agent.

    Note: `mediated-sign-in` is never declared in Poppy-Extensions (ext-mediated-sign-in §2).
    """
    supported = (
        DEFAULT_SUPPORTED_EXTENSIONS
        if agent_supported is None
        else agent_supported
    )
    negotiated: dict[str, str] = {}
    for name, wanted_version in supported.items():
        if name == "mediated-sign-in":
            continue
        entries = company_extensions.get(name, [])
        if any(entry.version == wanted_version for entry in entries):
            negotiated[name] = wanted_version
    header = format_poppy_extensions_header(negotiated) if negotiated else None
    return negotiated, header


def _normalize_origin_url(url: str) -> str:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    port = parts.port
    default_port = (scheme == "https" and port == 443) or (
        scheme == "http" and port == 80
    )
    netloc = host if (port is None or default_port) else f"{host}:{port}"
    path = parts.path.rstrip("/")
    return urlunsplit((scheme, netloc, path, "", ""))


def _extract_host_with_port(url: str) -> str:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    port = parts.port
    if port is None or (parts.scheme.lower() == "https" and port == 443):
        return host
    return f"{host}:{port}"


def _build_rfc8414_metadata_url(issuer: str) -> str:
    """Build RFC 8414 §3.1 authorization server metadata URL from issuer."""
    parts = urlsplit(issuer)
    path = parts.path.rstrip("/")
    well_known_path = (
        f"/.well-known/oauth-authorization-server{path}"
        if path
        else "/.well-known/oauth-authorization-server"
    )
    return urlunsplit((parts.scheme, parts.netloc, well_known_path, "", ""))


def _validate_scheme(url: str, *, allow_insecure_http: bool) -> None:
    scheme = urlsplit(url).scheme.lower()
    if scheme == "https":
        return
    if allow_insecure_http and scheme == "http":
        return
    raise PoppyDiscoveryError(f"Non-HTTPS URL rejected by Poppy protocol: {url!r}")


class DiscoveryClient:
    """Discovers and validates a Poppy v1.0 Company."""

    def __init__(
        self,
        http_client: httpx.AsyncClient | None = None,
        *,
        supported_extensions: dict[str, str] | None = None,
        allow_insecure_http: bool = False,
        timeout: float = 15.0,
    ) -> None:
        self._external_client = http_client
        self._supported_extensions = (
            dict(DEFAULT_SUPPORTED_EXTENSIONS)
            if supported_extensions is None
            else dict(supported_extensions)
        )
        self._allow_insecure_http = allow_insecure_http
        self._timeout = timeout

    async def discover(
        self,
        base_url: str,
        *,
        supported_extensions: dict[str, str] | None = None,
        allow_insecure_http: bool | None = None,
    ) -> DiscoveredCompany:
        """Fetch and validate poppy.json, protected resource, and OAuth AS metadata."""
        allow_http = (
            self._allow_insecure_http
            if allow_insecure_http is None
            else allow_insecure_http
        )
        ext_map = (
            self._supported_extensions
            if supported_extensions is None
            else supported_extensions
        )

        normalized_base = base_url.rstrip("/")
        if "://" not in normalized_base:
            normalized_base = f"https://{normalized_base}"
        _validate_scheme(normalized_base, allow_insecure_http=allow_http)

        if self._external_client is not None:
            return await self._discover_with_client(
                self._external_client,
                normalized_base,
                ext_map=ext_map,
                allow_http=allow_http,
            )

        async with httpx.AsyncClient(timeout=self._timeout) as client:
            return await self._discover_with_client(
                client,
                normalized_base,
                ext_map=ext_map,
                allow_http=allow_http,
            )

    async def _discover_with_client(
        self,
        client: httpx.AsyncClient,
        normalized_base: str,
        *,
        ext_map: dict[str, str],
        allow_http: bool,
    ) -> DiscoveredCompany:
        # Step 1: Fetch /.well-known/poppy.json following redirects safely
        poppy_url = f"{normalized_base}/.well-known/poppy.json"
        resp = await client.get(poppy_url, follow_redirects=True)
        if resp.status_code != 200:
            raise PoppyDiscoveryError(
                f"Failed to fetch {poppy_url}: HTTP {resp.status_code}"
            )

        # Verify every redirect hop used HTTPS (unless allow_http)
        for hist in resp.history:
            loc = hist.headers.get("location")
            if loc:
                resolved = str(hist.url.join(loc))
                _validate_scheme(resolved, allow_insecure_http=allow_http)

        final_url = str(resp.url)
        _validate_scheme(final_url, allow_insecure_http=allow_http)
        final_parts = urlsplit(final_url)

        # Spec 3: final path must end with /.well-known/poppy.json and have no query.
        # Note: support mounted prefixes (e.g. /mock-company/.well-known/poppy.json)
        # only when the caller explicitly passed that prefix in normalized_base.
        base_path = urlsplit(normalized_base).path.rstrip("/")
        expected_path = f"{base_path}/.well-known/poppy.json"
        if final_parts.query or final_parts.path not in (
            "/.well-known/poppy.json",
            expected_path,
        ):
            raise PoppyDiscoveryError(
                f"poppy.json final URL must have well-known path and no query: {final_url!r}"
            )

        try:
            doc = PoppyDiscoveryDocument.model_validate(resp.json())
        except Exception as exc:
            raise PoppyDiscoveryError(f"Invalid poppy.json schema: {exc}") from exc

        # Validate organization.domain matches host (case-insensitive)
        served_host = _extract_host_with_port(final_url)
        if doc.organization.domain.lower() != served_host.lower():
            raise PoppyDiscoveryError(
                f"organization.domain {doc.organization.domain!r} does not match serving host {served_host!r}"
            )

        # Step 2: Version compatibility check & supported_versions selection (Spec 3.4)
        doc = await self._select_compatible_version(
            client, doc, served_host=served_host, allow_http=allow_http
        )

        # Compute effective base URL (origin + any explicit mount prefix)
        scheme = final_parts.scheme.lower()
        origin_url = f"{scheme}://{served_host}"
        effective_base = f"{origin_url}{base_path}"

        # Step 3: Fetch /.well-known/oauth-protected-resource (RFC 9728)
        pr_url = f"{effective_base}/.well-known/oauth-protected-resource"
        pr_resp = await client.get(pr_url, follow_redirects=False)
        protected_resource: OAuthProtectedResourceMetadata | None = None
        selected_issuer: str | None = None

        if pr_resp.status_code == 404:
            if doc.auth and doc.auth.issuer:
                raise PoppyDiscoveryError(
                    "poppy.json specifies auth.issuer but /.well-known/oauth-protected-resource returned 404"
                )
        elif pr_resp.status_code == 200:
            try:
                protected_resource = OAuthProtectedResourceMetadata.model_validate(
                    pr_resp.json()
                )
            except Exception as exc:
                raise PoppyDiscoveryError(
                    f"Invalid oauth-protected-resource metadata: {exc}"
                ) from exc

            expected_resources = {
                _normalize_origin_url(origin_url),
                _normalize_origin_url(effective_base),
            }
            if _normalize_origin_url(protected_resource.resource) not in expected_resources:
                raise PoppyDiscoveryError(
                    f"Protected resource {protected_resource.resource!r} does not match {effective_base!r}"
                )

            servers = protected_resource.authorization_servers
            if not servers:
                if doc.auth and doc.auth.issuer:
                    raise PoppyDiscoveryError(
                        "poppy.json specifies auth.issuer but authorization_servers is empty"
                    )
            elif len(servers) == 1:
                selected_issuer = servers[0]
                if doc.auth and doc.auth.issuer and doc.auth.issuer != selected_issuer:
                    raise PoppyDiscoveryError(
                        f"auth.issuer {doc.auth.issuer!r} does not match authorization_servers[0] {selected_issuer!r}"
                    )
            else:
                if not (doc.auth and doc.auth.issuer):
                    raise PoppyDiscoveryError(
                        "Multiple authorization_servers listed; poppy.json MUST specify auth.issuer"
                    )
                if doc.auth.issuer not in servers:
                    raise PoppyDiscoveryError(
                        f"auth.issuer {doc.auth.issuer!r} not in authorization_servers {servers!r}"
                    )
                selected_issuer = doc.auth.issuer
        else:
            raise PoppyDiscoveryError(
                f"Failed to fetch {pr_url}: HTTP {pr_resp.status_code}"
            )

        # Step 4: Fetch and validate OAuth Authorization Server Metadata (RFC 8414)
        auth_server: OAuthAuthorizationServerMetadata | None = None
        if selected_issuer is not None:
            _validate_scheme(selected_issuer, allow_insecure_http=allow_http)
            as_url = _build_rfc8414_metadata_url(selected_issuer)
            as_resp = await client.get(as_url, follow_redirects=False)
            # Fallback for mounted prefix servers that serve /.well-known/oauth-authorization-server under prefix
            if as_resp.status_code == 404 and base_path:
                as_resp = await client.get(
                    f"{effective_base}/.well-known/oauth-authorization-server",
                    follow_redirects=False,
                )
            if as_resp.status_code != 200:
                raise PoppyDiscoveryError(
                    f"Failed to fetch OAuth AS metadata from {as_url}: HTTP {as_resp.status_code}"
                )
            try:
                auth_server = OAuthAuthorizationServerMetadata.model_validate(
                    as_resp.json()
                )
            except Exception as exc:
                raise PoppyDiscoveryError(
                    f"Invalid oauth-authorization-server metadata: {exc}"
                ) from exc

            # Exact character-for-character issuer match (Spec 3.2)
            if auth_server.issuer != selected_issuer:
                raise PoppyDiscoveryError(
                    f"OAuth AS metadata issuer {auth_server.issuer!r} != selected issuer {selected_issuer!r}"
                )

            # Verify protected_resources includes the Company's domain (Spec 3.2)
            normalized_pr = {
                _normalize_origin_url(r) for r in auth_server.protected_resources
            }
            expected_targets = {
                _normalize_origin_url(origin_url),
                _normalize_origin_url(effective_base),
            }
            if not normalized_pr.intersection(expected_targets):
                raise PoppyDiscoveryError(
                    f"OAuth AS protected_resources {auth_server.protected_resources!r} "
                    f"does not include {origin_url!r}"
                )

            if "refresh_token" not in auth_server.grant_types_supported:
                raise PoppyDiscoveryError(
                    "OAuth AS grant_types_supported MUST include 'refresh_token'"
                )

        # Company identifier (Spec 3.2): issuer if present, else https://{domain}
        company_id = (
            selected_issuer
            if selected_issuer is not None
            else _normalize_origin_url(origin_url)
        )

        # Step 5: Negotiate extensions
        negotiated, ext_header = negotiate_extensions(doc.extensions, ext_map)

        return DiscoveredCompany(
            base_url=effective_base,
            company_id=company_id,
            poppy_document=doc,
            protected_resource=protected_resource,
            auth_server=auth_server,
            negotiated_extensions=negotiated,
            poppy_extensions_header=ext_header,
        )

    async def _select_compatible_version(
        self,
        client: httpx.AsyncClient,
        doc: PoppyDiscoveryDocument,
        *,
        served_host: str,
        allow_http: bool,
    ) -> PoppyDiscoveryDocument:
        compatible: list[tuple[tuple[int, int], str, str | None]] = []
        if is_version_compatible(doc.protocol_version):
            compatible.append((_version_tuple(doc.protocol_version), doc.protocol_version, None))

        for ver, url in doc.supported_versions.items():
            if is_version_compatible(ver):
                compatible.append((_version_tuple(ver), ver, url))

        if not compatible:
            raise PoppyDiscoveryError(
                f"No compatible Poppy protocol version found (company={doc.protocol_version!r})"
            )

        compatible.sort(key=lambda item: item[0], reverse=True)
        _, chosen_ver, chosen_url = compatible[0]
        if chosen_url is None:
            return doc

        # Spec 3.4: supported_versions URL must be HTTPS on same host, no redirects
        _validate_scheme(chosen_url, allow_insecure_http=allow_http)
        if _extract_host_with_port(chosen_url).lower() != served_host.lower():
            raise PoppyDiscoveryError(
                f"supported_versions URL {chosen_url!r} is on a different host than {served_host!r}"
            )
        ver_resp = await client.get(chosen_url, follow_redirects=False)
        if ver_resp.status_code != 200:
            raise PoppyDiscoveryError(
                f"Failed to fetch version document {chosen_url}: HTTP {ver_resp.status_code}"
            )
        ver_doc = PoppyDiscoveryDocument.model_validate(ver_resp.json())
        if ver_doc.protocol_version != chosen_ver:
            raise PoppyDiscoveryError(
                f"Version document protocol_version {ver_doc.protocol_version!r} != {chosen_ver!r}"
            )
        if ver_doc.organization.domain.lower() != served_host.lower():
            raise PoppyDiscoveryError(
                f"Version document domain {ver_doc.organization.domain!r} != {served_host!r}"
            )
        return ver_doc
