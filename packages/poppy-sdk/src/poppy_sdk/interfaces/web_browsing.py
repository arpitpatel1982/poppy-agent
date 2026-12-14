"""Poppy v1.0 Web Browsing Interface Client (Spec Section 6 & 5.2)."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from poppy_sdk.interfaces.openapi import _check_http_protocol_errors
from poppy_sdk.models import DiscoveredCompany, PoppyProtocolError
from poppy_sdk.session import PoppySession

_HIDDEN_CODE_RE = re.compile(
    r'<input[^>]*name=["\']code["\'][^>]*value=["\']([^"\']+)["\']|'
    r'<input[^>]*value=["\']([^"\']+)["\'][^>]*name=["\']code["\']',
    re.IGNORECASE,
)


def extract_join_code_from_html(html: str) -> str | None:
    """Extract the one-time `code` hidden input value from the browser-session HTML page."""
    match = _HIDDEN_CODE_RE.search(html)
    if not match:
        return None
    return match.group(1) or match.group(2)


class WebBrowsingClient:
    """Manages Poppy v1.0 no-browse policy checks, signed-out page fetches, and browser-session joins."""

    def __init__(
        self,
        *,
        http_client: httpx.AsyncClient | None = None,
        timeout: float = 15.0,
    ) -> None:
        self._external_client = http_client
        self._timeout = timeout

    @staticmethod
    def is_browsing_allowed(company: DiscoveredCompany) -> bool:
        """Return False if the Company asks Personal Agents not to browse (`web.disabled == true`)."""
        if company.poppy_document.web and company.poppy_document.web.disabled:
            return False
        return True

    @classmethod
    def ensure_browsing_allowed(cls, company: DiscoveredCompany) -> None:
        """Raise PoppyProtocolError if `web.disabled` is true (Spec 6)."""
        if not cls.is_browsing_allowed(company):
            raise PoppyProtocolError(
                "web_browsing_disabled",
                f"{company.poppy_document.organization.name} has web.disabled=true; use its APIs or Company Agent instead",
            )

    async def fetch_page_signed_out(
        self,
        session: PoppySession,
        url: str,
        company: DiscoveredCompany,
        *,
        max_redirects: int = 5,
    ) -> httpx.Response:
        """Fetch a website page without a browser, sending Poppy-Session signed out only to organization.domain (Spec 5.2)."""
        org_domain = company.poppy_document.organization.domain.lower()
        current_url = url

        client = self._external_client or httpx.AsyncClient(timeout=self._timeout)
        owns_client = self._external_client is None
        try:
            for _ in range(max_redirects + 1):
                parts = urlsplit(current_url)
                host = (parts.hostname or "").lower()
                port = parts.port
                host_with_port = (
                    host
                    if (port is None or (parts.scheme == "https" and port == 443))
                    else f"{host}:{port}"
                )

                headers: dict[str, str] = {}
                if host_with_port == org_domain:
                    # Spec 5.2: MUST NOT send access token on website page fetches
                    headers = session.build_headers("GET", current_url, signed_out=True)

                resp = await client.get(
                    current_url, headers=headers, follow_redirects=False
                )
                if resp.status_code in (301, 302, 303, 307, 308) and "location" in resp.headers:
                    current_url = urljoin(current_url, resp.headers["location"])
                    continue
                return resp

            raise PoppyProtocolError(
                "too_many_redirects", f"Exceeded {max_redirects} redirects fetching {url}"
            )
        finally:
            if owns_client:
                await client.aclose()

    async def join_browser_session(
        self,
        session: PoppySession,
        company: DiscoveredCompany,
        *,
        browser_client: httpx.AsyncClient,
        signed_in: bool = False,
        access_token: str | None = None,
    ) -> httpx.Response:
        """Execute the 3-step Poppy Spec Section 6 browser-session cookie join.

        1. `browser_client` GETs `web.browser_session_endpoint` -> receives join cookie + hidden `code`.
        2. Agent POSTs `{browser_session_endpoint}/authorize` with `Poppy-Session` (+ optional Bearer token
           with `poppy:browser-sign-in` scope) and `{"code": code}` -> expects HTTP 204.
        3. `browser_client` POSTs `code=...` to `web.browser_session_endpoint` -> receives Session cookie.
        """
        self.ensure_browsing_allowed(company)
        endpoint = (
            company.poppy_document.web.browser_session_endpoint
            if company.poppy_document.web
            else None
        )
        if not endpoint:
            raise PoppyProtocolError(
                "browser_session_unsupported",
                "Company does not publish web.browser_session_endpoint",
            )

        # Step 1: Browser loads the browser-session page
        step1_resp = await browser_client.get(endpoint, follow_redirects=False)
        if step1_resp.status_code != 200:
            raise PoppyProtocolError(
                "browser_join_failed",
                f"Step 1 GET {endpoint} failed with HTTP {step1_resp.status_code}",
                status_code=step1_resp.status_code,
            )
        code = extract_join_code_from_html(step1_resp.text)
        if not code:
            raise PoppyProtocolError(
                "browser_join_failed",
                "Step 1 response did not contain hidden form input named 'code'",
            )

        # Step 2: Personal Agent authorizes the code out-of-band (token never touches browser)
        await self.authorize_join_code(
            session,
            endpoint=endpoint,
            code=code,
            signed_in=signed_in,
            access_token=access_token,
        )

        # Step 3: Browser submits the form with its step 1 cookie to obtain Session cookie
        step3_resp = await browser_client.post(
            endpoint,
            data={"code": code},
            follow_redirects=False,
        )
        if step3_resp.status_code >= 400:
            raise PoppyProtocolError(
                "browser_join_failed",
                f"Step 3 POST {endpoint} failed with HTTP {step3_resp.status_code}",
                status_code=step3_resp.status_code,
            )
        return step3_resp

    async def authorize_join_code(
        self,
        session: PoppySession,
        *,
        endpoint: str,
        code: str,
        signed_in: bool = False,
        access_token: str | None = None,
    ) -> bool:
        """Step 2 of browser-session join: POST `{endpoint}/authorize` with Poppy-Session (+ optional token)."""
        auth_url = f"{endpoint.rstrip('/')}/authorize"
        headers = session.build_headers(
            "POST",
            auth_url,
            access_token=access_token,
            signed_out=not signed_in,
            extra_headers={"Content-Type": "application/json"},
        )
        if self._external_client is not None:
            resp = await self._external_client.post(
                auth_url, json={"code": code}, headers=headers, follow_redirects=False
            )
        else:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.post(
                    auth_url, json={"code": code}, headers=headers, follow_redirects=False
                )

        _check_http_protocol_errors(resp)
        if resp.status_code not in (200, 204):
            body = resp.json() if resp.content else {}
            raise PoppyProtocolError(
                body.get("error", "invalid_request"),
                f"Browser join authorize returned HTTP {resp.status_code}",
                status_code=resp.status_code,
                details=body,
            )
        return True

    async def request_one_time_code(
        self,
        session: PoppySession,
        code_endpoint: str,
        *,
        signed_in: bool = True,
        access_token: str | None = None,
    ) -> dict[str, Any]:
        """Request a one-time browser sign-in code from a code-issuing endpoint (e.g. /poppy/browser-sign-in/code)."""
        headers = session.build_headers(
            "POST",
            code_endpoint,
            access_token=access_token,
            signed_out=not signed_in,
            extra_headers={"Content-Type": "application/json"},
        )
        if self._external_client is not None:
            resp = await self._external_client.post(
                code_endpoint, json={}, headers=headers, follow_redirects=False
            )
        else:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.post(
                    code_endpoint, json={}, headers=headers, follow_redirects=False
                )
        _check_http_protocol_errors(resp)
        if resp.status_code >= 400:
            raise PoppyProtocolError(
                "browser_code_failed",
                f"One-time code request failed with HTTP {resp.status_code}",
                status_code=resp.status_code,
            )
        return resp.json()

    async def redeem_one_time_code(
        self,
        redeem_endpoint: str,
        code: str,
        *,
        browser_client: httpx.AsyncClient,
    ) -> httpx.Response:
        """Redeem a one-time browser sign-in code in `browser_client` to receive the session cookie."""
        resp = await browser_client.get(
            redeem_endpoint, params={"code": code}, follow_redirects=False
        )
        if resp.status_code >= 400:
            raise PoppyProtocolError(
                "browser_redeem_failed",
                f"One-time code redeem failed with HTTP {resp.status_code}",
                status_code=resp.status_code,
            )
        return resp
