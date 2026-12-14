"""Poppy v1.0 UCP (Universal Commerce Protocol) extension (version 1) helpers."""

from __future__ import annotations

from typing import Any

import httpx

from poppy_sdk.crypto import generate_random_id
from poppy_sdk.models import (
    DiscoveredCompany,
    PoppyDiscoveryError,
    PoppyProtocolError,
    UCPAskResponse,
    UCPCheckout,
    UCPProfile,
)
from poppy_sdk.session import PoppySession

UCP_EXTENSION_NAME = "ucp"
UCP_EXTENSION_VERSION = "1"


class UCPClient:
    """Client for interacting with UCP-enabled Poppy Companies (ext-ucp v1)."""

    def __init__(
        self,
        *,
        platform_profile_url: str,
        http_client: httpx.AsyncClient | None = None,
        timeout: float = 15.0,
    ) -> None:
        self.platform_profile_url = platform_profile_url
        self._external_client = http_client
        self._timeout = timeout

    def _ucp_headers(
        self,
        session: PoppySession,
        method: str,
        url: str,
        *,
        idempotency_key: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, str]:
        extra: dict[str, str] = {
            "UCP-Agent": f'profile="{self.platform_profile_url}"',
            "Content-Type": "application/json",
        }
        if idempotency_key:
            extra["Idempotency-Key"] = idempotency_key
        if extra_headers:
            extra.update(extra_headers)
        return session.build_headers(method, url, extra_headers=extra)

    async def fetch_profile(self, company: DiscoveredCompany) -> UCPProfile:
        """Fetch `https://{organization.domain}/.well-known/ucp` without following redirects (ext-ucp §3)."""
        url = f"{company.base_url.rstrip('/')}/.well-known/ucp"
        if self._external_client is not None:
            resp = await self._external_client.get(url, follow_redirects=False)
        else:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.get(url, follow_redirects=False)

        if resp.status_code != 200:
            raise PoppyDiscoveryError(
                f"Failed to fetch UCP profile at {url}: HTTP {resp.status_code}"
            )
        return UCPProfile.model_validate(resp.json())

    async def ask(
        self,
        endpoint: str,
        session: PoppySession,
        query: str,
        *,
        conversation_id: str | None = None,
        ids: list[str] | None = None,
        context: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> UCPAskResponse:
        """Send a UCP Ask (`dev.ucp.common.ask`) query over REST with Poppy Session headers."""
        payload: dict[str, Any] = {"query": query}
        if conversation_id:
            payload["conversation"] = {"id": conversation_id}
        if ids:
            payload["ids"] = ids
        if context:
            payload["context"] = context

        headers = self._ucp_headers(
            session,
            "POST",
            endpoint,
            idempotency_key=idempotency_key or generate_random_id(prefix="idem_"),
        )
        resp = await self._send("POST", endpoint, json=payload, headers=headers)
        return UCPAskResponse.model_validate(resp.json())

    async def create_checkout(
        self,
        endpoint: str,
        session: PoppySession,
        *,
        line_items: list[dict[str, Any]],
        currency: str = "USD",
        buyer: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> UCPCheckout:
        """Create a UCP checkout session."""
        payload: dict[str, Any] = {
            "line_items": line_items,
            "currency": currency,
        }
        if buyer is not None:
            payload["buyer"] = buyer
        headers = self._ucp_headers(
            session,
            "POST",
            endpoint,
            idempotency_key=idempotency_key or generate_random_id(prefix="idem_"),
        )
        resp = await self._send("POST", endpoint, json=payload, headers=headers)
        return UCPCheckout.model_validate(resp.json())

    async def get_checkout(
        self,
        checkout_url: str,
        session: PoppySession,
    ) -> UCPCheckout:
        """Retrieve current UCP checkout status (e.g. after User escalation)."""
        headers = self._ucp_headers(session, "GET", checkout_url)
        resp = await self._send("GET", checkout_url, headers=headers)
        return UCPCheckout.model_validate(resp.json())

    async def complete_checkout(
        self,
        complete_url: str,
        session: PoppySession,
        *,
        payment_data: dict[str, Any],
        idempotency_key: str | None = None,
    ) -> UCPCheckout:
        """Complete a UCP checkout once the User has approved the checkout terms."""
        headers = self._ucp_headers(
            session,
            "POST",
            complete_url,
            idempotency_key=idempotency_key or generate_random_id(prefix="idem_"),
        )
        resp = await self._send(
            "POST",
            complete_url,
            json={"payment_data": payment_data},
            headers=headers,
        )
        return UCPCheckout.model_validate(resp.json())

    async def _send(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        json: Any = None,
    ) -> httpx.Response:
        if self._external_client is not None:
            resp = await self._external_client.request(
                method, url, json=json, headers=headers, follow_redirects=False
            )
        else:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.request(
                    method, url, json=json, headers=headers, follow_redirects=False
                )
        if resp.status_code >= 400:
            body = resp.json() if resp.content else {}
            code = body.get("code") or body.get("error") or f"http_{resp.status_code}"
            raise PoppyProtocolError(
                str(code),
                f"UCP request failed: HTTP {resp.status_code} ({code})",
                status_code=resp.status_code,
                details=body,
            )
        return resp
