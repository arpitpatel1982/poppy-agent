"""Interface 4: Web Browsing, Tasks/Feedback, Website Operations, and UCP Checkout."""

from __future__ import annotations

import html
import time
from decimal import Decimal
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from poppy_mock_company.data import DEMO_USER, find_product
from poppy_mock_company.operations import (
    can_session_approve,
    serialize_operation,
    should_decline_approval,
)
from poppy_mock_company.session import (
    PoppyProtocolError,
    parse_poppy_approval,
    verify_poppy_request,
)
from poppy_mock_company.state import (
    BrowserCodeRecord,
    BrowserCookieRecord,
    MockCompanyState,
    random_id,
)
from poppy_mock_company.url_helpers import build_url, resolve_base_url

JOIN_COOKIE_NAME = "poppy_join"
SESSION_COOKIE_NAME = "manzanita_poppy_session"


def create_web_router(
    state: MockCompanyState,
    configured_base_url: str = "",
    mount_prefix: str = "",
) -> APIRouter:
    router = APIRouter(tags=["web"])

    # ------------------------------------------------------------------
    # Interface 4A: 2-step Browser Sign-In (/poppy/browser-sign-in/code & /redeem)
    # ------------------------------------------------------------------
    @router.post("/poppy/browser-sign-in/code")
    async def browser_sign_in_code(request: Request) -> JSONResponse:
        try:
            ctx = verify_poppy_request(
                request,
                state,
                configured_base_url=configured_base_url,
                mount_prefix=mount_prefix,
                require_session=True,
                require_auth=True,
                required_scopes=["poppy:browser-sign-in"],
            )
        except PoppyProtocolError as err:
            return err.to_response()

        assert ctx.session is not None and ctx.access_token is not None

        code = random_id("bsi", 16)
        state.browser_codes[code] = BrowserCodeRecord(
            code=code,
            join_cookie=None,
            expires_at=time.time() + 120,
            authorized=True,
            redeemed=False,
            sid=ctx.session.sid,
            client_id=ctx.session.client_id,
            sub=ctx.session.sub,
            account_id=ctx.access_token.account_id,
            scopes=list(ctx.access_token.scopes),
            extensions=dict(ctx.extensions),
        )
        redeem_url = build_url(
            request,
            f"/poppy/browser-sign-in/redeem?code={code}",
            configured_base_url,
            mount_prefix,
        )
        return JSONResponse(
            {
                "code": code,
                "redeem_url": redeem_url,
                "expires_in": 120,
            },
            headers={"Cache-Control": "no-store"},
        )

    @router.get("/poppy/browser-sign-in/redeem")
    async def browser_sign_in_redeem(request: Request, code: str = ""):
        rec = state.browser_codes.get(code)
        if (
            rec is None
            or not rec.authorized
            or rec.redeemed
            or rec.expires_at < time.time()
            or rec.sid is None
            or rec.client_id is None
            or rec.sub is None
        ):
            return HTMLResponse(
                "<h1>Invalid or Expired Sign-In Code</h1><p>Please request a fresh browser sign-in code.</p>",
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )

        rec.redeemed = True
        cookie_val = random_id("mses", 18)
        state.browser_cookies[cookie_val] = BrowserCookieRecord(
            cookie_value=cookie_val,
            sid=rec.sid,
            client_id=rec.client_id,
            sub=rec.sub,
            account_id=rec.account_id,
            scopes=list(rec.scopes),
            extensions=dict(rec.extensions),
        )

        orders_url = build_url(request, "/account/orders", configured_base_url, mount_prefix)
        resp = RedirectResponse(orders_url, status_code=302)
        resp.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=cookie_val,
            httponly=True,
            samesite="lax",
            path="/",
            max_age=3600,
        )
        resp.headers["Cache-Control"] = "no-store"
        return resp

    # ------------------------------------------------------------------
    # Interface 4B: Poppy v1.0 Spec 3-step Browser Join (/poppy/browser-session)
    # ------------------------------------------------------------------
    @router.get("/poppy/browser-session", response_class=HTMLResponse)
    async def browser_session_get(request: Request) -> HTMLResponse:
        code = random_id("bc", 16)
        join_cookie = random_id("pj", 16)
        state.browser_codes[code] = BrowserCodeRecord(
            code=code,
            join_cookie=join_cookie,
            expires_at=time.time() + 60,
        )
        action_url = build_url(request, "/poppy/browser-session", configured_base_url, mount_prefix)
        page = f"""<!doctype html>
<title>Connecting to Manzanita Supply</title>
<form method="post" action="{html.escape(action_url)}">
  <input type="hidden" name="code" value="{html.escape(code)}">
  <button type="submit">Continue</button>
</form>"""
        resp = HTMLResponse(
            page,
            headers={
                "Cache-Control": "no-store",
                "Content-Security-Policy": "frame-ancestors 'none'",
                "Cross-Origin-Opener-Policy": "same-origin",
            },
        )
        resp.set_cookie(
            key=JOIN_COOKIE_NAME,
            value=join_cookie,
            httponly=True,
            samesite="strict",
            path="/",
            max_age=60,
        )
        return resp

    @router.post("/poppy/browser-session/authorize")
    async def browser_session_authorize(request: Request) -> JSONResponse:
        has_token = "authorization" in request.headers
        try:
            ctx = verify_poppy_request(
                request,
                state,
                configured_base_url=configured_base_url,
                mount_prefix=mount_prefix,
                require_session=True,
                require_auth=False,
                required_scopes=["poppy:browser-sign-in"] if has_token else None,
            )
        except PoppyProtocolError as err:
            return err.to_response()

        assert ctx.session is not None
        body = await request.json()
        code = str(body.get("code", ""))
        rec = state.browser_codes.get(code)
        if rec is None or rec.authorized or rec.redeemed or rec.expires_at < time.time():
            return JSONResponse({"error": "invalid_request"}, status_code=400)

        rec.authorized = True
        rec.sid = ctx.session.sid
        rec.client_id = ctx.session.client_id
        rec.sub = ctx.session.sub
        rec.extensions = dict(ctx.extensions)
        if ctx.access_token is not None:
            rec.account_id = ctx.access_token.account_id
            rec.scopes = list(ctx.access_token.scopes)
        return JSONResponse({}, status_code=204)

    @router.post("/poppy/browser-session")
    async def browser_session_post(request: Request):
        form = await request.form()
        code = str(form.get("code", ""))
        join_cookie = request.cookies.get(JOIN_COOKIE_NAME)
        rec = state.browser_codes.get(code)

        if rec is not None and not rec.redeemed:
            rec.redeemed = True
        else:
            return HTMLResponse("<h1>Invalid browser session code</h1>", status_code=400)

        if (
            not rec.authorized
            or rec.expires_at < time.time()
            or rec.join_cookie != join_cookie
            or rec.sid is None
            or rec.client_id is None
            or rec.sub is None
        ):
            return HTMLResponse("<h1>Browser session verification failed</h1>", status_code=400)

        cookie_val = random_id("mses", 18)
        state.browser_cookies[cookie_val] = BrowserCookieRecord(
            cookie_value=cookie_val,
            sid=rec.sid,
            client_id=rec.client_id,
            sub=rec.sub,
            account_id=rec.account_id,
            scopes=list(rec.scopes),
            extensions=dict(rec.extensions),
        )
        target = "/account/orders" if rec.account_id else "/shop"
        target_url = build_url(request, target, configured_base_url, mount_prefix)
        resp = RedirectResponse(target_url, status_code=302)
        resp.delete_cookie(JOIN_COOKIE_NAME, path="/")
        resp.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=cookie_val,
            httponly=True,
            samesite="lax",
            path="/",
            max_age=3600,
        )
        return resp

    # ------------------------------------------------------------------
    # Storefront & Account HTML Pages
    # ------------------------------------------------------------------
    @router.get("/shop", response_class=HTMLResponse)
    async def shop_page(request: Request) -> HTMLResponse:
        cookie_val = request.cookies.get(SESSION_COOKIE_NAME)
        cookie_rec = state.browser_cookies.get(cookie_val) if cookie_val else None
        orders_url = build_url(request, "/account/orders", configured_base_url, mount_prefix)

        if cookie_rec and cookie_rec.account_id:
            status_html = (
                f'<div class="banner signed-in">Signed in as <strong>{html.escape(DEMO_USER["name"])}</strong> '
                f'(Poppy Session <code>{html.escape(cookie_rec.sid)}</code>) — '
                f'<a href="{html.escape(orders_url)}">View Orders</a></div>'
            )
        elif cookie_rec:
            status_html = (
                f'<div class="banner">Browsing in Poppy Session '
                f'<code>{html.escape(cookie_rec.sid)}</code> (signed out)</div>'
            )
        else:
            status_html = '<div class="banner">Browsing as guest — Manzanita Supply Outdoor Gear</div>'

        cards = "\n".join(
            f"""
            <article class="product">
              <div class="cat">{html.escape(p['category'])}</div>
              <h2>{html.escape(p['name'])}</h2>
              <p>{html.escape(p['description'])}</p>
              <div class="price">${html.escape(p['price']['amount'])} {html.escape(p['price']['currency'])}</div>
              <div class="sku">SKU: <code>{html.escape(p['sku'])}</code></div>
            </article>
            """
            for p in state.products
        )

        page = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Manzanita Supply — Outdoor Gear Storefront</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #f5f7f4; color: #1a261e; margin: 0; padding: 28px; }}
    .wrap {{ max-width: 920px; margin: 0 auto; }}
    .banner {{ background: #e8f1eb; border: 1px solid #c7dccd; padding: 12px 16px; border-radius: 10px; margin-bottom: 24px; font-size: 14px; }}
    .banner.signed-in {{ background: #dff2e6; border-color: #96c7a8; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(260px, 1fr)); gap: 16px; }}
    .product {{ background: #fff; border: 1px solid #d9e2db; border-radius: 12px; padding: 18px; }}
    .cat {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: #2f6b48; font-weight: 700; }}
    h2 {{ font-size: 17px; margin: 6px 0 8px; }}
    .price {{ font-weight: 700; font-size: 16px; margin-top: 10px; }}
    .sku {{ font-size: 12px; color: #5b6b61; margin-top: 4px; }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>Manzanita Supply</h1>
    {status_html}
    <div class="grid">{cards}</div>
  </div>
</body>
</html>"""
        return HTMLResponse(page)

    @router.get("/account/orders", response_class=HTMLResponse)
    async def account_orders_page(request: Request) -> HTMLResponse:
        cookie_val = request.cookies.get(SESSION_COOKIE_NAME)
        cookie_rec = state.browser_cookies.get(cookie_val) if cookie_val else None
        shop_url = build_url(request, "/shop", configured_base_url, mount_prefix)

        if cookie_rec is None or cookie_rec.account_id is None:
            return HTMLResponse(
                f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8" /><title>Sign In Required — Manzanita Supply</title></head>
<body>
  <h1>Sign in required</h1>
  <p>Please sign in via Poppy Browser Sign-In to view your Manzanita Supply orders.</p>
  <p><a href="{html.escape(shop_url)}">Back to Shop</a></p>
</body>
</html>""",
                status_code=401,
            )

        orders = [o for o in state.orders.values() if o["account_id"] == cookie_rec.account_id]
        order_rows = "\n".join(
            f"""
            <section class="order">
              <div class="order-head">
                <strong>Order {html.escape(o['order_number'])}</strong>
                <code>{html.escape(o['order_id'])}</code>
                <span class="status">{html.escape(o['status'])}</span>
              </div>
              <ul>
                {"".join(f"<li>{html.escape(i['name'])} (SKU: {html.escape(i['sku'])}) — ${html.escape(i['unit_price']['amount'])} [{html.escape(i['status'])}]</li>" for i in o['items'])}
              </ul>
            </section>
            """
            for o in orders
        )

        page = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Your Orders — Manzanita Supply</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #f5f7f4; color: #1a261e; margin: 0; padding: 28px; }}
    .wrap {{ max-width: 780px; margin: 0 auto; }}
    .meta {{ background: #dff2e6; border: 1px solid #96c7a8; border-radius: 10px; padding: 12px 16px; margin-bottom: 20px; font-size: 14px; }}
    .order {{ background: #fff; border: 1px solid #d9e2db; border-radius: 12px; padding: 18px; margin-bottom: 14px; }}
    .order-head {{ display: flex; gap: 12px; align-items: center; margin-bottom: 8px; }}
    .status {{ margin-left: auto; background: #eef5f0; color: #245c3c; padding: 3px 9px; border-radius: 999px; font-size: 12px; font-weight: 600; }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>Manzanita Supply — Your Orders</h1>
    <div class="meta">
      Signed in as <strong>{html.escape(DEMO_USER['name'])}</strong> ({html.escape(DEMO_USER['email'])}) ·
      Poppy Session <code>{html.escape(cookie_rec.sid)}</code> ·
      Scopes: <code>{html.escape(" ".join(cookie_rec.scopes))}</code>
    </div>
    {order_rows}
    <p><a href="{html.escape(shop_url)}">Back to Shop</a></p>
  </div>
</body>
</html>"""
        return HTMLResponse(page)

    # ------------------------------------------------------------------
    # Poppy Tasks & Feedback (Section 9)
    # ------------------------------------------------------------------
    @router.get("/poppy/tasks")
    async def poppy_tasks(request: Request) -> JSONResponse:
        if "poppy-session" in request.headers:
            try:
                verify_poppy_request(
                    request,
                    state,
                    configured_base_url=configured_base_url,
                    mount_prefix=mount_prefix,
                    require_session=True,
                    require_auth=False,
                )
            except PoppyProtocolError as err:
                return err.to_response()

        base = resolve_base_url(request, configured_base_url, mount_prefix)
        return JSONResponse(
            {
                "excluded_tasks": [
                    {
                        "task": "Close an account",
                        "alternative": {
                            "instructions": "Account closure must be completed by the account holder on the website.",
                            "references": [{"type": "web", "url": f"{base}/account/orders"}],
                        },
                    }
                ],
                "feedback": {"endpoint": f"{base}/poppy/feedback"},
            },
            headers={"Cache-Control": "private, max-age=300"},
        )

    @router.post("/poppy/feedback")
    async def poppy_feedback(request: Request) -> JSONResponse:
        try:
            ctx = verify_poppy_request(
                request,
                state,
                configured_base_url=configured_base_url,
                mount_prefix=mount_prefix,
                require_session=True,
                require_auth=False,
            )
        except PoppyProtocolError as err:
            return err.to_response()

        body = await request.json()
        task = body.get("task")
        description = body.get("description")
        if (
            not isinstance(task, str)
            or not task.strip()
            or len(task) > 200
            or not isinstance(description, str)
            or not description.strip()
            or len(description) > 2000
        ):
            return JSONResponse({"error": "invalid_request"}, status_code=400)

        state.feedback_reports.append(
            {
                "sid": ctx.session.sid if ctx.session else None,
                "task": task,
                "description": description,
            }
        )
        return JSONResponse({}, status_code=202)

    # ------------------------------------------------------------------
    # Website Operations Endpoint (ext-operations §4 & §6)
    # ------------------------------------------------------------------
    @router.post("/poppy/operations")
    async def website_operations_endpoint(request: Request) -> JSONResponse:
        try:
            ctx = verify_poppy_request(
                request,
                state,
                configured_base_url=configured_base_url,
                mount_prefix=mount_prefix,
                require_session=True,
                require_auth=False,
            )
        except PoppyProtocolError as err:
            return err.to_response()

        assert ctx.session is not None
        body = await request.json()
        ref = str(body.get("ref", ""))
        op_id = state.operations_by_ref.get(ref)
        rec = state.operations.get(op_id) if op_id else None
        account_id = ctx.access_token.account_id if ctx.access_token else None

        if rec is None or rec.interface != "website":
            return JSONResponse({"error": "invalid_request"}, status_code=400)
        if rec.account_id is not None and account_id is None:
            return JSONResponse(
                {"error": "unauthorized"},
                status_code=401,
                headers={"WWW-Authenticate": 'Bearer realm="manzanita"'},
            )
        if not can_session_approve(rec, ctx.session, account_id):
            return JSONResponse({"error": "invalid_request"}, status_code=400)

        raw_approval = request.headers.get("poppy-approval")
        if raw_approval:
            approval = parse_poppy_approval(raw_approval)
            if (
                approval is None
                or approval["operation_id"] != rec.operation_id
                or approval["revision"] != rec.revision
                or rec.expires_at_ts < time.time()
            ):
                return JSONResponse(
                    {"error": "approval_required", "operation": serialize_operation(rec)},
                    status_code=403,
                )
            base = resolve_base_url(request, configured_base_url, mount_prefix)
            declined = should_decline_approval(rec, approval, base_url=base)
            if declined is not None:
                return JSONResponse({"error": "approval_declined", **declined}, status_code=403)
            rec.status = "approved"
            rec.approval = dict(approval)
            return JSONResponse({}, status_code=204)

        if rec.status in ("approved", "performing", "performed"):
            return JSONResponse({"operation_id": rec.operation_id, "status": rec.status}, status_code=200)
        if rec.expires_at_ts < time.time():
            return JSONResponse({"error": "invalid_request"}, status_code=400)
        return JSONResponse(
            {"error": "approval_required", "operation": serialize_operation(rec)},
            status_code=403,
        )

    # ------------------------------------------------------------------
    # UCP Extension: Profile & Checkout Demo (/ucp/checkout)
    # ------------------------------------------------------------------
    @router.get("/.well-known/ucp")
    async def ucp_profile(request: Request) -> JSONResponse:
        base = resolve_base_url(request, configured_base_url, mount_prefix)
        return JSONResponse(
            {
                "ucp_version": "2026-01-11",
                "business": {
                    "name": "Manzanita Supply",
                    "url": base,
                },
                "capabilities": [
                    {
                        "name": "dev.ucp.shopping.checkout",
                        "endpoint": f"{base}/ucp/checkout",
                        "transport": "rest",
                    }
                ],
                "payment_handlers": ["card_on_file", "manzanita_demo_pay"],
            }
        )

    @router.post("/ucp/checkout")
    async def create_ucp_checkout(request: Request) -> JSONResponse:
        try:
            ctx = verify_poppy_request(
                request,
                state,
                configured_base_url=configured_base_url,
                mount_prefix=mount_prefix,
                require_session=("poppy-session" in request.headers),
                require_auth=False,
            )
        except PoppyProtocolError as err:
            return err.to_response()

        body = await request.json()
        raw_items = body.get("line_items") or []
        if not isinstance(raw_items, list) or not raw_items:
            return JSONResponse(
                {"error": {"code": "invalid_request", "message": "line_items is required"}},
                status_code=400,
            )

        line_items: list[dict[str, Any]] = []
        subtotal = Decimal("0.00")
        for entry in raw_items:
            sku = str(entry.get("sku", ""))
            qty = int(entry.get("quantity", 1))
            product = find_product(sku)
            if product is None or qty <= 0:
                return JSONResponse(
                    {"error": {"code": "item_not_found", "message": f"Unknown SKU: {sku}"}},
                    status_code=404,
                )
            unit = Decimal(product["price"]["amount"])
            line_total = unit * qty
            subtotal += line_total
            line_items.append(
                {
                    "sku": sku,
                    "name": product["name"],
                    "quantity": qty,
                    "unit_price": product["price"],
                    "line_total": {"amount": f"{line_total:.2f}", "currency": "USD"},
                }
            )

        signed_in = ctx.access_token is not None
        shipping_address = body.get("shipping_address") or (
            DEMO_USER["shipping_address"] if signed_in else None
        )
        checkout_id = random_id("chk", 6)
        status = "ready_for_complete" if shipping_address else "incomplete"
        base = resolve_base_url(request, configured_base_url, mount_prefix)

        checkout: dict[str, Any] = {
            "checkout_id": checkout_id,
            "status": status,
            "line_items": line_items,
            "totals": {
                "subtotal": {"amount": f"{subtotal:.2f}", "currency": "USD"},
                "shipping": {"amount": "0.00", "currency": "USD"},
                "total": {"amount": f"{subtotal:.2f}", "currency": "USD"},
            },
            "signed_in": signed_in,
            "session_id": ctx.session.sid if ctx.session else None,
            "shipping_address": shipping_address,
            "continue_url": f"{base}/shop?checkout_id={checkout_id}",
            "messages": (
                []
                if signed_in
                else [
                    {
                        "code": "identity_optional",
                        "text": "Sign in to Manzanita Supply to auto-fill your saved shipping address.",
                    }
                ]
            ),
        }
        state.ucp_checkouts[checkout_id] = checkout
        return JSONResponse(checkout, status_code=201)

    @router.get("/ucp/checkout/{checkout_id}")
    async def get_ucp_checkout(checkout_id: str) -> JSONResponse:
        checkout = state.ucp_checkouts.get(checkout_id)
        if checkout is None:
            return JSONResponse({"error": {"code": "not_found"}}, status_code=404)
        return JSONResponse(checkout)

    @router.post("/ucp/checkout/{checkout_id}/complete")
    async def complete_ucp_checkout(checkout_id: str, request: Request) -> JSONResponse:
        try:
            verify_poppy_request(
                request,
                state,
                configured_base_url=configured_base_url,
                mount_prefix=mount_prefix,
                require_session=("poppy-session" in request.headers),
                require_auth=False,
            )
        except PoppyProtocolError as err:
            return err.to_response()

        checkout = state.ucp_checkouts.get(checkout_id)
        if checkout is None:
            return JSONResponse({"error": {"code": "not_found"}}, status_code=404)
        if checkout["status"] == "completed":
            return JSONResponse(checkout, status_code=200)

        body = await request.json() if (await request.body()) else {}
        if body.get("shipping_address"):
            checkout["shipping_address"] = body["shipping_address"]
        if not checkout.get("shipping_address"):
            return JSONResponse(
                {"error": {"code": "missing_shipping_address", "message": "Shipping address required"}},
                status_code=400,
            )

        checkout["status"] = "completed"
        checkout["order_id"] = random_id("ord", 4)
        return JSONResponse(checkout, status_code=200)

    return router
