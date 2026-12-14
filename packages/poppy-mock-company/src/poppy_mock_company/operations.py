"""Shared Operations extension (version 3) engine for Manzanita Supply."""

from __future__ import annotations

import time
from decimal import Decimal
from typing import Any

from poppy_mock_company.data import find_product
from poppy_mock_company.state import (
    MockCompanyState,
    OperationRecord,
    PoppySessionRecord,
    random_id,
    utc_future_iso,
)


def build_return_or_exchange_terms(
    state: MockCompanyState,
    *,
    order_id: str,
    item_id: str,
    replacement_sku: str | None = None,
    reason: str | None = None,
) -> tuple[str, dict[str, Any]] | tuple[None, None]:
    """Build (summary, terms) for a return or exchange on an order."""
    order = state.orders.get(order_id)
    if order is None:
        return None, None
    item = next((i for i in order["items"] if i["item_id"] == item_id), None)
    if item is None:
        return None, None

    orig_price = Decimal(item["unit_price"]["amount"])

    if replacement_sku:
        replacement = find_product(replacement_sku)
        if replacement is None:
            return None, None
        new_price = Decimal(replacement["price"]["amount"])
        diff = new_price - orig_price
        terms: dict[str, Any] = {
            "action": "exchange",
            "order_id": order_id,
            "item_id": item_id,
            "replacement_sku": replacement_sku,
            "price_difference": {"amount": f"{diff:.2f}", "currency": "USD"},
        }
        if reason:
            terms["reason"] = reason
        if diff > 0:
            diff_text = f"for ${diff:.2f} more, charged to the card used for the order"
        elif diff < 0:
            diff_text = f"with a ${abs(diff):.2f} refund to the original card"
        else:
            diff_text = "at no additional cost"
        summary = (
            f"Exchange the {item['name']} on order {order_id} for the "
            f"{replacement['name']}, {diff_text}."
        )
        return summary, terms

    terms = {
        "action": "return",
        "order_id": order_id,
        "item_id": item_id,
        "refund_amount": {"amount": f"{orig_price:.2f}", "currency": "USD"},
    }
    if reason:
        terms["reason"] = reason
    summary = (
        f"Return the {item['name']} on order {order_id} for a "
        f"${orig_price:.2f} refund to the original payment method."
    )
    return summary, terms


def create_operation_record(
    state: MockCompanyState,
    *,
    interface: str,
    session: PoppySessionRecord,
    account_id: str | None,
    summary: str,
    terms: dict[str, Any],
    conversation_id: str | None = None,
    ttl_seconds: int = 900,
    existing_operation_id: str | None = None,
) -> OperationRecord:
    op_id = existing_operation_id or random_id("exc", 6)
    ts = int(time.time())
    fp = state.fingerprint_terms(terms)
    revision = f"{ts}-{fp}"
    expires_at_ts = time.time() + ttl_seconds
    expires_at_iso = utc_future_iso(ttl_seconds)

    rec = OperationRecord(
        operation_id=op_id,
        revision=revision,
        interface=interface,
        client_id=session.client_id,
        sub=session.sub,
        account_id=account_id,
        summary=summary,
        terms=terms,
        expires_at_ts=expires_at_ts,
        expires_at_iso=expires_at_iso,
        action_fingerprint=fp,
        conversation_id=conversation_id,
    )
    if interface == "website":
        ref = f"{op_id}.{ts}.{fp}"
        rec.website_ref = ref
        state.operations_by_ref[ref] = op_id
    state.operations[op_id] = rec
    return rec


def serialize_operation(rec: OperationRecord) -> dict[str, Any]:
    return {
        "operation_id": rec.operation_id,
        "revision": rec.revision,
        "summary": rec.summary,
        "terms": rec.terms,
        "expires_at": rec.expires_at_iso,
    }


def can_session_approve(
    rec: OperationRecord,
    session: PoppySessionRecord,
    account_id: str | None,
) -> bool:
    if rec.client_id != session.client_id or rec.sub != session.sub:
        return False
    if rec.account_id is not None:
        return account_id == rec.account_id
    return account_id is None


def should_decline_approval(
    rec: OperationRecord,
    approval: dict[str, Any],
    *,
    base_url: str,
) -> dict[str, Any] | None:
    """Check if Company policy declines this approval (ext-operations §6).

    Policy: Agent-only approvals (approver == 'agent') for exchanges with price_difference > $50
    or high-risk actions require direct user confirmation.
    """
    approver = approval.get("approver")
    if approver == "agent":
        diff_obj = rec.terms.get("price_difference")
        if isinstance(diff_obj, dict):
            try:
                amount = Decimal(str(diff_obj.get("amount", "0")))
            except Exception:
                amount = Decimal("0")
            if amount > Decimal("50.00"):
                return {
                    "operation_id": rec.operation_id,
                    "revision": rec.revision,
                    "reason": (
                        "Exchanges with a price difference over $50.00 require direct user approval."
                    ),
                    "alternative": {
                        "instructions": (
                            "Ask the user to approve the exchange directly, or complete it on the Manzanita Supply website."
                        ),
                        "references": [{"type": "web", "url": f"{base_url}/account/orders"}],
                    },
                }
    return None


def execute_return_or_exchange(
    state: MockCompanyState,
    rec: OperationRecord,
    approval: dict[str, Any],
) -> dict[str, Any]:
    """Perform the approved return/exchange once and persist the receipt."""
    order_id = rec.terms["order_id"]
    item_id = rec.terms["item_id"]
    action = rec.terms.get("action", "return")
    order = state.orders[order_id]

    return_id = random_id("ret", 6)
    receipt: dict[str, Any] = {
        "return_id": return_id,
        "operation_id": rec.operation_id,
        "revision": rec.revision,
        "action": action,
        "order_id": order_id,
        "item_id": item_id,
        "status": "completed",
        "approver": approval.get("approver"),
    }
    if action == "exchange":
        replacement_sku = rec.terms["replacement_sku"]
        replacement = find_product(replacement_sku)
        receipt["replacement_sku"] = replacement_sku
        receipt["replacement_name"] = replacement["name"] if replacement else replacement_sku
        receipt["price_difference"] = rec.terms["price_difference"]
        order["status"] = "exchanged"
        for item in order["items"]:
            if item["item_id"] == item_id:
                item["status"] = f"exchanged_for:{replacement_sku}"
    else:
        receipt["refund_amount"] = rec.terms["refund_amount"]
        order["status"] = "return_initiated"
        for item in order["items"]:
            if item["item_id"] == item_id:
                item["status"] = "return_initiated"

    order["returns"].append(receipt)
    rec.status = "performed"
    rec.approval = dict(approval)
    rec.result = receipt
    return receipt
