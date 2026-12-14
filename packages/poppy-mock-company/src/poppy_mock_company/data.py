"""Seed catalog and demo account data for Manzanita Supply."""

from __future__ import annotations

from copy import deepcopy
from typing import Any

DEMO_USER = {
    "account_id": "acct_manzanita_demo",
    "email": "demo@manzanita.example",
    "password": "poppy-demo",
    "name": "Jordan Rivera",
    "shipping_address": {
        "name": "Jordan Rivera",
        "line1": "742 Evergreen Terrace",
        "city": "Portland",
        "state": "OR",
        "postal_code": "97205",
        "country": "US",
    },
}

DEMO_MFA_USER = {
    "account_id": "acct_manzanita_mfa",
    "email": "mfa@manzanita.example",
    "password": "poppy-mfa",
    "otp_code": "123456",
    "name": "Alex Chen",
}

ALL_SCOPES: dict[str, str] = {
    "orders:read": (
        "See your orders, returns, and shipment tracking. "
        "Needed to track an order or find one to change."
    ),
    "orders:write": (
        "Exchange or return items and modify orders. "
        "Needed for any change to an order."
    ),
    "poppy:browser-sign-in": (
        "Use the Manzanita Supply website signed in, with the other access you approve."
    ),
}

SCOPE_HINTS: dict[str, dict[str, Any]] = {
    "orders:read": {"changes": "none", "personal_data": True},
    "orders:write": {"changes": "irreversible", "personal_data": True},
    "poppy:browser-sign-in": {"changes": "none", "personal_data": True},
}

CATALOG_PRODUCTS: list[dict[str, Any]] = [
    {
        "sku": "stormline-m",
        "name": "Stormline Jacket (M)",
        "category": "outerwear",
        "price": {"amount": "195.00", "currency": "USD"},
        "in_stock": True,
        "sizes": ["S", "M", "L", "XL"],
        "description": "Lightweight 3-layer waterproof shell built for Pacific Northwest rain.",
    },
    {
        "sku": "stormline-insulated-m",
        "name": "Stormline Insulated Jacket (M)",
        "category": "outerwear",
        "price": {"amount": "265.00", "currency": "USD"},
        "in_stock": True,
        "sizes": ["S", "M", "L", "XL"],
        "description": (
            "Waterproof alpine shell with recycled synthetic insulation for sub-freezing trails."
        ),
    },
    {
        "sku": "trail-bar-box-12",
        "name": "Summit Peanut & Maple Trail Bar (Box of 12)",
        "category": "nutrition",
        "price": {"amount": "18.00", "currency": "USD"},
        "in_stock": True,
        "sizes": ["12-pack"],
        "description": "Dense backcountry energy bars crafted with roasted peanuts and maple.",
        "disclosures": [
            "Contains peanuts. Made in a facility that also processes tree nuts.",
        ],
    },
    {
        "sku": "cascade-bag-20",
        "name": "Cascade Down Sleeping Bag 20F",
        "category": "camp",
        "price": {"amount": "320.00", "currency": "USD"},
        "in_stock": True,
        "sizes": ["Regular", "Long"],
        "description": "800-fill hydrophobic down mummy bag rated to 20F.",
    },
    {
        "sku": "sierra-pack-45",
        "name": "Sierra Ridge 45L Pack",
        "category": "packs",
        "price": {"amount": "240.00", "currency": "USD"},
        "in_stock": True,
        "sizes": ["S/M", "M/L"],
        "description": "Ultralight internal-frame pack with ventilated suspension.",
    },
]


def initial_orders() -> dict[str, dict[str, Any]]:
    """Return a fresh copy of the demo user's orders."""
    return deepcopy(
        {
            "ord_7Hk2": {
                "order_id": "ord_7Hk2",
                "order_number": "#1042",
                "account_id": DEMO_USER["account_id"],
                "status": "delivered",
                "placed_at": "2026-12-02T17:30:00Z",
                "total": {"amount": "195.00", "currency": "USD"},
                "items": [
                    {
                        "item_id": "itm_4Qa",
                        "sku": "stormline-m",
                        "name": "Stormline Jacket (M)",
                        "quantity": 1,
                        "unit_price": {"amount": "195.00", "currency": "USD"},
                        "status": "delivered",
                    }
                ],
                "returns": [],
            },
            "ord_9Lp4": {
                "order_id": "ord_9Lp4",
                "order_number": "#1089",
                "account_id": DEMO_USER["account_id"],
                "status": "shipped",
                "placed_at": "2026-12-10T11:15:00Z",
                "total": {"amount": "258.00", "currency": "USD"},
                "items": [
                    {
                        "item_id": "itm_8Wz",
                        "sku": "sierra-pack-45",
                        "name": "Sierra Ridge 45L Pack",
                        "quantity": 1,
                        "unit_price": {"amount": "240.00", "currency": "USD"},
                        "status": "shipped",
                    },
                    {
                        "item_id": "itm_2Tr",
                        "sku": "trail-bar-box-12",
                        "name": "Summit Peanut & Maple Trail Bar (Box of 12)",
                        "quantity": 1,
                        "unit_price": {"amount": "18.00", "currency": "USD"},
                        "status": "shipped",
                    },
                ],
                "returns": [],
            },
        }
    )


def find_product(sku: str) -> dict[str, Any] | None:
    for product in CATALOG_PRODUCTS:
        if product["sku"] == sku:
            return product
    return None
