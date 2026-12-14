"""OpenAI tool-calling orchestrator for Poppy v1.0 Personal Agent.

Uses `gpt-6.1-sol` by default (configurable via `OPENAI_MODEL`).
Per Poppy v1.0 §10.2 ("Secrets and the model"), raw OAuth tokens, refresh tokens,
and signed `Poppy-Session` JWTs are never passed into model prompts or tool outputs.
"""

from __future__ import annotations

import json
import os
from typing import TYPE_CHECKING, Any

from .state import ChatMessage, PendingOperationRecord

if TYPE_CHECKING:
    from .orchestrator import PoppyOrchestrator

DEFAULT_OPENAI_MODEL = "gpt-6.1-sol"

SYSTEM_PROMPT = """You are Poppy Agent, a Personal Agent implementing Personal Agent Protocol (Poppy) v1.0.
You help the user interact with Poppy-enabled companies (such as Manzanita Supply, mounted locally at /mock-company, or any company URL the user provides).

Rules:
- Use your tools to discover companies, search catalogs via MCP, check orders via OpenAPI, initiate returns/exchanges, talk to company agents via /poppy/conversations, or open signed-in browser sessions.
- Never ask the user for raw passwords when OAuth 2.0 Direct Sign-In is available; instead call `start_oauth_sign_in` to display an inline consent card.
- When a high-impact action (such as an order return or exchange) triggers an Operations v3 exact-terms approval request, stop and clearly explain the exact terms so the user can click Approve or Decline on the card.
- Keep responses concise, accurate, and grounded strictly in tool results."""

OPENAI_TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "discover_company",
            "description": "Discover a Poppy v1.0 company's /.well-known/poppy.json, OAuth metadata, interfaces, and extensions.",
            "parameters": {
                "type": "object",
                "properties": {
                    "base_url": {
                        "type": "string",
                        "description": "Company base URL, e.g. '/mock-company' for Manzanita Supply or 'https://company.example'.",
                    }
                },
                "required": ["base_url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "start_oauth_sign_in",
            "description": "Create an inline OAuth 2.0 Direct Sign-In card so the user can sign in on the company's consent page and grant scopes.",
            "parameters": {
                "type": "object",
                "properties": {
                    "company_id": {
                        "type": "string",
                        "description": "Discovered company_id, default 'manzanita-supply'.",
                    },
                    "scopes": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Scopes to request, e.g. ['orders:read', 'orders:write', 'poppy:browser-sign-in'].",
                    },
                },
                "required": ["company_id", "scopes"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_catalog_mcp",
            "description": "Search a company's product catalog via its Poppy v1.0 MCP server (works signed out).",
            "parameters": {
                "type": "object",
                "properties": {
                    "company_id": {"type": "string"},
                    "query": {
                        "type": "string",
                        "description": "Search terms, e.g. 'insulated jacket' or 'winter'.",
                    },
                },
                "required": ["company_id", "query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_orders_openapi",
            "description": "Fetch the user's orders from the company's OpenAPI REST endpoint (requires orders:read scope).",
            "parameters": {
                "type": "object",
                "properties": {
                    "company_id": {"type": "string"},
                },
                "required": ["company_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "request_order_return_or_exchange",
            "description": "Initiate an order return or exchange via OpenAPI. If the company requires Operations v3 exact-terms approval, this creates an approval card for the user.",
            "parameters": {
                "type": "object",
                "properties": {
                    "company_id": {"type": "string"},
                    "order_id": {"type": "string", "description": "Order ID, e.g. 'ord_7Hk2'."},
                    "item_id": {"type": "string", "description": "Item ID, e.g. 'itm_4Qa'."},
                    "action": {
                        "type": "string",
                        "enum": ["exchange", "return"],
                        "description": "Whether to exchange or return the item.",
                    },
                    "reason": {"type": "string"},
                    "replacement_sku": {
                        "type": "string",
                        "description": "Replacement SKU for exchanges, e.g. 'stormline-insulated-m'.",
                    },
                },
                "required": ["company_id", "order_id", "item_id", "action"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "send_company_agent_message",
            "description": "Send a message to the company's agent via /poppy/conversations (supports human handoff and disclosures).",
            "parameters": {
                "type": "object",
                "properties": {
                    "company_id": {"type": "string"},
                    "message": {"type": "string"},
                    "request_human_handoff": {"type": "boolean"},
                },
                "required": ["company_id", "message"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "start_browser_signin",
            "description": "Generate a one-time-code signed-in web browsing link to open the company's storefront/orders page in the same Poppy session.",
            "parameters": {
                "type": "object",
                "properties": {
                    "company_id": {"type": "string"},
                },
                "required": ["company_id"],
            },
        },
    },
]


def get_openai_config() -> tuple[str | None, str | None, str]:
    """Return (api_key, base_url, model) from environment without logging secrets."""
    api_key = os.environ.get("OPENAI_API_KEY") or os.environ.get("AI_INTEGRATIONS_OPENAI_API_KEY")
    base_url = os.environ.get("OPENAI_BASE_URL") or os.environ.get(
        "AI_INTEGRATIONS_OPENAI_BASE_URL"
    )
    model = os.environ.get("OPENAI_MODEL") or DEFAULT_OPENAI_MODEL
    return api_key, base_url, model


def is_openai_configured() -> bool:
    api_key, _, _ = get_openai_config()
    return bool(api_key)


class OpenAIChatRunner:
    """Runs OpenAI function-calling rounds backed by real PoppyOrchestrator methods."""

    def __init__(self, orchestrator: PoppyOrchestrator, client: Any | None = None) -> None:
        self.orchestrator = orchestrator
        self._injected_client = client

    def _get_client_and_model(self) -> tuple[Any, str]:
        api_key, base_url, model = get_openai_config()
        if self._injected_client is not None:
            return self._injected_client, model
        if not api_key:
            raise RuntimeError("OPENAI_API_KEY is not configured")
        from openai import AsyncOpenAI  # type: ignore[import-not-found]

        kwargs: dict[str, Any] = {"api_key": api_key}
        if base_url:
            kwargs["base_url"] = base_url
        return AsyncOpenAI(**kwargs), model

    async def _execute_tool(
        self,
        name: str,
        args: dict[str, Any],
        origin: str,
        attachments: dict[str, Any],
    ) -> dict[str, Any]:
        orch = self.orchestrator
        company_id = str(args.get("company_id") or "manzanita-supply")

        if name == "discover_company":
            rec = await orch.discover_company(str(args.get("base_url") or "/mock-company"), origin)
            return {
                "company_id": rec.company_id,
                "name": rec.name,
                "protocol_version": rec.protocol_version,
                "interfaces": list(k for k, v in rec.interfaces.items() if v),
                "scopes": (rec.poppy_doc.get("auth") or {}).get("scopes") or {},
                "negotiated_extensions": rec.negotiated_extensions,
            }

        company = orch.state.companies.get(company_id)
        if company is None:
            company = await orch.ensure_manzanita(origin)
        session = orch.state.get_or_create_session(company, origin)

        if name == "start_oauth_sign_in":
            scopes = list(args.get("scopes") or ["orders:read", "orders:write", "poppy:browser-sign-in"])
            card = orch.start_direct_oauth(company=company, scopes=scopes, origin=origin)
            attachments["oauth_card"] = card
            return {
                "status": "oauth_card_displayed",
                "company_name": company.name,
                "requested_scopes": scopes,
            }

        if name == "search_catalog_mcp":
            query = str(args.get("query") or "")
            res = await orch.call_mcp(
                company=company,
                rpc_method="tools/call",
                params={"name": "search_catalog", "arguments": {"query": query}},
                origin=origin,
            )
            body = res.get("body") or {}
            items = []
            result_obj = body.get("result") if isinstance(body, dict) else None
            if isinstance(result_obj, dict):
                structured = result_obj.get("structuredContent") or {}
                if isinstance(structured, dict) and isinstance(structured.get("products"), list):
                    items = structured["products"]
            if items:
                attachments["data_card"] = {
                    "title": f"{company.name} Catalog (MCP)",
                    "kind": "products",
                    "data": items,
                }
            return {"status_code": res.get("status_code"), "products": items or body}

        if name == "list_orders_openapi":
            if not session.signed_in or "orders:read" not in session.granted_scopes:
                card = orch.start_direct_oauth(
                    company=company,
                    scopes=["orders:read", "orders:write", "poppy:browser-sign-in"],
                    origin=origin,
                )
                attachments["oauth_card"] = card
                return {"status": "sign_in_required", "required_scope": "orders:read"}
            res = await orch.call_openapi(
                company=company, method="GET", path="/api/orders", origin=origin
            )
            body = res.get("body") or {}
            orders = body.get("orders") if isinstance(body, dict) else body
            if isinstance(orders, list):
                attachments["data_card"] = {
                    "title": f"{company.name} Orders (OpenAPI)",
                    "kind": "orders",
                    "data": orders,
                }
            return {"status_code": res.get("status_code"), "orders": orders}

        if name == "request_order_return_or_exchange":
            if not session.signed_in or "orders:write" not in session.granted_scopes:
                card = orch.start_direct_oauth(
                    company=company,
                    scopes=["orders:read", "orders:write", "poppy:browser-sign-in"],
                    origin=origin,
                )
                attachments["oauth_card"] = card
                return {"status": "sign_in_required", "required_scope": "orders:write"}

            order_id = str(args.get("order_id") or "ord_7Hk2")
            req_body = {
                "item_id": str(args.get("item_id") or "itm_4Qa"),
                "action": str(args.get("action") or "exchange"),
                "reason": str(args.get("reason") or "Customer requested exchange"),
                "replacement_sku": str(args.get("replacement_sku") or "stormline-insulated-m"),
            }
            path = f"/api/orders/{order_id}/return"
            res = await orch.call_openapi(
                company=company, method="POST", path=path, origin=origin, body=req_body
            )
            body = res.get("body") or {}
            if res.get("status_code") == 403 and isinstance(body, dict) and body.get("operation"):
                op = body["operation"]
                op_rec = PendingOperationRecord(
                    operation_id=op["operation_id"],
                    revision=op["revision"],
                    company_id=company.company_id,
                    company_name=company.name,
                    interface="openapi",
                    summary=op.get("summary") or "Approve order operation",
                    terms=op.get("terms") or {},
                    expires_at=op.get("expires_at"),
                    status="pending",
                    request_context={"method": "POST", "path": path, "body": req_body},
                )
                orch.state.pending_operations[op_rec.operation_id] = op_rec
                attachments["operation_card"] = op_rec.model_dump()
                return {
                    "status": "approval_required",
                    "operation_id": op_rec.operation_id,
                    "revision": op_rec.revision,
                    "summary": op_rec.summary,
                    "terms": op_rec.terms,
                }
            return {"status_code": res.get("status_code"), "result": body}

        if name == "send_company_agent_message":
            conv_id = orch.state.active_conversations.get(company.company_id)
            action = "handoff" if args.get("request_human_handoff") else ("send" if conv_id else "start")
            res = await orch.call_conversation(
                company=company,
                action=action,
                origin=origin,
                conversation_id=conv_id,
                text=str(args.get("message") or ""),
            )
            body = res.get("body") or {}
            return {"status_code": res.get("status_code"), "response": body}

        if name == "start_browser_signin":
            if not session.signed_in or "poppy:browser-sign-in" not in session.granted_scopes:
                card = orch.start_direct_oauth(
                    company=company,
                    scopes=["orders:read", "orders:write", "poppy:browser-sign-in"],
                    origin=origin,
                )
                attachments["oauth_card"] = card
                return {"status": "sign_in_required", "required_scope": "poppy:browser-sign-in"}
            res = await orch.call_browser_signin(company=company, origin=origin)
            body = res.get("body") or {}
            if isinstance(body, dict) and body.get("redeem_url"):
                attachments["browser_link"] = {
                    "label": f"Open {company.name} Orders (Signed-In Poppy Session)",
                    "url": body["redeem_url"],
                }
            return {"status_code": res.get("status_code"), "browser_signin": body}

        return {"error": f"Unknown tool: {name}"}

    async def run_turn(self, user_text: str, origin: str) -> list[ChatMessage]:
        """Run one OpenAI tool-calling turn and return assistant ChatMessage replies."""
        client, model = self._get_client_and_model()
        company = await self.orchestrator.ensure_manzanita(origin)
        session = self.orchestrator.state.get_or_create_session(company, origin)

        context_note = (
            f"Discovered companies: {list(self.orchestrator.state.companies.keys())}. "
            f"Manzanita Supply session signed_in={session.signed_in}, "
            f"granted_scopes={session.granted_scopes}."
        )
        llm_messages: list[dict[str, Any]] = [
            {"role": "system", "content": f"{SYSTEM_PROMPT}\n\nCurrent runtime state: {context_note}"},
        ]
        # Include recent chat turns (text only, no secrets)
        for msg in self.orchestrator.state.chat_history[-10:]:
            role = "user" if msg.role == "user" else "assistant"
            llm_messages.append({"role": role, "content": msg.text})

        attachments: dict[str, Any] = {}
        final_text = ""

        for _ in range(5):
            completion = await client.chat.completions.create(
                model=model,
                messages=llm_messages,
                tools=OPENAI_TOOLS,
                tool_choice="auto",
            )
            choice = completion.choices[0].message
            tool_calls = getattr(choice, "tool_calls", None) or []

            if not tool_calls:
                final_text = (choice.content or "").strip()
                break

            llm_messages.append(
                {
                    "role": "assistant",
                    "content": choice.content or "",
                    "tool_calls": [
                        {
                            "id": tc.id,
                            "type": "function",
                            "function": {
                                "name": tc.function.name,
                                "arguments": tc.function.arguments,
                            },
                        }
                        for tc in tool_calls
                    ],
                }
            )

            for tc in tool_calls:
                try:
                    parsed_args = json.loads(tc.function.arguments or "{}")
                except json.JSONDecodeError:
                    parsed_args = {}
                tool_result = await self._execute_tool(
                    tc.function.name, parsed_args, origin, attachments
                )
                llm_messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "content": json.dumps(tool_result, default=str),
                    }
                )

        if not final_text:
            final_text = "Completed your Poppy protocol request."

        reply = ChatMessage(
            role="assistant",
            author_type="agent",
            author_name=f"Poppy Personal Agent (OpenAI {model})",
            company_id=company.company_id,
            company_name=company.name,
            text=final_text,
            oauth_card=attachments.get("oauth_card"),
            operation_card=attachments.get("operation_card"),
            data_card=attachments.get("data_card"),
            browser_link=attachments.get("browser_link"),
        )
        self.orchestrator.state.chat_history.append(reply)
        return [reply]
