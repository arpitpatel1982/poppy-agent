"""Poppy v1.0 Disclosures extension (version 1) parser and formatter."""

from __future__ import annotations

from typing import Any

from poppy_sdk.models import ConversationMessage, Disclosure, DisclosuresContent

DISCLOSURES_EXTENSION_NAME = "disclosures"
DISCLOSURES_EXTENSION_VERSION = "1"


def extract_disclosures(
    message: ConversationMessage | dict[str, Any],
) -> list[Disclosure]:
    """Extract Disclosure items from a Company ConversationMessage (`extensions.disclosures.items`).

    Per ext-disclosures §3, only Company messages carry disclosures.
    """
    if isinstance(message, ConversationMessage):
        role = message.role
        ext = message.extensions
    else:
        role = message.get("role")
        ext = message.get("extensions")

    if role is not None and role != "company":
        return []
    if not isinstance(ext, dict):
        return []
    raw_disclosures = ext.get(DISCLOSURES_EXTENSION_NAME)
    if not isinstance(raw_disclosures, dict):
        return []
    content = DisclosuresContent.model_validate(raw_disclosures)
    return list(content.items)


def format_disclosures(
    disclosures: list[Disclosure],
    *,
    style: str = "plain",
) -> str:
    """Format disclosures for display to the User (`plain` or `markdown`)."""
    if not disclosures:
        return ""
    if style == "markdown":
        lines = [f"- **Disclosure:** {item.text}" for item in disclosures]
        return "\n".join(lines)
    if len(disclosures) == 1:
        return f"Disclosure: {disclosures[0].text}"
    lines = [f"Disclosure {idx}: {item.text}" for idx, item in enumerate(disclosures, 1)]
    return "\n".join(lines)
