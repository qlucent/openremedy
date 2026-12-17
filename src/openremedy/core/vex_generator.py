"""Rejection-to-OpenVEX v0.2.0 generator: turns human PR dismissal comments into durable VEX statements."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel

OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"

_COMMENT_JUSTIFICATION_RULES: list[tuple[tuple[str, ...], str]] = [
    (
        ("unreachable", "not called", "not in execute path", "unused code", "dead code"),
        "vulnerable_code_not_in_execute_path",
    ),
    (
        ("not present", "not installed", "removed", "dev only", "test only"),
        "component_not_present",
    ),
    (
        ("mitigated", "waf", "inline mitigation", "guarded"),
        "inline_mitigations_already_exist",
    ),
    (
        ("false positive", "not affected", "cannot be exploited", "not controllable", "safe"),
        "vulnerable_code_cannot_be_controlled_by_adversary",
    ),
]


class PRRejectionEvent(BaseModel):
    """Represents a human-closed/rejected remediation PR with reviewer rationale."""

    vuln_id: str
    product: str
    pr_url: str = ""
    reviewer_comment: str = ""
    reviewer: str = ""


def infer_vex_justification(comment: str) -> str | None:
    """Infer an official OpenVEX v0.2.0 `not_affected` justification from a PR close/review comment."""
    lower = comment.lower()
    for phrases, justification in _COMMENT_JUSTIFICATION_RULES:
        if any(phrase in lower for phrase in phrases):
            return justification
    return None


def generate_openvex_from_rejections(
    events: list[PRRejectionEvent],
    author: str = "openremedy",
    doc_id: str | None = None,
) -> dict[str, Any]:
    """Generate a standards-compliant OpenVEX v0.2.0 JSON document from PR rejection events."""
    now_iso = datetime.now(UTC).isoformat()
    statements: list[dict[str, Any]] = []

    for ev in events:
        justification = infer_vex_justification(ev.reviewer_comment)
        if justification is None:
            continue
        impact_parts = [ev.reviewer_comment.strip()]
        if ev.pr_url:
            impact_parts.append(f"(PR: {ev.pr_url})")
        if ev.reviewer:
            impact_parts.append(f"[reviewed by {ev.reviewer}]")

        statements.append(
            {
                "vulnerability": {"name": ev.vuln_id},
                "products": [{"@id": ev.product}] if ev.product else [],
                "status": "not_affected",
                "justification": justification,
                "impact_statement": " ".join(p for p in impact_parts if p),
                "timestamp": now_iso,
            }
        )

    return {
        "@context": OPENVEX_CONTEXT,
        "@id": doc_id or f"https://openremedy.dev/vex/{uuid.uuid4().hex[:12]}",
        "author": author,
        "timestamp": now_iso,
        "version": 1,
        "statements": statements,
    }


def write_openvex_document(
    events: list[PRRejectionEvent],
    output_path: Path,
    author: str = "openremedy",
) -> Path:
    doc = generate_openvex_from_rejections(events, author=author)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return output_path
