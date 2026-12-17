"""Slack Block Kit summaries and vulnerability SLA breach alerting."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import httpx
from pydantic import BaseModel

from openremedy.core.models import RemediationOutcome, Severity

DEFAULT_SLA_DAYS: dict[str, int] = {
    "critical": 7,
    "high": 14,
    "medium": 30,
    "low": 90,
}


class SLABreachStatus(BaseModel):
    severity: Severity
    days_open: float
    sla_limit_days: int
    days_remaining: float
    breached: bool
    warning: bool


class SlackNotifier:
    """Sends OpenRemedy remediation summaries and SLA breach alerts via Slack Incoming Webhooks."""

    def __init__(
        self,
        webhook_url: str,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.webhook_url = webhook_url
        self._transport = transport

    @staticmethod
    def evaluate_sla(
        created_at: datetime,
        severity: Severity,
        sla_days: dict[str, int] | None = None,
        now: datetime | None = None,
        warning_threshold_ratio: float = 0.75,
    ) -> SLABreachStatus:
        ref_now = now or datetime.now(UTC)
        created = created_at if created_at.tzinfo else created_at.replace(tzinfo=UTC)
        limits = {**DEFAULT_SLA_DAYS, **(sla_days or {})}
        limit = limits.get(severity.value, 30)
        days_open = max(0.0, (ref_now - created).total_seconds() / 86400.0)
        remaining = round(limit - days_open, 2)
        breached = days_open > limit
        warning = (not breached) and (days_open >= limit * warning_threshold_ratio)
        return SLABreachStatus(
            severity=severity,
            days_open=round(days_open, 2),
            sla_limit_days=limit,
            days_remaining=remaining,
            breached=breached,
            warning=warning,
        )

    @staticmethod
    def build_remediation_blocks(
        outcomes: list[RemediationOutcome],
        repo_url: str,
        channel: str | None = None,
    ) -> dict[str, Any]:
        verified = [o for o in outcomes if o.status in {"pr_opened", "dry_run_verified"}]
        failed = [o for o in outcomes if o.status == "failed"]
        suppressed = [o for o in outcomes if o.status == "suppressed_vex"]

        lines = [
            f"*Repository:* `{repo_url}`",
            f"*Verified / PRs:* {len(verified)} | *Failed:* {len(failed)} | *VEX Suppressed:* {len(suppressed)}",
        ]
        for o in verified[:10]:
            link = o.pr_url or o.fix_unit.id
            lines.append(f"• `{o.fix_unit.id}` ({o.fix_unit.max_severity.value.upper()}): {link}")

        payload: dict[str, Any] = {
            "blocks": [
                {
                    "type": "header",
                    "text": {"type": "plain_text", "text": "OpenRemedy Remediation Summary"},
                },
                {
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": "\n".join(lines)},
                },
            ]
        }
        if channel:
            payload["channel"] = channel
        return payload

    @staticmethod
    def build_sla_alert_blocks(
        fix_unit_id: str,
        repo_url: str,
        sla: SLABreachStatus,
        pr_url: str | None = None,
        channel: str | None = None,
    ) -> dict[str, Any]:
        tag = "SLA BREACHED" if sla.breached else "SLA WARNING"
        text = (
            f"*{tag}* for `{fix_unit_id}` in `{repo_url}`\n"
            f"Severity: *{sla.severity.value.upper()}* | Open: *{sla.days_open:.1f}d* / Limit: *{sla.sla_limit_days}d*"
        )
        if pr_url:
            text += f"\nPR: {pr_url}"
        payload: dict[str, Any] = {
            "blocks": [
                {"type": "header", "text": {"type": "plain_text", "text": f"OpenRemedy {tag}"}},
                {"type": "section", "text": {"type": "mrkdwn", "text": text}},
            ]
        }
        if channel:
            payload["channel"] = channel
        return payload

    def send_payload(self, payload: dict[str, Any]) -> None:
        with httpx.Client(timeout=15.0, transport=self._transport) as client:
            resp = client.post(self.webhook_url, json=payload)
            resp.raise_for_status()

    def send_summary(
        self,
        outcomes: list[RemediationOutcome],
        repo_url: str,
        channel: str | None = None,
    ) -> None:
        self.send_payload(self.build_remediation_blocks(outcomes, repo_url, channel=channel))
