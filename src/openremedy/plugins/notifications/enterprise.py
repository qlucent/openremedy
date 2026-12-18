"""Enterprise ITSM & ChatOps connectors: Microsoft Teams, ServiceNow Table API, and PagerDuty Events v2."""

from __future__ import annotations

import base64
from typing import Any

import httpx

from openremedy.core.models import FixUnit, RemediationOutcome, Severity


class TeamsNotifier:
    """Sends Microsoft Teams Adaptive Card remediation summaries to an incoming webhook."""

    def __init__(
        self,
        webhook_url: str,
        *,
        timeout_seconds: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.webhook_url = webhook_url
        self.timeout_seconds = timeout_seconds
        self.transport = transport

    def send_summary(self, outcomes: list[RemediationOutcome], repo_url: str) -> bool:
        opened = [o for o in outcomes if o.status in {"pr_opened", "dry_run_verified", "shadow_verified"}]
        failed = [o for o in outcomes if o.status == "failed"]
        facts = [
            {"title": "Repository", "value": repo_url},
            {"title": "Verified / Opened", "value": str(len(opened))},
            {"title": "Failed", "value": str(len(failed))},
        ]
        for o in opened[:5]:
            risk = o.impact.risk_level.value.upper() if o.impact else "LOW"
            facts.append(
                {
                    "title": f"{o.fix_unit.id} ({risk})",
                    "value": f"{o.fix_unit.summary[:90]}" + (f" — {o.pr_url}" if o.pr_url else ""),
                }
            )

        payload = {
            "type": "message",
            "attachments": [
                {
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "content": {
                        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard",
                        "version": "1.4",
                        "body": [
                            {
                                "type": "TextBlock",
                                "size": "Medium",
                                "weight": "Bolder",
                                "text": f"OpenRemedy Remediation Summary — {repo_url}",
                            },
                            {"type": "FactSet", "facts": facts},
                        ],
                    },
                }
            ],
        }
        with httpx.Client(transport=self.transport, timeout=self.timeout_seconds) as client:
            resp = client.post(self.webhook_url, json=payload)
            resp.raise_for_status()
        return True


class ServiceNowConnector:
    """Creates ServiceNow Incident or Change Request tickets via the Table API."""

    def __init__(
        self,
        instance_url: str,
        *,
        api_token: str | None = None,
        username: str | None = None,
        password: str | None = None,
        table: str = "incident",
        timeout_seconds: float = 15.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.instance_url = instance_url.rstrip("/")
        self.api_token = api_token
        self.username = username
        self.password = password
        self.table = table
        self.timeout_seconds = timeout_seconds
        self.transport = transport

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        if self.api_token:
            headers["Authorization"] = f"Bearer {self.api_token}"
        elif self.username and self.password:
            b64 = base64.b64encode(f"{self.username}:{self.password}".encode()).decode("ascii")
            headers["Authorization"] = f"Basic {b64}"
        return headers

    def create_ticket(
        self,
        fix_unit: FixUnit,
        *,
        pr_url: str | None = None,
        assignment_group: str | None = None,
    ) -> str:
        sev = fix_unit.max_severity
        urgency = "1" if sev == Severity.CRITICAL else ("2" if sev == Severity.HIGH else "3")
        payload: dict[str, Any] = {
            "short_description": f"[OpenRemedy][{sev.value.upper()}] {fix_unit.summary[:140]}",
            "description": (
                f"FixUnit: {fix_unit.id}\n"
                f"Domain: {fix_unit.domain.value}\n"
                f"Repository: {fix_unit.repo_url}\n"
                f"Target Files: {', '.join(fix_unit.target_files)}\n"
                f"Pull Request: {pr_url or 'pending / dry-run'}\n"
            ),
            "urgency": urgency,
            "impact": urgency,
            "category": "security",
        }
        if assignment_group:
            payload["assignment_group"] = assignment_group

        url = f"{self.instance_url}/api/now/table/{self.table}"
        with httpx.Client(transport=self.transport, timeout=self.timeout_seconds) as client:
            resp = client.post(url, json=payload, headers=self._headers())
            resp.raise_for_status()
            body = resp.json()
        result = body.get("result") if isinstance(body, dict) else {}
        return str((result or {}).get("number") or (result or {}).get("sys_id") or fix_unit.id)


class PagerDutyNotifier:
    """Triggers PagerDuty Events API v2 alerts for CISA KEV or breached CRITICAL SLAs."""

    def __init__(
        self,
        routing_key: str,
        *,
        events_url: str = "https://events.pagerduty.com/v2/enqueue",
        timeout_seconds: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.routing_key = routing_key
        self.events_url = events_url
        self.timeout_seconds = timeout_seconds
        self.transport = transport

    def trigger_alert(
        self,
        *,
        summary: str,
        source: str,
        severity: str = "critical",
        dedup_key: str | None = None,
        custom_details: dict[str, Any] | None = None,
    ) -> str:
        pd_sev = severity.lower() if severity.lower() in {"critical", "error", "warning", "info"} else "error"
        payload: dict[str, Any] = {
            "routing_key": self.routing_key,
            "event_action": "trigger",
            "payload": {
                "summary": summary[:1024],
                "source": source,
                "severity": pd_sev,
                "custom_details": custom_details or {},
            },
        }
        if dedup_key:
            payload["dedup_key"] = dedup_key

        with httpx.Client(transport=self.transport, timeout=self.timeout_seconds) as client:
            resp = client.post(self.events_url, json=payload)
            resp.raise_for_status()
            data = resp.json()
        return str(data.get("dedup_key") or dedup_key or "triggered")
