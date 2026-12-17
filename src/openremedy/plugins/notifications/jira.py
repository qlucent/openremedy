"""Jira ticketing integration for OpenRemedy (create, link PR, comment, transition on merge)."""

from __future__ import annotations

import base64
from typing import Any

import httpx

from openremedy.core.models import FixUnit


class JiraNotifier:
    """Jira REST API v2/v3 client for tracking vulnerability remediation PRs and SLA closure."""

    def __init__(
        self,
        base_url: str,
        api_token: str,
        email: str | None = None,
        api_version: str = "2",
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_token = api_token
        self.email = email
        self.api_version = api_version
        self._transport = transport

    def _headers(self) -> dict[str, str]:
        if self.email:
            raw = f"{self.email}:{self.api_token}".encode()
            auth = f"Basic {base64.b64encode(raw).decode('ascii')}"
        else:
            auth = f"Bearer {self.api_token}"
        return {
            "Authorization": auth,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    def create_issue(
        self,
        project_key: str,
        fix_unit: FixUnit,
        pr_url: str | None = None,
        issue_type: str = "Task",
        labels: list[str] | None = None,
    ) -> str:
        """Create a Jira issue for a FixUnit and return its issue key (e.g. PAY-123)."""
        cves = sorted({f.cve_id for f in fix_unit.findings if f.cve_id})
        summary = f"[OpenRemedy] {fix_unit.summary or fix_unit.id}"[:250]
        desc_lines = [
            f"FixUnit: {fix_unit.id}",
            f"Repository: {fix_unit.repo_url}",
            f"Domain: {fix_unit.domain.value}",
            f"Max Severity: {fix_unit.max_severity.value.upper()}",
            f"Priority Score: {fix_unit.priority_score}",
        ]
        if cves:
            desc_lines.append(f"CVEs: {', '.join(cves)}")
        if pr_url:
            desc_lines.append(f"Remediation PR: {pr_url}")

        payload: dict[str, Any] = {
            "fields": {
                "project": {"key": project_key},
                "summary": summary,
                "description": "\n".join(desc_lines),
                "issuetype": {"name": issue_type},
                "labels": sorted({"openremedy", fix_unit.domain.value, *(labels or [])}),
            }
        }
        with httpx.Client(timeout=30.0, transport=self._transport) as client:
            resp = client.post(
                f"{self.base_url}/rest/api/{self.api_version}/issue",
                headers=self._headers(),
                json=payload,
            )
            resp.raise_for_status()
            return str(resp.json()["key"])

    def add_comment(self, issue_key: str, body: str) -> None:
        with httpx.Client(timeout=30.0, transport=self._transport) as client:
            resp = client.post(
                f"{self.base_url}/rest/api/{self.api_version}/issue/{issue_key}/comment",
                headers=self._headers(),
                json={"body": body},
            )
            resp.raise_for_status()

    def transition_issue(self, issue_key: str, transition_id: str) -> None:
        with httpx.Client(timeout=30.0, transport=self._transport) as client:
            resp = client.post(
                f"{self.base_url}/rest/api/{self.api_version}/issue/{issue_key}/transitions",
                headers=self._headers(),
                json={"transition": {"id": transition_id}},
            )
            resp.raise_for_status()
