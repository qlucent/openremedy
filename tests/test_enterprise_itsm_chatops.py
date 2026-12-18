"""Tests for Pillar #4: Microsoft Teams, ServiceNow Table API, and PagerDuty Events v2 connectors."""

from __future__ import annotations

import json

import httpx

from openremedy.core.models import (
    Domain,
    Finding,
    FixStrategy,
    FixUnit,
    ImpactReport,
    ImpactRisk,
    RemediationOutcome,
    Severity,
)
from openremedy.plugins.notifications import dispatch_notifications


def test_dispatch_notifications_integrates_teams_servicenow_and_pagerduty() -> None:
    calls: list[tuple[str, dict]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        calls.append((str(request.url), body))
        if "/api/now/table/" in str(request.url):
            return httpx.Response(201, json={"result": {"number": "INC0042001"}})
        if "events.pagerduty.com" in str(request.url):
            return httpx.Response(202, json={"status": "success", "dedup_key": body.get("dedup_key")})
        return httpx.Response(200, json={"ok": True})

    f = Finding(
        scanner="trivy",
        domain=Domain.PACKAGE,
        severity=Severity.CRITICAL,
        cve_id="CVE-2024-99999",
        is_kev=True,
        title="Critical KEV vuln",
        package_name="openssl",
    )
    fu = FixUnit(
        id="FIX-ENT-01",
        repo_url="https://github.com/org/core-api",
        domain=Domain.PACKAGE,
        findings=[f],
        recommended_strategy=FixStrategy.DETERMINISTIC_BUMP,
        target_files=["Dockerfile"],
        summary="Upgrade openssl for CISA KEV",
    )
    outcome = RemediationOutcome(
        fix_unit=fu,
        status="pr_opened",
        pr_url="https://github.com/org/core-api/pull/9",
        impact=ImpactReport(risk_level=ImpactRisk.HIGH, summary="Risk: HIGH"),
    )

    res = dispatch_notifications(
        [outcome],
        repo_url="https://github.com/org/core-api",
        teams_webhook="https://outlook.office.com/webhook/test-teams",
        servicenow_url="https://corp.service-now.com",
        servicenow_token="snow-tok-123",
        servicenow_table="incident",
        servicenow_group="ProdSec",
        pagerduty_routing_key="pd-routing-xyz",
        transport=httpx.MockTransport(_handler),
    )

    assert res["teams_sent"] is True
    assert res["servicenow_tickets"] == ["INC0042001"]
    assert res["pagerduty_alerts"] == ["openremedy-FIX-ENT-01"]
    assert len(calls) == 3
    assert any("service-now.com/api/now/table/incident" in u for u, _ in calls)
    assert any("events.pagerduty.com/v2/enqueue" in u for u, _ in calls)
    assert any("outlook.office.com/webhook/test-teams" in u for u, _ in calls)
