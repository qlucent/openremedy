"""Tests for SLA due-date enforcement, breach evaluation, and auditable time-bound waivers."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
from typer.testing import CliRunner

from openremedy.cli.main import app as cli_app
from openremedy.core.models import Domain, Finding, Severity
from openremedy.core.sla import (
    SlaPolicy,
    SlaState,
    WaiverRecord,
    apply_waiver_filter,
    evaluate_pr_sla,
    load_waivers_file,
    summarize_sla_posture,
)
from openremedy.server.app import create_app
from openremedy.server.store import JobStore


def test_waiver_filter_suppresses_active_and_resurfaces_expired(tmp_path: Path) -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    waivers_yaml = tmp_path / "waivers.yaml"
    waivers_yaml.write_text(
        """
waivers:
  - id: WVR-ACTIVE1
    cve_or_rule_id: CVE-2024-11111
    repo_url: https://github.com/org/app
    reason: Mitigated by WAF until Q3 upgrade
    approved_by: "@sec-lead"
    ticket_id: SEC-101
    expires_at: "2026-07-01T00:00:00Z"
  - id: WVR-EXPIRED1
    cve_or_rule_id: CVE-2024-22222
    repo_url: https://github.com/org/app
    reason: Old temporary waiver
    approved_by: "@sec-lead"
    ticket_id: SEC-050
    expires_at: "2026-05-01T00:00:00Z"
""",
        encoding="utf-8",
    )
    waivers = load_waivers_file(waivers_yaml)
    findings = [
        Finding(
            scanner="trivy",
            domain=Domain.PACKAGE,
            severity=Severity.HIGH,
            cve_id="CVE-2024-11111",
            title="Active waived CVE",
            package_name="urllib3",
            repo_url="https://github.com/org/app",
        ),
        Finding(
            scanner="trivy",
            domain=Domain.PACKAGE,
            severity=Severity.CRITICAL,
            cve_id="CVE-2024-22222",
            title="Expired waiver CVE must resurface",
            package_name="xstream",
            repo_url="https://github.com/org/app",
        ),
    ]
    active, waived, expired = apply_waiver_filter(
        findings, waivers, repo_url="https://github.com/org/app", now=now
    )
    assert [f.cve_id for f in waived] == ["CVE-2024-11111"]
    assert [f.cve_id for f in active] == ["CVE-2024-22222"]
    assert [w.id for w in expired] == ["WVR-EXPIRED1"]


def test_sla_evaluation_breach_at_risk_waived_and_kev_windows() -> None:
    now = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)
    policy = SlaPolicy(kev_days=3, critical_days=7, high_days=30, medium_days=90, low_days=180)

    # 1. Critical opened 10 days ago -> BREACHED (7d window)
    pr_breached = {
        "fix_unit_id": "FIX-1",
        "repo_url": "https://github.com/org/app",
        "severity": "critical",
        "outcome": "open",
        "opened_at": (now - timedelta(days=10)).isoformat(),
    }
    ev_breached = evaluate_pr_sla(pr_breached, policy, [], now=now)
    assert ev_breached.sla_state == SlaState.BREACHED
    assert ev_breached.days_remaining < 0

    # 2. KEV finding gets 3-day SLA even if severity is high
    pr_kev = {
        "fix_unit_id": "FIX-2",
        "repo_url": "https://github.com/org/app",
        "severity": "high",
        "is_kev": True,
        "outcome": "open",
        "opened_at": (now - timedelta(days=4)).isoformat(),
    }
    ev_kev = evaluate_pr_sla(pr_kev, policy, [], now=now)
    assert ev_kev.sla_days == 3
    assert ev_kev.sla_state == SlaState.BREACHED

    # 3. Waived PR expiring in 4 days -> WAIVER_EXPIRING_SOON
    waiver = WaiverRecord(
        id="WVR-SOON",
        cve_or_rule_id="FIX-1",
        repo_url="https://github.com/org/app",
        reason="Planned maintenance window",
        approved_by="@ciso",
        expires_at=(now + timedelta(days=4)).isoformat(),
    )
    ev_waived = evaluate_pr_sla(pr_breached, policy, [waiver], now=now)
    assert ev_waived.sla_state == SlaState.WAIVER_EXPIRING_SOON
    assert ev_waived.waiver_id == "WVR-SOON"

    summary = summarize_sla_posture([pr_breached, pr_kev], policy, [waiver], now=now)
    assert summary["breached"] == 1
    assert summary["waived"] == 1
    assert summary["waivers_expiring_soon"] == 1


def test_waivers_api_metrics_ui_and_cli(tmp_path: Path) -> None:
    db_path = tmp_path / "sla.db"
    app = create_app(db_path=db_path, api_token="sla-tok")
    headers = {"Authorization": "Bearer sla-tok"}
    future = (datetime.now(UTC) + timedelta(days=20)).isoformat()

    async def _run() -> None:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            payload = {
                "cve_or_rule_id": "CVE-2024-77777",
                "repo_url": "https://github.com/org/svc",
                "reason": "Mitigated <script>bad()</script>",
                "approved_by": "@sec-team",
                "ticket_id": "SEC-900",
                "expires_at": future,
            }
            assert (await client.post("/api/v1/waivers", json=payload)).status_code == 401
            res = await client.post("/api/v1/waivers", json=payload, headers=headers)
            assert res.status_code == 201
            wid = res.json()["id"]

            summary = (await client.get("/api/v1/sla/summary")).json()
            assert summary["waivers_active"] == 1

            metrics_txt = (await client.get("/metrics")).text
            assert "openremedy_waivers_active 1" in metrics_txt
            assert "openremedy_sla_breached_total" in metrics_txt

            ui_html = (await client.get("/ui")).text
            assert "SLA &amp; Waivers" in ui_html
            assert "Mitigated &lt;script&gt;bad()&lt;/script&gt;" in ui_html
            assert "<script>bad()</script>" not in ui_html

            rev = await client.post(f"/api/v1/waivers/{wid}/revoke", headers=headers)
            assert rev.status_code == 200
            assert rev.json()["status"] == "revoked"

    asyncio.run(_run())

    # CLI create / list / sla-report / revoke
    runner = CliRunner()
    c_res = runner.invoke(
        cli_app,
        [
            "waiver",
            "create",
            "--cve",
            "CVE-2025-0001",
            "--reason",
            "Pending vendor release",
            "--approved-by",
            "@prodsec",
            "--expires-at",
            future,
            "--db",
            str(db_path),
        ],
    )
    assert c_res.exit_code == 0, c_res.output
    assert runner.invoke(cli_app, ["waiver", "list", "--db", str(db_path)]).exit_code == 0

    md_path = tmp_path / "sla.md"
    s_res = runner.invoke(cli_app, ["sla-report", "--db", str(db_path), "--markdown-out", str(md_path)])
    assert s_res.exit_code == 0, s_res.output
    assert md_path.exists()
    assert len(JobStore(db_path).list_waivers()) == 2
