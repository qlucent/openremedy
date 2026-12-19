"""Tests for v2.5.0 Unified Reports Center, Custom Report Builder & Topbar Cleanup."""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx

from openremedy.server.app import create_app


def test_reports_presets_custom_filters_formats_and_ui_navigation(tmp_path: Path) -> None:
    asyncio.run(_run_reports_test(tmp_path))


async def _run_reports_test(tmp_path: Path) -> None:
    db = tmp_path / "v25_reports.db"
    app = create_app(db_path=db, max_open_prs_per_repo=5)
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # Seed a Crown Jewel + 2 PRs in different domains/severities
        await client.post(
            "/api/v1/crown-jewels",
            json={
                "asset_key": "https://github.com/org/payments-api",
                "name": "Payments Checkout API",
                "tier": "tier_0",
                "attributes": ["internet-facing", "pci-dss"],
                "owner": "vp-payments@example.com",
            },
        )
        await client.post(
            "/api/v1/prs",
            json={
                "pr_url": "shadow://payments-api/FIX-SCA-1",
                "repo_url": "https://github.com/org/payments-api",
                "fix_unit_id": "FIX-SCA-1",
                "severity": "critical",
                "domain": "package",
                "risk_level": "high",
                "draft": True,
                "impact": {
                    "change_summary": "Upgrade urllib3 1.26 -> 2.2.2",
                    "peer_conflicts": ["requests 2.28 requires urllib3<2"],
                },
                "findings": [{"cve_id": "CVE-2024-37891", "package_name": "urllib3"}],
            },
        )
        await client.post(
            "/api/v1/prs",
            json={
                "pr_url": "shadow://internal-tool/FIX-IAC-1",
                "repo_url": "https://github.com/org/internal-tool",
                "fix_unit_id": "FIX-IAC-1",
                "severity": "medium",
                "domain": "iac",
                "risk_level": "low",
                "draft": False,
                "findings": [{"rule_id": "CKV_AWS_18", "title": "Enable S3 access logging"}],
            },
        )

        # 1. Presets endpoint
        r_presets = await client.get("/api/v1/reports/presets")
        assert r_presets.status_code == 200
        pdata = r_presets.json()
        preset_ids = {p["id"] for p in pdata["presets"]}
        assert {"executive", "remediation", "compliance", "fleet"} <= preset_ids
        assert set(pdata["formats"]) == {"html", "markdown", "json", "csv"}

        # 2. Executive preset HTML matches live C-Level Exec View sections 1:1
        r_exec_html = await client.get("/api/v1/reports/generate", params={"preset": "executive", "format": "html"})
        assert r_exec_html.status_code == 200
        assert "PR Review Bottlenecks vs. Automation" in r_exec_html.text
        assert "Risk-Acceptance Debt Ledger" in r_exec_html.text
        assert "Toxic Combinations Spotlight" in r_exec_html.text
        assert "Print / Save PDF" in r_exec_html.text

        # 3. Custom filtered Markdown report (domain=package, min_severity=high, tier=crown_jewels, search=CVE-2024)
        r_custom_md = await client.post(
            "/api/v1/reports/generate",
            json={
                "title": "Q4 PCI Crown Jewel SCA Report",
                "audience": "PCI QSA Auditor",
                "preset": "custom",
                "sections": ["executive_kpis", "remediation_ledger", "dependency_risks"],
                "domain": "package",
                "min_severity": "high",
                "tier": "crown_jewels",
                "search": "CVE-2024",
                "format": "markdown",
            },
        )
        assert r_custom_md.status_code == 200
        assert "# Q4 PCI Crown Jewel SCA Report" in r_custom_md.text
        assert "PCI QSA Auditor" in r_custom_md.text
        assert "FIX-SCA-1" in r_custom_md.text
        assert "FIX-IAC-1" not in r_custom_md.text
        assert "requests 2.28 requires urllib3<2" in r_custom_md.text

        # 4. CSV download with Content-Disposition header
        r_csv = await client.get(
            "/api/v1/reports/generate",
            params={"preset": "remediation", "domain": "package", "format": "csv", "download": "true"},
        )
        assert r_csv.status_code == 200
        assert "attachment; filename=" in r_csv.headers.get("content-disposition", "")
        assert "FIX-SCA-1" in r_csv.text
        assert "CVE-2024-37891" in r_csv.text
        assert "FIX-IAC-1" not in r_csv.text

        # 5. JSON format returns structured filtered context
        r_json = await client.get(
            "/api/v1/reports/generate",
            params={"preset": "fleet", "domain": "iac", "format": "json"},
        )
        assert r_json.status_code == 200
        jdata = r_json.json()
        assert jdata["total_prs_in_scope"] == 1
        assert jdata["prs"][0]["fix_unit_id"] == "FIX-IAC-1"

        # 6. UI check: global topbar has NO Export Markdown / Board Brief buttons; Operations has Reports tab
        ui_html = (await client.get("/ui")).text
        topbar = ui_html.split('<div class="top-actions">', 1)[1].split("</div>", 1)[0]
        assert "Export Markdown" not in topbar
        assert "Board Brief" not in topbar
        assert "+ Trigger Job" in topbar
        assert 'data-nav="reports"' in ui_html
        assert 'id="view-reports"' in ui_html
        assert "Custom Report Builder" in ui_html
