"""Tests for v2.2.0: Crown Jewels, Executive CISO/CTO Intelligence, Zero-Day War Room & Visual Dependency Graph."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
from typer.testing import CliRunner

from openremedy.cli.main import app as cli_app
from openremedy.core.crown_jewels import BusinessTier, CrownJewelAsset
from openremedy.core.dep_graph import build_pr_blast_graph, build_repo_dependency_graph
from openremedy.core.models import (
    Domain,
    FileEdit,
    Finding,
    FixStrategy,
    FixUnit,
    ImpactReport,
    ImpactRisk,
    PatchProposal,
    Severity,
    VerificationResult,
)
from openremedy.core.orchestrator import OrchestratorConfig, RemediationOrchestrator
from openremedy.plugins.fixers.deterministic import DeterministicBumpFixer
from openremedy.plugins.sandboxes.local import LocalSandbox
from openremedy.plugins.scm.github import render_pr_body
from openremedy.plugins.scm.local_git import LocalGitSCM
from openremedy.server.app import create_app


def test_repo_lockfile_and_pr_mermaid_dependency_graph(tmp_path: Path) -> None:
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "checkout-api",
                "packages": {
                    "": {"dependencies": {"express": "^4.18.2"}},
                    "node_modules/express": {"dependencies": {"qs": "6.11.0", "body-parser": "1.20.1"}},
                },
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "Dockerfile").write_text("FROM node:20-alpine\nCOPY . /app\n", encoding="utf-8")

    repo_graph = build_repo_dependency_graph(tmp_path)
    node_ids = {n.id for n in repo_graph.nodes}
    assert "pkg:express" in node_ids
    assert "pkg:qs" in node_ids
    assert "img:node:20-alpine" in node_ids
    assert "flowchart LR" in repo_graph.to_mermaid()

    # PR body must embed a Mermaid Blast-Radius Dependency Graph automatically
    fu = FixUnit(
        id="FIX-GRAPH-1",
        repo_url="https://github.com/acme/payments-checkout",
        domain=Domain.PACKAGE,
        findings=[
            Finding(
                scanner="trivy",
                domain=Domain.PACKAGE,
                severity=Severity.CRITICAL,
                cve_id="CVE-2024-37891",
                title="urllib3 proxy leak",
                package_name="urllib3",
                installed_version="1.26.15",
                fixed_version="2.2.2",
            )
        ],
        recommended_strategy=FixStrategy.DETERMINISTIC_BUMP,
        target_files=["requirements.txt"],
        summary="Upgrade urllib3 to 2.2.2",
    )
    impact = ImpactReport(
        risk_level=ImpactRisk.HIGH,
        summary="Breaking peer conflict with requests",
        peer_conflicts=["requests < 2.31 requires urllib3 < 2.0"],
    )
    patch = PatchProposal(
        fix_unit_id="FIX-GRAPH-1",
        fixer_name="deterministic_bump",
        strategy=FixStrategy.DETERMINISTIC_BUMP,
        summary="Upgrade urllib3",
        edits=[FileEdit(file_path="requirements.txt", original_content="urllib3==1.26.15\n", new_content="urllib3==2.2.2\n")],
        diff="--- a/requirements.txt\n+++ b/requirements.txt\n@@ -1 +1 @@\n-urllib3==1.26.15\n+urllib3==2.2.2\n",
        impact=impact,
    )
    body = render_pr_body(fu, patch, VerificationResult(passed=True), draft=True)
    assert "### Dependency & Blast-Radius Graph" in body
    assert "```mermaid" in body
    assert "BREAKING CONFLICT" in body

    jewel = CrownJewelAsset(
        asset_key="https://github.com/acme/payments-checkout",
        name="Payments Checkout API",
        tier=BusinessTier.TIER_0,
        attributes=["internet-facing", "pci-dss"],
    )
    pr_graph = build_pr_blast_graph(
        {
            "fix_unit_id": "FIX-GRAPH-1",
            "repo_url": "https://github.com/acme/payments-checkout",
            "severity": "critical",
            "domain": "package",
            "risk_level": "high",
            "draft": True,
            "impact": impact.model_dump(),
            "patch_diff": patch.diff,
        },
        jewels=[jewel],
    )
    assert any(n.kind == "crown_jewel" for n in pr_graph.nodes)
    assert any(e.breaking for e in pr_graph.edges)


def test_crown_jewel_forces_draft_pr_in_orchestrator(tmp_path: Path) -> None:
    repo = tmp_path / "payments-checkout"
    repo.mkdir()
    (repo / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    finding = Finding(
        scanner="trivy",
        domain=Domain.PACKAGE,
        severity=Severity.HIGH,
        cve_id="CVE-2024-35195",
        title="requests cert verify issue",
        package_name="requests",
        installed_version="2.31.0",
        fixed_version="2.32.2",
        file_path="requirements.txt",
        repo_url="https://github.com/acme/payments-checkout",
    )
    jewel = CrownJewelAsset(
        asset_key="https://github.com/acme/payments-checkout",
        name="Payments Checkout",
        tier=BusinessTier.TIER_0,
        attributes=["internet-facing", "pci-dss"],
        require_draft_pr=True,
    )
    orch = RemediationOrchestrator(
        fixers={"deterministic_bump": DeterministicBumpFixer(sync_lockfiles=False)},
        sandbox=LocalSandbox(run_commands=False),
        scm=LocalGitSCM(),
        crown_jewels=[jewel],
        config=OrchestratorConfig(dry_run=True, min_severity=Severity.MEDIUM),
    )
    outcomes = orch.run([finding], workspace_dir=repo)
    assert len(outcomes) == 1
    assert outcomes[0].draft is True


def test_executive_api_zero_day_war_room_graph_and_cli(tmp_path: Path) -> None:
    db_path = tmp_path / "exec.db"
    fastapi_app = create_app(db_path=db_path)

    async def _run() -> None:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=fastapi_app),
            base_url="http://testserver",
        ) as client:
            # 1. Tag a Tier-0 Crown Jewel
            cj_resp = await client.post(
                "/api/v1/crown-jewels",
                json={
                    "asset_key": "https://github.com/acme/payments-checkout",
                    "name": "Payments Checkout API",
                    "tier": "tier_0",
                    "attributes": ["internet-facing", "pci-dss", "revenue-critical"],
                    "owner": "vp-payments@acme.io",
                    "team": "Payments Core",
                    "domain": "api",
                },
            )
            assert cj_resp.status_code == 201, cj_resp.text

            # 2. Record an open critical PR on the Crown Jewel + a merged PR for velocity metrics
            pr1 = await client.post(
                "/api/v1/prs",
                json={
                    "pr_url": "https://github.com/acme/payments-checkout/pull/42",
                    "repo_url": "https://github.com/acme/payments-checkout",
                    "fix_unit_id": "FIX-OPENSSL-KEV",
                    "severity": "critical",
                    "domain": "container",
                    "risk_level": "high",
                    "draft": True,
                    "impact": {
                        "risk_level": "high",
                        "summary": "CISA KEV OpenSSL fix on internet-facing Ingress",
                        "peer_conflicts": [{"sibling_package": "libssl3", "reason": "ABI minor bump"}],
                    },
                    "patch_diff": "--- a/Dockerfile\n+++ b/Dockerfile\n-FROM python:3.11\n+FROM python:3.12-slim\n",
                },
            )
            assert pr1.status_code == 201

            # 2b. Record an active waiver on the Crown Jewel so Waiver Debt Ledger path is exercised
            w_resp = await client.post(
                "/api/v1/waivers",
                json={
                    "cve_or_rule_id": "CVE-2024-99999",
                    "repo_url": "https://github.com/acme/payments-checkout",
                    "reason": "Mitigated by WAF virtual patch pending maintenance window",
                    "approved_by": "ciso@acme.io",
                    "ticket_id": "SEC-401",
                    "expires_at": "2027-01-15T00:00:00Z",
                },
            )
            assert w_resp.status_code == 201

            # 3. Executive Summary
            exec_resp = await client.get("/api/v1/executive/summary")
            assert exec_resp.status_code == 200
            summary = exec_resp.json()
            assert summary["crown_jewel_posture"]["tier_0_count"] == 1
            assert summary["crown_jewel_posture"]["crown_jewels_exposed"] == 1
            assert summary["risk_acceptance_ledger"]["crown_jewel_waivers"] == 1
            assert summary["toxic_combinations"]["count"] >= 1
            assert "TIER-0 CROWN JEWEL" in summary["toxic_combinations"]["items"][0]["factors"]
            assert summary["cto_velocity"]["estimated_eng_hours_saved"] > 0

            # 4. Zero-Day War Room search + 1-click Canary Campaign Launch
            zd = await client.get("/api/v1/executive/zero-day", params={"q": "openssl"})
            assert zd.status_code == 200
            zd_data = zd.json()
            assert zd_data["crown_jewels_affected"] == 1
            assert zd_data["internet_facing_affected"] == 1
            assert zd_data["suggested_campaign"] is not None

            launch = await client.post("/api/v1/executive/zero-day/launch-campaign", json={"query": "openssl"})
            assert launch.status_code == 201, launch.text
            assert launch.json()["name"].startswith("zeroday-response-openssl")

            # 5. Executive Brief (HTML + Markdown)
            brief_md = await client.get("/api/v1/executive/brief", params={"format": "markdown"})
            assert brief_md.status_code == 200
            assert "OpenRemedy Executive Security & Remediation Brief" in brief_md.text
            brief_html = await client.get("/api/v1/executive/brief", params={"format": "html"})
            assert brief_html.status_code == 200
            assert "Print / Save PDF" in brief_html.text

            # 6. Visual Dependency & Fleet Topology Graph APIs
            topo = await client.get("/api/v1/graph/topology")
            assert topo.status_code == 200
            assert topo.json()["node_count"] >= 3
            pr_graph = await client.get("/api/v1/prs/FIX-OPENSSL-KEV/graph")
            assert pr_graph.status_code == 200
            assert pr_graph.json()["breaking_edges"] >= 1

    asyncio.run(_run())

    # 7. CLI smoke tests for crown-jewel, zero-day, and executive-brief
    runner = CliRunner()
    res_list = runner.invoke(cli_app, ["crown-jewel", "list", "--db", str(db_path)])
    assert res_list.exit_code == 0, res_list.output
    assert "Payments" in res_list.output and "TIER_0" in res_list.output

    camp_yaml = tmp_path / "zd-campaign.yaml"
    res_zd = runner.invoke(cli_app, ["zero-day", "-q", "openssl", "--db", str(db_path), "--campaign-out", str(camp_yaml)])
    assert res_zd.exit_code == 0, res_zd.output
    assert camp_yaml.exists()

    brief_out = tmp_path / "board-brief.md"
    html_out = tmp_path / "board-brief.html"
    res_brief = runner.invoke(
        cli_app,
        ["executive-brief", "--db", str(db_path), "--out", str(brief_out), "--html-out", str(html_out)],
    )
    assert res_brief.exit_code == 0, res_brief.output
    assert brief_out.exists() and html_out.exists()
