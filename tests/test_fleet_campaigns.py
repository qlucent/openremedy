"""Tests for Fleet-Scale Remediation Campaigns: canary waves, circuit breakers, API, CLI, and UI."""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx
from typer.testing import CliRunner

from openremedy.cli.main import app as cli_app
from openremedy.core.campaigns import (
    CampaignController,
    CampaignRolloutPolicy,
    CampaignSpec,
    CampaignTargetSpec,
    assign_waves,
    load_campaign_manifest,
)
from openremedy.server.app import create_app
from openremedy.server.store import JobStore


def test_assign_waves_supports_auto_canary_and_explicit_tiers() -> None:
    spec = CampaignSpec(
        name="Auto-wave rollout",
        rollout=CampaignRolloutPolicy(canary_count=1, wave_size=2),
        repos=[
            CampaignTargetSpec(repo_url="https://github.com/org/repo-a", findings_count=10),
            CampaignTargetSpec(repo_url="https://github.com/org/repo-b", findings_count=20),
            CampaignTargetSpec(repo_url="https://github.com/org/repo-c", findings_count=30),
            CampaignTargetSpec(repo_url="https://github.com/org/repo-d", findings_count=40),
            CampaignTargetSpec(repo_url="https://github.com/org/repo-a/", findings_count=10),  # duplicate
        ],
    )
    waves = assign_waves(spec)
    assert len(waves) == 4
    by_repo = {w["repo_url"]: w["wave"] for w in waves}
    assert by_repo["https://github.com/org/repo-a"] == 0
    assert by_repo["https://github.com/org/repo-b"] == 1
    assert by_repo["https://github.com/org/repo-c"] == 1
    assert by_repo["https://github.com/org/repo-d"] == 2


def test_canary_gate_and_circuit_breaker_and_burndown_lifecycle(tmp_path: Path) -> None:
    store = JobStore(tmp_path / "campaigns.db")
    ctrl = CampaignController(store)

    spec = CampaignSpec(
        name="CVE-2024-47072 Org Burn-Down",
        target_cves=["CVE-2024-47072"],
        target_domains=["package"],
        rollout=CampaignRolloutPolicy(
            canary_count=1,
            wave_size=2,
            max_failure_rate=0.25,
            require_canary_pass=True,
            max_prs_per_repo=3,
        ),
        repos=[
            CampaignTargetSpec(repo_url="https://github.com/org/canary", tier="canary", owner="@core", findings_count=10),
            CampaignTargetSpec(repo_url="https://github.com/org/svc-1", tier="wave_1", owner="@team-a", findings_count=20),
            CampaignTargetSpec(repo_url="https://github.com/org/svc-2", tier="wave_1", owner="@team-b", findings_count=20),
            CampaignTargetSpec(repo_url="https://github.com/org/svc-3", tier="wave_2", owner="@team-c", findings_count=50),
        ],
    )
    camp = ctrl.create_campaign(spec)
    cid = camp["id"]
    assert camp["status"] == "draft"
    assert camp["progress"]["total_waves"] == 3

    # 1. Advance Wave 0 (Canary)
    w0 = ctrl.advance_wave(cid)
    assert w0.blocked_reason is None
    assert w0.wave == 0
    assert w0.launched_repos == ["https://github.com/org/canary"]
    assert len(w0.job_ids) == 1

    # 2. Trying to advance Wave 1 before canary opens/merges PR MUST be blocked
    w1_blocked = ctrl.advance_wave(cid)
    assert w1_blocked.blocked_reason is not None
    assert "Canary gate blocked" in w1_blocked.blocked_reason

    # 3. Canary opens and merges PR -> Canary Gate passes -> Wave 1 launches!
    store.record_open_pr(
        pr_url="https://github.com/org/canary/pull/1",
        repo_url="https://github.com/org/canary",
        fix_unit_id="FIX-CANARY",
        severity="high",
        domain="package",
    )
    store.mark_pr_outcome("https://github.com/org/canary/pull/1", "merged")

    w1 = ctrl.advance_wave(cid)
    assert w1.blocked_reason is None
    assert w1.wave == 1
    assert set(w1.launched_repos) == {"https://github.com/org/svc-1", "https://github.com/org/svc-2"}

    # 4. Both Wave 1 PRs get rejected -> failure rate = 2/3 (66.7% > 25%) -> Circuit Breaker auto-pauses!
    for repo in ("https://github.com/org/svc-1", "https://github.com/org/svc-2"):
        pr_url = f"{repo}/pull/2"
        store.record_open_pr(pr_url=pr_url, repo_url=repo, fix_unit_id="FIX-W1", severity="high", domain="package")
        store.mark_pr_outcome(pr_url, "closed_rejected")

    w2_tripped = ctrl.advance_wave(cid)
    assert w2_tripped.circuit_breaker_tripped is True
    assert w2_tripped.blocked_reason is not None
    assert "Circuit breaker tripped" in w2_tripped.blocked_reason

    paused_state = store.get_campaign(cid)
    assert paused_state is not None
    assert paused_state["status"] == "paused"

    # 5. Executive Markdown report includes waves, repos, and pause reason
    md = ctrl.render_campaign_markdown(cid)
    assert "CVE-2024-47072 Org Burn-Down" in md
    assert "Canary" in md
    assert "Wave 1" in md
    assert "Circuit breaker tripped" in md


def test_campaign_rest_api_auth_ui_xss_and_prometheus(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "api.db", api_token="secret-fleet-token", max_open_prs_per_repo=2)
    headers = {"Authorization": "Bearer secret-fleet-token"}

    payload = {
        "name": "Zero-Day Fleet <script>alert(1)</script>",
        "description": "Canary rollout test",
        "target_cves": ["CVE-2024-99999"],
        "target_domains": ["container"],
        "rollout": {"canary_count": 1, "wave_size": 2, "require_canary_pass": True},
        "repos": [
            {"repo_url": "https://github.com/org/canary-app", "tier": "canary", "owner": "@sec", "findings_count": 5},
            {"repo_url": "https://github.com/org/prod-app", "tier": "wave_1", "owner": "@ops", "findings_count": 15},
        ],
    }

    async def _run() -> None:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # Unauthenticated POST is rejected
            assert (await client.post("/api/v1/campaigns", json=payload)).status_code == 401

            # Authenticated creation succeeds
            resp = await client.post("/api/v1/campaigns", json=payload, headers=headers)
            assert resp.status_code == 201
            camp = resp.json()
            cid = camp["id"]
            assert camp["progress"]["total_repos"] == 2

            # Advance Canary wave (Wave 0) -> 200
            adv0 = await client.post(f"/api/v1/campaigns/{cid}/advance", json={}, headers=headers)
            assert adv0.status_code == 200
            assert adv0.json()["wave"] == 0

            # Advancing Wave 1 before canary passes -> 409 Conflict
            adv1_blocked = await client.post(f"/api/v1/campaigns/{cid}/advance", json={}, headers=headers)
            assert adv1_blocked.status_code == 409
            assert "Canary gate blocked" in adv1_blocked.json()["detail"]

            # Pause & Resume via API
            assert (
                await client.post(f"/api/v1/campaigns/{cid}/pause", json={"reason": "Change freeze"}, headers=headers)
            ).status_code == 200
            assert (await client.post(f"/api/v1/campaigns/{cid}/resume", headers=headers)).status_code == 200

            # Metrics include active campaign gauge
            metrics_text = (await client.get("/metrics")).text
            assert "openremedy_campaigns_active 1" in metrics_text
            assert "openremedy_campaign_burndown_avg_pct" in metrics_text

            # UI renders Fleet Campaigns tab and escapes XSS payload
            ui_html = (await client.get("/ui")).text
            assert "Fleet Campaigns" in ui_html
            assert "Zero-Day Fleet &lt;script&gt;alert(1)&lt;/script&gt;" in ui_html
            assert "<script>alert(1)</script>" not in ui_html

    asyncio.run(_run())


def test_campaign_cli_end_to_end(tmp_path: Path) -> None:
    runner = CliRunner()
    db_path = tmp_path / "cli.db"
    manifest = Path("examples/fleet-campaign.yaml")
    spec = load_campaign_manifest(manifest)
    assert len(spec.repos) == 4

    res_create = runner.invoke(cli_app, ["campaign", "create", "--manifest", str(manifest), "--db", str(db_path)])
    assert res_create.exit_code == 0, res_create.output
    assert "Created Fleet Campaign" in res_create.output

    campaigns = JobStore(db_path).list_campaigns()
    assert len(campaigns) == 1
    cid = campaigns[0]["id"]

    res_list = runner.invoke(cli_app, ["campaign", "list", "--db", str(db_path)])
    assert res_list.exit_code == 0
    assert cid in res_list.output

    res_adv = runner.invoke(cli_app, ["campaign", "advance", cid, "--db", str(db_path)])
    assert res_adv.exit_code == 0, res_adv.output
    assert "Launched Canary (Wave 0)" in res_adv.output

    md_out = tmp_path / "burndown.md"
    res_status = runner.invoke(
        cli_app,
        ["campaign", "status", cid, "--db", str(db_path), "--markdown-out", str(md_out)],
    )
    assert res_status.exit_code == 0, res_status.output
    assert md_out.exists()
    assert "Rollout Waves" in md_out.read_text(encoding="utf-8")

    assert runner.invoke(cli_app, ["campaign", "pause", cid, "--db", str(db_path)]).exit_code == 0
    assert runner.invoke(cli_app, ["campaign", "resume", cid, "--db", str(db_path)]).exit_code == 0
    assert runner.invoke(cli_app, ["campaign", "abort", cid, "--db", str(db_path)]).exit_code == 0
