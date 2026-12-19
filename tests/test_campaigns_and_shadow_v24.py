"""Tests for v2.4.0 Execution Modes (Shadow/Draft/Live), Campaign Lifecycle CRUD, Job Cancel & Worker Execution."""

from __future__ import annotations

import asyncio
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import httpx
import pytest

from openremedy.server.app import create_app
from openremedy.server.ui import render_dashboard_html


def test_dashboard_inline_js_parses_cleanly() -> None:
    """Prevent escaped-string JS syntax regressions in the rendered /ui dashboard."""
    node = shutil.which("node")
    if not node:
        pytest.skip("node not available in environment")
    html = render_dashboard_html({}, [], [], worker_enabled=True)
    match = re.search(r"<script>(.*)</script>", html, re.S)
    assert match is not None
    with tempfile.NamedTemporaryFile(suffix=".js", mode="w", encoding="utf-8", delete=False) as fh:
        fh.write(match.group(1))
        js_path = Path(fh.name)
    try:
        proc = subprocess.run([node, "--check", str(js_path)], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, f"JS syntax error in ui.py: {proc.stderr}"
    finally:
        js_path.unlink(missing_ok=True)


def test_shadow_mode_bypasses_open_pr_cap_and_worker_executes(tmp_path: Path) -> None:
    asyncio.run(_run_shadow_mode_test(tmp_path))


async def _run_shadow_mode_test(tmp_path: Path) -> None:
    db = tmp_path / "v24.db"
    app = create_app(db_path=db, max_open_prs_per_repo=1, enable_embedded_worker=False)
    transport = httpx.ASGITransport(app=app)
    repo = "https://github.com/org/payments-api"

    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # Healthz exposes worker_enabled
        h = await client.get("/healthz")
        assert h.status_code == 200
        assert h.json()["worker_enabled"] is False

        # Record 1 open PR (hits max_open_prs_per_repo=1)
        r_pr = await client.post(
            "/api/v1/prs",
            json={
                "pr_url": "shadow://payments-api/FIX-100",
                "repo_url": repo,
                "fix_unit_id": "FIX-100",
                "severity": "critical",
                "domain": "package",
                "draft": True,
                "findings": [{"cve_id": "CVE-2023-43804", "package_name": "urllib3"}],
            },
        )
        assert r_pr.status_code == 201

        # Draft PR job is blocked by PR cap (429)
        r_blocked = await client.post(
            "/api/v1/jobs",
            json={"repo_url": repo, "source": "ui:manual", "execution_mode": "draft_pr"},
        )
        assert r_blocked.status_code == 429

        # Ad-hoc Shadow Preview job bypasses PR cap (202)
        r_shadow = await client.post(
            "/api/v1/jobs",
            json={"repo_url": repo, "source": "ui:manual", "execution_mode": "shadow"},
        )
        assert r_shadow.status_code == 202
        job = r_shadow.json()
        assert job["payload"]["execution_mode"] == "shadow"
        assert job["payload"]["shadow_mode"] is True

        # Cancel a queued job works cleanly
        r_shadow2 = await client.post(
            "/api/v1/jobs",
            json={"repo_url": repo, "source": "ui:manual", "execution_mode": "shadow"},
        )
        job2_id = r_shadow2.json()["id"]
        r_cancel = await client.post(f"/api/v1/jobs/{job2_id}/cancel")
        assert r_cancel.status_code == 200
        assert r_cancel.json()["status"] == "cancelled"

        # On-demand worker run processes the remaining queued shadow job
        r_run = await client.post("/api/v1/worker/run-once")
        assert r_run.status_code == 200
        data = r_run.json()
        assert data["processed"] == 1
        assert data["jobs"][0]["id"] == job["id"]
        assert data["jobs"][0]["status"] == "completed"
        assert data["jobs"][0]["result"]["reconciled_existing_prs"] == 1


def test_campaign_lifecycle_mode_switch_sync_abort_delete_and_ui(tmp_path: Path) -> None:
    asyncio.run(_run_campaign_lifecycle_test(tmp_path))


async def _run_campaign_lifecycle_test(tmp_path: Path) -> None:
    db = tmp_path / "v24_camp.db"
    app = create_app(db_path=db, max_open_prs_per_repo=1, enable_embedded_worker=True)
    transport = httpx.ASGITransport(app=app)
    repo = "https://github.com/org/checkout-svc"

    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # Seed a PR with CVE-2023-43804
        await client.post(
            "/api/v1/prs",
            json={
                "pr_url": "shadow://checkout-svc/FIX-200",
                "repo_url": repo,
                "fix_unit_id": "FIX-200",
                "severity": "high",
                "domain": "package",
                "draft": True,
                "findings": [{"cve_id": "CVE-2023-43804", "package_name": "urllib3"}],
            },
        )

        # Launch War Room campaign in Shadow Preview mode with custom name
        r_launch = await client.post(
            "/api/v1/executive/zero-day/launch-campaign",
            json={
                "query": "CVE-2023-43804",
                "name": "Shadow Verification: CVE-2023-43804",
                "execution_mode": "shadow",
                "canary_count": 1,
                "wave_size": 5,
            },
        )
        assert r_launch.status_code == 201
        camp = r_launch.json()
        cid = camp["id"]
        assert camp["name"] == "Shadow Verification: CVE-2023-43804"
        assert camp["rollout"]["execution_mode"] == "shadow"

        # Advance Wave 0 succeeds in Shadow mode despite open_prs == max_open_prs_per_repo
        r_adv = await client.post(f"/api/v1/campaigns/{cid}/advance", json={})
        assert r_adv.status_code == 200
        adv = r_adv.json()
        assert adv["launched_repos"] == [repo]
        assert len(adv["job_ids"]) == 1

        # Run worker once -> completes job & auto-syncs campaign target from QUEUED -> PR_OPENED
        r_run = await client.post("/api/v1/worker/run-once")
        assert r_run.status_code == 200
        assert r_run.json()["processed"] == 1

        # Explicit sync endpoint reconciles & returns progress
        r_sync = await client.post(f"/api/v1/campaigns/{cid}/sync")
        assert r_sync.status_code == 200
        synced = r_sync.json()
        assert synced["targets"][0]["status"] == "pr_opened"

        # Promote campaign execution mode from shadow -> draft_pr
        r_mode = await client.patch(f"/api/v1/campaigns/{cid}/mode", json={"execution_mode": "draft_pr"})
        assert r_mode.status_code == 200
        assert r_mode.json()["rollout"]["execution_mode"] == "draft_pr"

        # Deleting active campaign without force returns 409
        r_del_blocked = await client.delete(f"/api/v1/campaigns/{cid}")
        assert r_del_blocked.status_code == 409

        # UI contains War Room confirmation modal, Mode selectors, Abort/Delete, and Run Queued Jobs
        ui_html = (await client.get("/ui")).text
        assert "wr-camp-modal" in ui_html
        assert "confirmWarRoomCampaign()" in ui_html
        assert "Run Queued Jobs" in ui_html
        assert "updateCampaignMode(" in ui_html
        assert "Embedded Worker: ACTIVE" in ui_html

        # Abort then delete cleanly
        r_abort = await client.post(f"/api/v1/campaigns/{cid}/abort", json={"reason": "No longer needed"})
        assert r_abort.status_code == 200
        assert r_abort.json()["status"] == "aborted"

        r_del = await client.delete(f"/api/v1/campaigns/{cid}")
        assert r_del.status_code == 200
        assert r_del.json()["deleted"] is True

        r_gone = await client.get(f"/api/v1/campaigns/{cid}")
        assert r_gone.status_code == 404
