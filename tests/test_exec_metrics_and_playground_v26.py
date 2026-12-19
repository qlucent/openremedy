"""Tests for v2.6.0 C-Level Exec View velocity parity, shadow aging exclusion & Live Playground."""

from __future__ import annotations

import asyncio
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import httpx

from openremedy.core.crown_jewels import BusinessTier, CrownJewelAsset, compute_executive_summary
from openremedy.server.app import create_app


def test_shadow_previews_excluded_from_pr_review_wait_bottlenecks() -> None:
    jewels = [
        CrownJewelAsset(
            asset_key="https://github.com/org/payments",
            name="Payments API",
            tier=BusinessTier.TIER_0,
            owner="payments-team@example.com",
        ),
        CrownJewelAsset(
            asset_key="https://github.com/org/shadow-only",
            name="Shadow Service",
            tier=BusinessTier.TIER_1,
            owner="shadow-team@example.com",
        ),
    ]
    prs = [
        {
            "pr_url": "https://github.com/org/payments/pull/42",
            "repo_url": "https://github.com/org/payments",
            "fix_unit_id": "FIX-LIVE-1",
            "severity": "critical",
            "risk_level": "high",
            "outcome": "open",
            "opened_at": "2026-01-01T00:00:00+00:00",
        },
        {
            "pr_url": "shadow://shadow-only/FIX-SHADOW-1",
            "repo_url": "https://github.com/org/shadow-only",
            "fix_unit_id": "FIX-SHADOW-1",
            "severity": "high",
            "risk_level": "medium",
            "outcome": "open",
            "opened_at": "2026-01-01T00:00:00+00:00",
        },
    ]
    summary = compute_executive_summary(prs, jewels, [], [], {"vex_suppressed_total": 4})
    cto = summary["cto_velocity"]
    assert cto["open_prs_waiting_review"] == 1
    assert cto["shadow_previews_count"] == 1
    assert cto["noisy_prs_eliminated"] == 4
    owners = [b["owner"] for b in cto["team_bottlenecks"]]
    assert owners == ["payments-team@example.com"]


def test_exec_view_renders_all_four_cto_velocity_metrics_and_playground_parses(tmp_path: Path) -> None:
    asyncio.run(_run_ui_check(tmp_path))

    # Validate GitHub Pages Live Playground HTML & inline JS syntax + zero-retention guarantee
    repo_root = Path(__file__).resolve().parents[1]
    pg_html = (repo_root / "docs" / "playground" / "index.html").read_text(encoding="utf-8")
    assert "EPHEMERAL SESSION" in pg_html
    assert "api.osv.dev/v1/querybatch" in pg_html
    assert "localStorage." not in pg_html
    assert "sessionStorage." not in pg_html

    node = shutil.which("node")
    if node:
        m = re.search(r"<script>(.*)</script>", pg_html, re.S)
        assert m is not None
        with tempfile.NamedTemporaryFile(suffix=".js", mode="w", encoding="utf-8", delete=False) as fh:
            fh.write(m.group(1))
            js_path = Path(fh.name)
        try:
            proc = subprocess.run([node, "--check", str(js_path)], capture_output=True, text=True, check=False)
            assert proc.returncode == 0, f"Playground JS syntax error: {proc.stderr}"
        finally:
            js_path.unlink(missing_ok=True)

    # Validate Codespaces devcontainer JSON parses cleanly
    dc = json.loads((repo_root / ".devcontainer" / "devcontainer.json").read_text(encoding="utf-8"))
    assert 8080 in dc["forwardPorts"]


async def _run_ui_check(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "v26.db")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        html = (await client.get("/ui")).text
        assert "Automated Patch Generation (MTTVP)" in html
        assert "Engineering Review / Merge Wait" in html
        assert "PR Merge Approval Rate" in html
        assert "Noisy Findings Eliminated (VEX / Dedup)" in html
        assert "PR Review Bottlenecks &amp; Automation Velocity" in html
