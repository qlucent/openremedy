"""Tests for FastAPI control-plane server, webhook verification, PR rate limits, and Prometheus metrics."""

import asyncio
import hashlib
import hmac
import json
from pathlib import Path

import httpx

from openremedy.server.app import create_app


def test_control_plane_jobs_rate_limiting_webhooks_and_metrics(tmp_path: Path) -> None:
    gh_secret = "super-webhook-secret"
    gl_token = "gitlab-hook-token"
    app = create_app(
        db_path=tmp_path / "control.db",
        github_webhook_secret=gh_secret,
        gitlab_webhook_token=gl_token,
        max_open_prs_per_repo=1,
    )

    async def _run() -> None:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            assert (await client.get("/healthz")).status_code == 200

            # 1. Enqueue a job via REST API
            r1 = await client.post(
                "/api/v1/jobs",
                json={"repo_url": "https://github.com/example/api", "findings_count": 3},
            )
            assert r1.status_code == 202
            job_id = r1.json()["id"]
            assert (await client.get(f"/api/v1/jobs/{job_id}")).json()["status"] == "queued"

            # 2. Record an open PR -> hits per-repo cap (1) -> next API job returns 429
            app.state.store.record_open_pr(
                pr_url="https://github.com/example/api/pull/7",
                repo_url="https://github.com/example/api",
                fix_unit_id="FIX-1",
                opened_at="2026-12-17T00:00:00+00:00",
            )
            r_capped = await client.post(
                "/api/v1/jobs",
                json={"repo_url": "https://github.com/example/api"},
            )
            assert r_capped.status_code == 429

            # 3. GitHub webhook rejects bad HMAC signature
            bad_wh = await client.post(
                "/webhooks/github",
                content=b"{}",
                headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": "sha256=invalid"},
            )
            assert bad_wh.status_code == 401

            # 4. Valid GitHub pull_request merged webhook closes PR & updates MTTR
            pr_payload = json.dumps({
                "action": "closed",
                "repository": {"html_url": "https://github.com/example/api"},
                "pull_request": {"html_url": "https://github.com/example/api/pull/7", "merged": True},
            }).encode("utf-8")
            sig = "sha256=" + hmac.new(gh_secret.encode("utf-8"), pr_payload, hashlib.sha256).hexdigest()
            ok_wh = await client.post(
                "/webhooks/github",
                content=pr_payload,
                headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": sig},
            )
            assert ok_wh.status_code == 200
            assert ok_wh.json()["outcome"] == "merged"

            # 5. GitLab webhook token validation
            assert (await client.post("/webhooks/gitlab", json={}, headers={"X-Gitlab-Token": "wrong"})).status_code == 401
            assert (await client.post("/webhooks/gitlab", json={}, headers={"X-Gitlab-Token": gl_token})).status_code == 200

            # 6. Prometheus /metrics reflects 1 merged PR and 100% merge rate
            metrics_text = (await client.get("/metrics")).text
            assert "openremedy_prs_merged_total 1" in metrics_text
            assert "openremedy_pr_merge_rate 1.0" in metrics_text
            assert "openremedy_prs_open 0" in metrics_text

    asyncio.run(_run())
