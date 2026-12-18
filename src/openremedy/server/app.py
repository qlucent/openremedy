"""FastAPI control-plane server with GitHub/GHE & GitLab webhooks, PR rate limiting, and Prometheus metrics."""

from __future__ import annotations

import hashlib
import hmac
import html
import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from openremedy import __version__
from openremedy.server.store import create_job_store


class EnqueueJobRequest(BaseModel):
    repo_url: str
    source: str = "api"
    findings_count: int = 0
    payload: dict[str, Any] = Field(default_factory=dict)


def create_app(
    db_path: Path | None = None,
    database_url: str | None = None,
    github_webhook_secret: str | None = None,
    gitlab_webhook_token: str | None = None,
    max_open_prs_per_repo: int = 3,
) -> FastAPI:
    store = create_job_store(db_path=db_path, database_url=database_url)
    gh_secret = github_webhook_secret if github_webhook_secret is not None else os.getenv("OPENREMEDY_GITHUB_WEBHOOK_SECRET")
    gl_token = gitlab_webhook_token if gitlab_webhook_token is not None else os.getenv("OPENREMEDY_GITLAB_WEBHOOK_TOKEN")

    app = FastAPI(title="OpenRemedy Control Plane", version=__version__)
    app.state.store = store

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/ui", response_class=HTMLResponse)
    def dashboard_ui() -> HTMLResponse:
        metrics = store.compute_metrics()
        jobs = store.list_jobs(limit=25)
        prs = store.list_prs(limit=25)
        return HTMLResponse(content=_render_dashboard_html(metrics, jobs, prs))

    @app.get("/api/v1/prs")
    def list_prs(limit: int = 50) -> list[dict[str, Any]]:
        return store.list_prs(limit=limit)

    @app.get("/metrics")
    def metrics() -> Response:
        return Response(
            content=store.render_prometheus_metrics(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @app.post("/api/v1/jobs", status_code=202)
    def enqueue_job(req: EnqueueJobRequest) -> dict[str, Any]:
        open_prs = store.count_open_prs(req.repo_url)
        if open_prs >= max_open_prs_per_repo:
            raise HTTPException(
                status_code=429,
                detail=f"Repository {req.repo_url} already has {open_prs} open remediation PR(s) (cap={max_open_prs_per_repo}).",
            )
        return store.enqueue_job(
            repo_url=req.repo_url,
            source=req.source,
            findings_count=req.findings_count,
            payload=req.payload,
        )

    @app.get("/api/v1/jobs")
    def list_jobs(limit: int = 50) -> list[dict[str, Any]]:
        return store.list_jobs(limit=limit)

    @app.get("/api/v1/jobs/{job_id}")
    def get_job(job_id: str) -> dict[str, Any]:
        job = store.get_job(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="Job not found")
        return job

    @app.post("/webhooks/github")
    async def github_webhook(
        request: Request,
        x_github_event: str = Header(default="", alias="X-GitHub-Event"),
        x_hub_signature_256: str = Header(default="", alias="X-Hub-Signature-256"),
    ) -> dict[str, Any]:
        raw_body = await request.body()
        if gh_secret:
            expected = "sha256=" + hmac.new(gh_secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, x_hub_signature_256):
                raise HTTPException(status_code=401, detail="Invalid GitHub webhook signature")

        data = await request.json()
        repo_url = data.get("repository", {}).get("html_url") or data.get("repository", {}).get("full_name", "")

        if x_github_event == "pull_request":
            pr = data.get("pull_request", {})
            pr_url = pr.get("html_url", "")
            action = data.get("action", "")
            if action == "closed" and pr_url:
                outcome = "merged" if pr.get("merged") else "closed_rejected"
                store.mark_pr_outcome(pr_url, outcome)
                return {"handled": "pull_request", "pr_url": pr_url, "outcome": outcome}
            return {"handled": "pull_request", "action": action}

        if x_github_event in {"code_scanning_alert", "dependabot_alert"}:
            action = data.get("action", "")
            if action in {"created", "reopened", "appeared_in_branch"} and repo_url:
                if store.count_open_prs(repo_url) >= max_open_prs_per_repo:
                    return {"handled": x_github_event, "status": "rate_limited"}
                job = store.enqueue_job(repo_url=repo_url, source=f"github:{x_github_event}", findings_count=1, payload=data)
                return {"handled": x_github_event, "job_id": job["id"]}

        return {"handled": x_github_event or "ignored"}

    @app.post("/webhooks/gitlab")
    async def gitlab_webhook(
        request: Request,
        x_gitlab_event: str = Header(default="", alias="X-Gitlab-Event"),
        x_gitlab_token: str = Header(default="", alias="X-Gitlab-Token"),
    ) -> dict[str, Any]:
        if gl_token and not hmac.compare_digest(gl_token, x_gitlab_token):
            raise HTTPException(status_code=401, detail="Invalid GitLab webhook token")

        data = await request.json()
        if x_gitlab_event == "Merge Request Hook":
            attrs = data.get("object_attributes", {})
            mr_url = attrs.get("url", "")
            state = str(attrs.get("state", "")).lower()
            if mr_url and state in {"merged", "closed"}:
                outcome = "merged" if state == "merged" else "closed_rejected"
                store.mark_pr_outcome(mr_url, outcome)
                return {"handled": "merge_request", "mr_url": mr_url, "outcome": outcome}

        return {"handled": x_gitlab_event or "ignored"}

    return app


def _render_dashboard_html(
    metrics: dict[str, Any],
    jobs: list[dict[str, Any]],
    prs: list[dict[str, Any]],
) -> str:
    esc = html.escape
    job_rows = "\n".join(
        f"<tr><td><code>{esc(str(j['id']))}</code></td>"
        f"<td>{esc(str(j['repo_url']))}</td>"
        f"<td>{esc(str(j['source']))}</td>"
        f"<td><span class='badge {esc(str(j['status']))}'>{esc(str(j['status']))}</span></td>"
        f"<td>{int(j['findings_count'])}</td>"
        f"<td>{int(j['prs_opened'])}</td>"
        f"<td>{esc(str(j['created_at'])[:19])}</td></tr>"
        for j in jobs
    ) or "<tr><td colspan='7'>No jobs recorded yet.</td></tr>"

    pr_rows = "\n".join(
        f"<tr><td><code>{esc(str(p['fix_unit_id']))}</code></td>"
        f"<td>{esc(str(p['repo_url']))}</td>"
        f"<td>{esc(str(p['severity']).upper())}</td>"
        f"<td><span class='badge {esc(str(p['outcome']))}'>{esc(str(p['outcome']))}</span></td>"
        f"<td><code>{esc(str(p['pr_url']))}</code></td></tr>"
        for p in prs
    ) or "<tr><td colspan='5'>No tracked PRs yet.</td></tr>"

    merge_pct = round(float(metrics.get("pr_merge_rate", 0.0)) * 100.0, 1)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>OpenRemedy Control Plane v{esc(__version__)}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; }}
    header {{ padding: 1.25rem 2rem; background: #1e293b; border-bottom: 1px solid #334155; display: flex; justify-content: space-between; align-items: center; }}
    main {{ max-width: 1200px; margin: 1.5rem auto; padding: 0 1.5rem; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 1rem; margin-bottom: 1.5rem; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 1rem; }}
    .card .label {{ font-size: 0.8rem; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.05em; }}
    .card .value {{ font-size: 1.8rem; font-weight: 700; margin-top: 0.3rem; color: #38bdf8; }}
    h2 {{ font-size: 1.1rem; margin: 1.5rem 0 0.75rem; color: #f8fafc; }}
    table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 10px; overflow: hidden; }}
    th, td {{ padding: 0.65rem 0.9rem; text-align: left; border-bottom: 1px solid #334155; font-size: 0.88rem; }}
    th {{ background: #0f172a; color: #94a3b8; font-weight: 600; }}
    .badge {{ padding: 0.15rem 0.5rem; border-radius: 999px; font-size: 0.75rem; font-weight: 600; background: #334155; }}
    .badge.completed, .badge.merged, .badge.merged_as_is {{ background: #14532d; color: #86efac; }}
    .badge.failed, .badge.closed_rejected {{ background: #7f1d1d; color: #fca5a5; }}
    .badge.queued, .badge.open, .badge.running {{ background: #1e3a8a; color: #93c5fd; }}
    a {{ color: #38bdf8; text-decoration: none; }}
  </style>
</head>
<body>
  <header>
    <div><strong>OpenRemedy</strong> Control Plane <small>v{esc(__version__)}</small></div>
    <div><a href="/metrics">Prometheus /metrics</a> &middot; <a href="/docs">OpenAPI /docs</a></div>
  </header>
  <main>
    <div class="grid">
      <div class="card"><div class="label">Total Jobs</div><div class="value">{int(metrics['jobs_total'])}</div></div>
      <div class="card"><div class="label">Open PRs</div><div class="value">{int(metrics['open_prs'])}</div></div>
      <div class="card"><div class="label">Merged PRs</div><div class="value">{int(metrics['merged_prs'])}</div></div>
      <div class="card"><div class="label">PR Merge Rate</div><div class="value">{merge_pct}%</div></div>
      <div class="card"><div class="label">VEX Suppressed</div><div class="value">{int(metrics['vex_suppressed_total'])}</div></div>
    </div>
    <h2>Recent Remediation Jobs</h2>
    <table>
      <thead><tr><th>Job ID</th><th>Repository</th><th>Source</th><th>Status</th><th>Findings</th><th>PRs</th><th>Created</th></tr></thead>
      <tbody>{job_rows}</tbody>
    </table>
    <h2>Tracked Pull Requests</h2>
    <table>
      <thead><tr><th>FixUnit</th><th>Repository</th><th>Severity</th><th>Outcome</th><th>PR URL</th></tr></thead>
      <tbody>{pr_rows}</tbody>
    </table>
  </main>
</body>
</html>"""
