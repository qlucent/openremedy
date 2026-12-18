"""FastAPI control-plane server with GitHub/GHE & GitLab webhooks, PR rate limiting, and Prometheus metrics."""

from __future__ import annotations

import hashlib
import hmac
import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from openremedy import __version__
from openremedy.core.campaigns import CampaignController, CampaignSpec
from openremedy.core.sla import SlaPolicy, WaiverRecord, summarize_sla_posture
from openremedy.server.store import create_job_store
from openremedy.server.ui import render_dashboard_html


class EnqueueJobRequest(BaseModel):
    repo_url: str
    source: str = "api"
    findings_count: int = 0
    payload: dict[str, Any] = Field(default_factory=dict)


class RecordPRRequest(BaseModel):
    pr_url: str
    repo_url: str
    fix_unit_id: str
    severity: str = "medium"
    domain: str = "unknown"
    risk_level: str = "low"
    draft: bool = False
    impact: dict[str, Any] = Field(default_factory=dict)
    patch_diff: str = ""


class CampaignActionRequest(BaseModel):
    reason: str = ""
    force: bool = False


class CreateWaiverRequest(BaseModel):
    cve_or_rule_id: str
    repo_url: str = ""
    package_name: str = ""
    reason: str
    approved_by: str
    ticket_id: str = ""
    expires_at: str


def create_app(
    db_path: Path | None = None,
    database_url: str | None = None,
    github_webhook_secret: str | None = None,
    gitlab_webhook_token: str | None = None,
    api_token: str | None = None,
    max_open_prs_per_repo: int = 3,
) -> FastAPI:
    store = create_job_store(db_path=db_path, database_url=database_url)
    gh_secret = github_webhook_secret if github_webhook_secret is not None else os.getenv("OPENREMEDY_GITHUB_WEBHOOK_SECRET")
    gl_token = gitlab_webhook_token if gitlab_webhook_token is not None else os.getenv("OPENREMEDY_GITLAB_WEBHOOK_TOKEN")
    expected_api_token = api_token if api_token is not None else os.getenv("OPENREMEDY_API_TOKEN")

    def _require_api_auth(authorization: str) -> None:
        if not expected_api_token:
            return
        supplied = authorization.removeprefix("Bearer ").strip()
        if not hmac.compare_digest(expected_api_token, supplied):
            raise HTTPException(status_code=401, detail="Invalid or missing Bearer API token")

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
        campaigns = store.list_campaigns(limit=25)
        waivers = store.list_waivers(limit=100)
        sla_summary = summarize_sla_posture(
            prs, SlaPolicy(), [WaiverRecord.model_validate(w) for w in waivers]
        )
        return HTMLResponse(
            content=render_dashboard_html(
                metrics,
                jobs,
                prs,
                max_open_prs_per_repo=max_open_prs_per_repo,
                campaigns=campaigns,
                waivers=waivers,
                sla_summary=sla_summary,
            )
        )

    @app.post("/api/v1/waivers", status_code=201)
    def create_waiver(
        req: CreateWaiverRequest,
        authorization: str = Header(default="", alias="Authorization"),
    ) -> dict[str, Any]:
        _require_api_auth(authorization)
        rec = WaiverRecord(
            cve_or_rule_id=req.cve_or_rule_id,
            repo_url=req.repo_url,
            package_name=req.package_name,
            reason=req.reason,
            approved_by=req.approved_by,
            ticket_id=req.ticket_id,
            expires_at=req.expires_at,
        )
        return store.create_waiver(rec)

    @app.get("/api/v1/waivers")
    def list_waivers(limit: int = 200) -> list[dict[str, Any]]:
        return store.list_waivers(limit=limit)

    @app.post("/api/v1/waivers/{waiver_id}/revoke")
    def revoke_waiver(
        waiver_id: str,
        authorization: str = Header(default="", alias="Authorization"),
    ) -> dict[str, Any]:
        _require_api_auth(authorization)
        if not store.revoke_waiver(waiver_id):
            raise HTTPException(status_code=404, detail="Waiver not found")
        return store.get_waiver(waiver_id) or {"id": waiver_id, "status": "revoked"}

    @app.get("/api/v1/sla/summary")
    def sla_summary() -> dict[str, Any]:
        prs = store.list_prs(limit=200)
        waivers = [WaiverRecord.model_validate(w) for w in store.list_waivers(limit=500)]
        return summarize_sla_posture(prs, SlaPolicy(), waivers)

    @app.post("/api/v1/campaigns", status_code=201)
    def create_campaign(
        spec: CampaignSpec,
        authorization: str = Header(default="", alias="Authorization"),
    ) -> dict[str, Any]:
        _require_api_auth(authorization)
        try:
            return CampaignController(store).create_campaign(spec)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/v1/campaigns")
    def list_campaigns(limit: int = 50) -> list[dict[str, Any]]:
        return store.list_campaigns(limit=limit)

    @app.get("/api/v1/campaigns/{campaign_id}")
    def get_campaign(campaign_id: str, sync: bool = True) -> dict[str, Any]:
        ctrl = CampaignController(store)
        try:
            camp = ctrl.sync_campaign(campaign_id) if sync else store.get_campaign(campaign_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        if camp is None:
            raise HTTPException(status_code=404, detail="Campaign not found")
        return camp

    @app.post("/api/v1/campaigns/{campaign_id}/advance")
    def advance_campaign_wave(
        campaign_id: str,
        req: CampaignActionRequest | None = None,
        authorization: str = Header(default="", alias="Authorization"),
    ) -> dict[str, Any]:
        _require_api_auth(authorization)
        body = req or CampaignActionRequest()
        try:
            res = CampaignController(store).advance_wave(
                campaign_id,
                force=body.force,
                max_open_prs_per_repo=max_open_prs_per_repo,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        if res.blocked_reason:
            raise HTTPException(status_code=409, detail=res.blocked_reason)
        return res.model_dump()

    @app.post("/api/v1/campaigns/{campaign_id}/pause")
    def pause_campaign(
        campaign_id: str,
        req: CampaignActionRequest | None = None,
        authorization: str = Header(default="", alias="Authorization"),
    ) -> dict[str, Any]:
        _require_api_auth(authorization)
        reason = (req.reason if req and req.reason else "Paused via API")
        try:
            return CampaignController(store).pause_campaign(campaign_id, reason=reason)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/v1/campaigns/{campaign_id}/resume")
    def resume_campaign(
        campaign_id: str,
        authorization: str = Header(default="", alias="Authorization"),
    ) -> dict[str, Any]:
        _require_api_auth(authorization)
        try:
            return CampaignController(store).resume_campaign(campaign_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/v1/campaigns/{campaign_id}/abort")
    def abort_campaign(
        campaign_id: str,
        req: CampaignActionRequest | None = None,
        authorization: str = Header(default="", alias="Authorization"),
    ) -> dict[str, Any]:
        _require_api_auth(authorization)
        reason = (req.reason if req and req.reason else "Aborted via API")
        try:
            return CampaignController(store).abort_campaign(campaign_id, reason=reason)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/v1/prs")
    def list_prs(limit: int = 50) -> list[dict[str, Any]]:
        return store.list_prs(limit=limit)

    @app.post("/api/v1/prs", status_code=201)
    def record_pr(
        req: RecordPRRequest,
        authorization: str = Header(default="", alias="Authorization"),
    ) -> dict[str, Any]:
        _require_api_auth(authorization)
        store.record_open_pr(
            pr_url=req.pr_url,
            repo_url=req.repo_url,
            fix_unit_id=req.fix_unit_id,
            severity=req.severity,
            domain=req.domain,
            risk_level=req.risk_level,
            draft=req.draft,
            impact=req.impact,
            patch_diff=req.patch_diff,
        )
        return {"recorded": True, "pr_url": req.pr_url, "fix_unit_id": req.fix_unit_id}

    @app.get("/metrics")
    def metrics() -> Response:
        return Response(
            content=store.render_prometheus_metrics(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @app.post("/api/v1/jobs", status_code=202)
    def enqueue_job(
        req: EnqueueJobRequest,
        authorization: str = Header(default="", alias="Authorization"),
    ) -> dict[str, Any]:
        _require_api_auth(authorization)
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
