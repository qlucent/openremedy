"""FastAPI control-plane server with GitHub/GHE & GitLab webhooks, PR rate limiting, and Prometheus metrics."""

from __future__ import annotations

import hashlib
import hmac
import os
import threading
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from openremedy import __version__
from openremedy.core.campaigns import CampaignController, CampaignSpec, ExecutionMode
from openremedy.core.crown_jewels import (
    BusinessTier,
    CrownJewelAsset,
    compute_executive_summary,
    query_zero_day_exposure,
    render_executive_brief_html,
    render_executive_brief_markdown,
)
from openremedy.core.dep_graph import build_fleet_topology_graph, build_pr_blast_graph
from openremedy.core.reports import (
    PRESET_META,
    SECTION_LABELS,
    ReportRequest,
    build_report_context,
    render_report_csv,
    render_report_html,
    render_report_markdown,
)
from openremedy.core.sla import SlaPolicy, WaiverRecord, summarize_sla_posture
from openremedy.server.auth import EnterpriseAuthGuard, Role
from openremedy.server.store import create_job_store
from openremedy.server.ui import render_dashboard_html
from openremedy.server.worker import RemediationWorker


class EnqueueJobRequest(BaseModel):
    repo_url: str
    source: str = "api"
    findings_count: int = 0
    execution_mode: str = "draft_pr"  # shadow | draft_pr | live_pr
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
    findings: list[dict[str, Any]] = Field(default_factory=list)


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


class UpsertCrownJewelRequest(BaseModel):
    asset_key: str
    name: str
    tier: BusinessTier = BusinessTier.TIER_0
    attributes: list[str] = Field(default_factory=list)
    owner: str = ""
    team: str = ""
    domain: str = "app"
    require_draft_pr: bool = True
    sla_override_hours: dict[str, int] = Field(default_factory=dict)
    notes: str = ""
    source: str = "manual"


class CampaignModeUpdateRequest(BaseModel):
    execution_mode: str  # shadow | draft_pr | live_pr


class ZeroDayCampaignRequest(BaseModel):
    query: str
    name: str = ""
    canary_count: int = 1
    wave_size: int = 5
    execution_mode: str = "shadow"  # shadow | draft_pr | live_pr


class UpsertConnectorRequest(BaseModel):
    id: str | None = None
    name: str
    category: str = "scanner"  # scanner | scm | siem_sink | itsm_chatops | llm | registry
    provider: str = "custom"   # wiz | qualys | tenable | traceable | akamai | trivy | github | gitlab | splunk_hec | datadog | elastic | servicenow | jira | teams | slack | pagerduty | ollama
    endpoint_url: str = ""
    auth_env_var: str = ""
    config: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True


def create_app(
    db_path: Path | None = None,
    database_url: str | None = None,
    github_webhook_secret: str | None = None,
    gitlab_webhook_token: str | None = None,
    api_token: str | None = None,
    trust_proxy_headers: bool | None = None,
    require_auth: bool | None = None,
    admin_groups: set[str] | None = None,
    operator_groups: set[str] | None = None,
    max_open_prs_per_repo: int = 3,
    enable_embedded_worker: bool = False,
    worker_poll_interval: float = 3.0,
) -> FastAPI:
    store = create_job_store(db_path=db_path, database_url=database_url)
    gh_secret = github_webhook_secret if github_webhook_secret is not None else os.getenv("OPENREMEDY_GITHUB_WEBHOOK_SECRET")
    gl_token = gitlab_webhook_token if gitlab_webhook_token is not None else os.getenv("OPENREMEDY_GITLAB_WEBHOOK_TOKEN")
    auth_guard = EnterpriseAuthGuard(
        api_token=api_token,
        trust_proxy_headers=trust_proxy_headers,
        require_auth=require_auth,
        admin_groups=admin_groups,
        operator_groups=operator_groups,
    )

    @asynccontextmanager
    async def _lifespan(_app: FastAPI):
        stop_event = threading.Event()
        worker_thread: threading.Thread | None = None
        if enable_embedded_worker:
            worker = RemediationWorker(store=store, poll_interval=max(0.5, float(worker_poll_interval)))
            worker_thread = threading.Thread(
                target=worker.run_forever,
                kwargs={"stop_event": stop_event},
                name="openremedy-embedded-worker",
                daemon=True,
            )
            worker_thread.start()
        try:
            yield
        finally:
            if worker_thread is not None:
                stop_event.set()
                worker_thread.join(timeout=2.0)

    app = FastAPI(title="OpenRemedy Control Plane", version=__version__, lifespan=_lifespan)
    app.state.store = store

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {"status": "ok", "version": __version__, "worker_enabled": enable_embedded_worker}

    @app.get("/api/v1/audit")
    def list_audit_events(request: Request, limit: int = 100) -> list[dict[str, Any]]:
        auth_guard.authenticate(request, Role.VIEWER)
        return store.list_audit_events(limit=limit)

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
                worker_enabled=enable_embedded_worker,
            )
        )

    @app.post("/api/v1/waivers", status_code=201)
    def create_waiver(
        req: CreateWaiverRequest,
        request: Request,
    ) -> dict[str, Any]:
        actor = auth_guard.authenticate(request, Role.OPERATOR)
        rec = WaiverRecord(
            cve_or_rule_id=req.cve_or_rule_id,
            repo_url=req.repo_url,
            package_name=req.package_name,
            reason=req.reason,
            approved_by=req.approved_by,
            ticket_id=req.ticket_id,
            expires_at=req.expires_at,
        )
        saved = store.create_waiver(rec)
        store.record_audit_event(
            actor=actor.subject,
            role=actor.role.value,
            action="waiver.created",
            resource_type="waiver",
            resource_id=saved["id"],
            details={"cve_or_rule_id": req.cve_or_rule_id, "expires_at": req.expires_at},
        )
        return saved

    @app.get("/api/v1/waivers")
    def list_waivers(limit: int = 200) -> list[dict[str, Any]]:
        return store.list_waivers(limit=limit)

    @app.post("/api/v1/waivers/{waiver_id}/revoke")
    def revoke_waiver(
        waiver_id: str,
        request: Request,
    ) -> dict[str, Any]:
        actor = auth_guard.authenticate(request, Role.ADMIN)
        if not store.revoke_waiver(waiver_id):
            raise HTTPException(status_code=404, detail="Waiver not found")
        store.record_audit_event(
            actor=actor.subject,
            role=actor.role.value,
            action="waiver.revoked",
            resource_type="waiver",
            resource_id=waiver_id,
        )
        return store.get_waiver(waiver_id) or {"id": waiver_id, "status": "revoked"}

    @app.get("/api/v1/sla/summary")
    def sla_summary() -> dict[str, Any]:
        prs = store.list_prs(limit=200)
        waivers = [WaiverRecord.model_validate(w) for w in store.list_waivers(limit=500)]
        return summarize_sla_posture(prs, SlaPolicy(), waivers)

    @app.post("/api/v1/campaigns", status_code=201)
    def create_campaign(
        spec: CampaignSpec,
        request: Request,
    ) -> dict[str, Any]:
        actor = auth_guard.authenticate(request, Role.OPERATOR)
        try:
            camp = CampaignController(store).create_campaign(spec)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        store.record_audit_event(
            actor=actor.subject,
            role=actor.role.value,
            action="campaign.created",
            resource_type="campaign",
            resource_id=camp["id"],
            details={"name": spec.name, "repos": len(spec.repos)},
        )
        return camp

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
        request: Request,
        req: CampaignActionRequest | None = None,
    ) -> dict[str, Any]:
        actor = auth_guard.authenticate(request, Role.OPERATOR)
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
        store.record_audit_event(
            actor=actor.subject,
            role=actor.role.value,
            action="campaign.wave_advanced",
            resource_type="campaign",
            resource_id=campaign_id,
            details={"wave": res.wave, "launched": len(res.launched_repos)},
        )
        return res.model_dump()

    @app.post("/api/v1/campaigns/{campaign_id}/pause")
    def pause_campaign(
        campaign_id: str,
        request: Request,
        req: CampaignActionRequest | None = None,
    ) -> dict[str, Any]:
        actor = auth_guard.authenticate(request, Role.OPERATOR)
        reason = (req.reason if req and req.reason else "Paused via API")
        try:
            camp = CampaignController(store).pause_campaign(campaign_id, reason=reason)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        store.record_audit_event(
            actor=actor.subject,
            role=actor.role.value,
            action="campaign.paused",
            resource_type="campaign",
            resource_id=campaign_id,
            details={"reason": reason},
        )
        return camp

    @app.post("/api/v1/campaigns/{campaign_id}/resume")
    def resume_campaign(
        campaign_id: str,
        request: Request,
    ) -> dict[str, Any]:
        actor = auth_guard.authenticate(request, Role.OPERATOR)
        try:
            camp = CampaignController(store).resume_campaign(campaign_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        store.record_audit_event(
            actor=actor.subject,
            role=actor.role.value,
            action="campaign.resumed",
            resource_type="campaign",
            resource_id=campaign_id,
        )
        return camp

    @app.post("/api/v1/campaigns/{campaign_id}/abort")
    def abort_campaign(
        campaign_id: str,
        request: Request,
        req: CampaignActionRequest | None = None,
    ) -> dict[str, Any]:
        actor = auth_guard.authenticate(request, Role.ADMIN)
        reason = (req.reason if req and req.reason else "Aborted via API")
        try:
            camp = CampaignController(store).abort_campaign(campaign_id, reason=reason)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        store.record_audit_event(
            actor=actor.subject,
            role=actor.role.value,
            action="campaign.aborted",
            resource_type="campaign",
            resource_id=campaign_id,
            details={"reason": reason},
        )
        return camp

    @app.post("/api/v1/campaigns/{campaign_id}/sync")
    def sync_campaign(campaign_id: str, request: Request) -> dict[str, Any]:
        actor = auth_guard.authenticate(request, Role.OPERATOR)
        try:
            camp = CampaignController(store).sync_campaign(campaign_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        store.record_audit_event(
            actor=actor.subject,
            role=actor.role.value,
            action="campaign.synced",
            resource_type="campaign",
            resource_id=campaign_id,
            details={"status": camp["status"], "burndown_pct": camp["progress"]["burndown_pct"]},
        )
        return camp

    @app.patch("/api/v1/campaigns/{campaign_id}/mode")
    def update_campaign_mode(
        campaign_id: str,
        req: CampaignModeUpdateRequest,
        request: Request,
    ) -> dict[str, Any]:
        actor = auth_guard.authenticate(request, Role.OPERATOR)
        try:
            camp = CampaignController(store).update_execution_mode(campaign_id, req.execution_mode)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid execution_mode: {exc}") from exc
        store.record_audit_event(
            actor=actor.subject,
            role=actor.role.value,
            action="campaign.mode_updated",
            resource_type="campaign",
            resource_id=campaign_id,
            details={"execution_mode": req.execution_mode},
        )
        return camp

    @app.delete("/api/v1/campaigns/{campaign_id}")
    def delete_campaign(
        campaign_id: str,
        request: Request,
        force: bool = False,
    ) -> dict[str, Any]:
        actor = auth_guard.authenticate(request, Role.OPERATOR)
        try:
            CampaignController(store).delete_campaign(campaign_id, force=force)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        store.record_audit_event(
            actor=actor.subject,
            role=actor.role.value,
            action="campaign.deleted",
            resource_type="campaign",
            resource_id=campaign_id,
            details={"force": force},
        )
        return {"deleted": True, "id": campaign_id}

    @app.get("/api/v1/prs")
    def list_prs(limit: int = 50) -> list[dict[str, Any]]:
        return store.list_prs(limit=limit)

    @app.post("/api/v1/prs", status_code=201)
    def record_pr(
        req: RecordPRRequest,
        request: Request,
    ) -> dict[str, Any]:
        actor = auth_guard.authenticate(request, Role.OPERATOR)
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
            findings=req.findings,
        )
        store.record_audit_event(
            actor=actor.subject,
            role=actor.role.value,
            action="pr.recorded",
            resource_type="pull_request",
            resource_id=req.fix_unit_id,
            details={"pr_url": req.pr_url, "repo_url": req.repo_url},
        )
        return {"recorded": True, "pr_url": req.pr_url, "fix_unit_id": req.fix_unit_id}

    @app.get("/metrics")
    def metrics() -> Response:
        return Response(
            content=store.render_prometheus_metrics(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @app.get("/api/v1/metrics")
    def metrics_json() -> dict[str, Any]:
        return store.compute_metrics()

    @app.post("/api/v1/jobs", status_code=202)
    def enqueue_job(
        req: EnqueueJobRequest,
        request: Request,
    ) -> dict[str, Any]:
        actor = auth_guard.authenticate(request, Role.OPERATOR)
        raw_mode = str(req.payload.get("execution_mode") or req.execution_mode or "draft_pr").strip().lower()
        try:
            mode = ExecutionMode(raw_mode)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid execution_mode '{raw_mode}'. Use shadow, draft_pr, or live_pr.") from exc
        open_prs = store.count_open_prs(req.repo_url)
        if mode != ExecutionMode.SHADOW and open_prs >= max_open_prs_per_repo:
            raise HTTPException(
                status_code=429,
                detail=f"Repository {req.repo_url} already has {open_prs} open remediation PR(s) (cap={max_open_prs_per_repo}). Switch to Shadow Preview mode to run without opening PRs.",
            )
        payload = dict(req.payload)
        payload["execution_mode"] = mode.value
        payload["shadow_mode"] = mode == ExecutionMode.SHADOW
        if mode == ExecutionMode.SHADOW:
            payload["dry_run"] = True
        job = store.enqueue_job(
            repo_url=req.repo_url,
            source=req.source,
            findings_count=req.findings_count,
            payload=payload,
        )
        store.record_audit_event(
            actor=actor.subject,
            role=actor.role.value,
            action="job.enqueued",
            resource_type="job",
            resource_id=job["id"],
            details={"repo_url": req.repo_url, "source": req.source, "execution_mode": mode.value},
        )
        return job

    @app.get("/api/v1/jobs")
    def list_jobs(limit: int = 50) -> list[dict[str, Any]]:
        return store.list_jobs(limit=limit)

    @app.get("/api/v1/jobs/{job_id}")
    def get_job(job_id: str) -> dict[str, Any]:
        job = store.get_job(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="Job not found")
        return job

    @app.post("/api/v1/jobs/{job_id}/cancel")
    def cancel_job(job_id: str, request: Request) -> dict[str, Any]:
        actor = auth_guard.authenticate(request, Role.OPERATOR)
        job = store.get_job(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="Job not found")
        if not store.cancel_job(job_id):
            raise HTTPException(status_code=409, detail=f"Job {job_id} is '{job['status']}' and cannot be cancelled.")
        store.record_audit_event(
            actor=actor.subject,
            role=actor.role.value,
            action="job.cancelled",
            resource_type="job",
            resource_id=job_id,
        )
        return store.get_job(job_id) or {"id": job_id, "status": "cancelled"}

    @app.post("/api/v1/worker/run-once")
    def run_worker_once(request: Request, max_jobs: int = 10) -> dict[str, Any]:
        actor = auth_guard.authenticate(request, Role.OPERATOR)
        worker = RemediationWorker(store=store)
        processed_jobs: list[dict[str, Any]] = []
        for _ in range(max(1, min(max_jobs, 50))):
            res = worker.run_once()
            if res is None:
                break
            processed_jobs.append(res)
        store.record_audit_event(
            actor=actor.subject,
            role=actor.role.value,
            action="worker.run_once",
            resource_type="worker",
            resource_id="control-plane",
            details={"processed": len(processed_jobs)},
        )
        return {"processed": len(processed_jobs), "jobs": processed_jobs}

    # --- Crown Jewels Registry, Executive CISO/CTO Intelligence, Zero-Day War Room & Visual Dependency Graph ---
    @app.get("/api/v1/crown-jewels")
    def list_crown_jewels(tier: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        return store.list_crown_jewels(tier=tier, limit=limit)

    @app.post("/api/v1/crown-jewels", status_code=201)
    def upsert_crown_jewel(req: UpsertCrownJewelRequest, request: Request) -> dict[str, Any]:
        actor = auth_guard.authenticate(request, Role.OPERATOR)
        saved = store.upsert_crown_jewel(req.model_dump())
        store.record_audit_event(
            actor=actor.subject,
            role=actor.role.value,
            action="crown_jewel.upserted",
            resource_type="crown_jewel",
            resource_id=saved["id"],
            details={"asset_key": saved["asset_key"], "tier": saved["tier"]},
        )
        return saved

    @app.delete("/api/v1/crown-jewels/{asset_id}")
    def delete_crown_jewel(asset_id: str, request: Request) -> dict[str, Any]:
        actor = auth_guard.authenticate(request, Role.ADMIN)
        deleted = store.delete_crown_jewel(asset_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Crown Jewel asset not found")
        store.record_audit_event(
            actor=actor.subject,
            role=actor.role.value,
            action="crown_jewel.deleted",
            resource_type="crown_jewel",
            resource_id=asset_id,
        )
        return {"deleted": True, "id": asset_id}

    def _hydrate_executive_inputs() -> tuple[list[dict[str, Any]], list[CrownJewelAsset], list[WaiverRecord], list[dict[str, Any]], dict[str, Any]]:
        prs = store.list_prs(limit=500)
        jewels = [CrownJewelAsset.model_validate(j) for j in store.list_crown_jewels(limit=500)]
        waivers = [WaiverRecord.model_validate(w) for w in store.list_waivers(limit=500)]
        campaigns = store.list_campaigns(limit=200)
        m = store.compute_metrics()
        return prs, jewels, waivers, campaigns, m

    @app.get("/api/v1/executive/summary")
    def executive_summary() -> dict[str, Any]:
        prs, jewels, waivers, campaigns, m = _hydrate_executive_inputs()
        return compute_executive_summary(prs, jewels, waivers, campaigns, m)

    @app.get("/api/v1/executive/zero-day")
    def executive_zero_day(q: str = "") -> dict[str, Any]:
        prs = store.list_prs(limit=500)
        jewels = [CrownJewelAsset.model_validate(j) for j in store.list_crown_jewels(limit=500)]
        return query_zero_day_exposure(q, prs, jewels)

    @app.post("/api/v1/executive/zero-day/launch-campaign", status_code=201)
    def launch_zero_day_campaign(req: ZeroDayCampaignRequest, request: Request) -> dict[str, Any]:
        actor = auth_guard.authenticate(request, Role.OPERATOR)
        prs = store.list_prs(limit=500)
        jewels = [CrownJewelAsset.model_validate(j) for j in store.list_crown_jewels(limit=500)]
        exposure = query_zero_day_exposure(req.query, prs, jewels)
        suggested = exposure.get("suggested_campaign")
        if not suggested:
            raise HTTPException(status_code=404, detail=f"No exposed repositories matched query '{req.query}'.")
        try:
            mode = ExecutionMode(str(req.execution_mode or "shadow").strip().lower())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid execution_mode: {exc}") from exc
        if req.name.strip():
            suggested["name"] = req.name.strip()
        suggested["rollout"]["canary_count"] = max(0, req.canary_count)
        suggested["rollout"]["wave_size"] = max(1, req.wave_size)
        suggested["rollout"]["execution_mode"] = mode.value
        spec = CampaignSpec.model_validate(suggested)
        created = CampaignController(store).create_campaign(spec)
        store.record_audit_event(
            actor=actor.subject,
            role=actor.role.value,
            action="campaign.zeroday_launched",
            resource_type="campaign",
            resource_id=created["id"],
            details={"query": req.query, "repos": len(spec.repos), "execution_mode": mode.value},
        )
        return created

    @app.get("/api/v1/executive/brief")
    def executive_brief(format: str = "html") -> Response:
        prs, jewels, waivers, campaigns, m = _hydrate_executive_inputs()
        summary = compute_executive_summary(prs, jewels, waivers, campaigns, m)
        if format.lower() in {"md", "markdown"}:
            return Response(
                content=render_executive_brief_markdown(summary),
                media_type="text/markdown; charset=utf-8",
            )
        return HTMLResponse(content=render_executive_brief_html(summary))

    # --- Unified Executive, Operational & Custom Reports Engine ---
    @app.get("/api/v1/reports/presets")
    def list_report_presets() -> dict[str, Any]:
        return {
            "presets": list(PRESET_META.values()),
            "sections": [{"id": k, "label": v} for k, v in SECTION_LABELS.items()],
            "formats": ["html", "markdown", "json", "csv"],
        }

    def _render_custom_report_response(
        req: ReportRequest,
        *,
        download: bool = False,
        actor: Any | None = None,
    ) -> Response:
        prs, jewels, waivers, campaigns, m = _hydrate_executive_inputs()
        connectors = store.list_connectors(limit=200)
        audit_events = store.list_audit_events(limit=50)
        ctx = build_report_context(
            req,
            prs=prs,
            crown_jewels=jewels,
            waivers=waivers,
            campaigns=campaigns,
            metrics=m,
            connectors=connectors,
            audit_events=audit_events,
        )
        fmt = (req.format or "html").strip().lower()
        slug = "".join(c if c.isalnum() or c in {"-", "_"} else "-" for c in ctx["preset"].lower()) or "custom"
        if actor is not None:
            store.record_audit_event(
                actor=actor.subject,
                role=actor.role.value,
                action="report.generated",
                resource_type="report",
                resource_id=slug,
                details={"format": fmt, "sections": ctx["sections"], "filters": ctx["filters"]},
            )
        if fmt in {"md", "markdown"}:
            headers = {"Content-Disposition": f'attachment; filename="openremedy-{slug}-report.md"'} if download else {}
            return Response(content=render_report_markdown(ctx), media_type="text/markdown; charset=utf-8", headers=headers)
        if fmt == "csv":
            headers = {"Content-Disposition": f'attachment; filename="openremedy-{slug}-ledger.csv"'} if download else {}
            return Response(content=render_report_csv(ctx), media_type="text/csv; charset=utf-8", headers=headers)
        if fmt == "json":
            import json as _json

            headers = {"Content-Disposition": f'attachment; filename="openremedy-{slug}-report.json"'} if download else {}
            return Response(
                content=_json.dumps(ctx, indent=2, default=str),
                media_type="application/json; charset=utf-8",
                headers=headers,
            )
        headers = {"Content-Disposition": f'attachment; filename="openremedy-{slug}-report.html"'} if download else {}
        return HTMLResponse(content=render_report_html(ctx), headers=headers)

    @app.post("/api/v1/reports/generate")
    def generate_custom_report_post(
        req: ReportRequest,
        request: Request,
        download: bool = False,
    ) -> Response:
        actor = auth_guard.authenticate(request, Role.VIEWER)
        return _render_custom_report_response(req, download=download, actor=actor)

    @app.get("/api/v1/reports/generate")
    def generate_custom_report_get(
        request: Request,
        preset: str = "executive",
        sections: str = "",
        domain: str = "",
        min_severity: str = "",
        tier: str = "",
        search: str = "",
        title: str = "",
        audience: str = "",
        format: str = "html",
        download: bool = False,
    ) -> Response:
        actor = auth_guard.authenticate(request, Role.VIEWER)
        sec_list = [s.strip() for s in sections.split(",") if s.strip()] if sections else []
        req = ReportRequest(
            title=title,
            audience=audience,
            preset=preset,
            sections=sec_list,
            domain=domain,
            min_severity=min_severity,
            tier=tier,
            search=search,
            format=format,
        )
        return _render_custom_report_response(req, download=download, actor=actor)

    @app.get("/api/v1/graph/topology")
    def graph_topology() -> dict[str, Any]:
        prs = store.list_prs(limit=200)
        jewels = [CrownJewelAsset.model_validate(j) for j in store.list_crown_jewels(limit=500)]
        return build_fleet_topology_graph(prs, jewels).to_dict()

    @app.get("/api/v1/prs/{fix_unit_id}/graph")
    def pr_blast_graph(fix_unit_id: str) -> dict[str, Any]:
        prs = store.list_prs(limit=500)
        jewels = [CrownJewelAsset.model_validate(j) for j in store.list_crown_jewels(limit=500)]
        matched = next((p for p in prs if str(p.get("fix_unit_id")) == fix_unit_id), None)
        if matched is None:
            raise HTTPException(status_code=404, detail=f"PR for FixUnit '{fix_unit_id}' not found")
        return build_pr_blast_graph(matched, jewels).to_dict()

    # --- UI-Configured Enterprise Connectors (Scanners, SCM, SIEM/Lake Sinks, ITSM/ChatOps, LLM) ---
    @app.get("/api/v1/connectors")
    def list_connectors(category: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        return store.list_connectors(category=category, limit=limit)

    @app.post("/api/v1/connectors", status_code=201)
    def upsert_connector(req: UpsertConnectorRequest, request: Request) -> dict[str, Any]:
        actor = auth_guard.authenticate(request, Role.OPERATOR)
        payload = req.model_dump()
        env_var = str(payload.get("auth_env_var") or "").strip()
        if not payload.get("enabled", True):
            payload["status"] = "disabled"
        elif env_var and not os.getenv(env_var):
            payload["status"] = "needs_attention"
        else:
            payload["status"] = "configured"
        saved = store.upsert_connector(payload)
        store.record_audit_event(
            actor=actor.subject,
            role=actor.role.value,
            action="connector.upserted",
            resource_type="connector",
            resource_id=saved["id"],
            details={"name": saved["name"], "category": saved["category"], "provider": saved["provider"]},
        )
        return saved

    @app.post("/api/v1/connectors/{connector_id}/test")
    def test_connector(connector_id: str, request: Request) -> dict[str, Any]:
        actor = auth_guard.authenticate(request, Role.OPERATOR)
        conn_obj = store.get_connector(connector_id)
        if conn_obj is None:
            raise HTTPException(status_code=404, detail="Connector not found")
        url = str(conn_obj.get("endpoint_url") or "").strip()
        env_var = str(conn_obj.get("auth_env_var") or "").strip()
        issues: list[str] = []
        if url and not url.startswith(("http://", "https://", "s3://", "gs://", "/")):
            issues.append("Endpoint URL must start with https://, http://, s3://, gs://, or /")
        if env_var and not os.getenv(env_var):
            issues.append(f"Environment secret '{env_var}' is not exported on this control-plane host")
        if not issues:
            status = "connected"
            msg = (
                f"Configuration valid for {conn_obj['provider']}"
                + (f" ({url})" if url else "")
                + (f"; secret '{env_var}' detected" if env_var else "; no secret required")
            )
        else:
            status = "needs_attention"
            msg = "; ".join(issues)
        updated = store.update_connector_test(connector_id, status=status, message=msg)
        store.record_audit_event(
            actor=actor.subject,
            role=actor.role.value,
            action="connector.tested",
            resource_type="connector",
            resource_id=connector_id,
            details={"status": status},
        )
        return updated or conn_obj

    @app.delete("/api/v1/connectors/{connector_id}")
    def delete_connector(connector_id: str, request: Request) -> dict[str, Any]:
        actor = auth_guard.authenticate(request, Role.ADMIN)
        deleted = store.delete_connector(connector_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Connector not found")
        store.record_audit_event(
            actor=actor.subject,
            role=actor.role.value,
            action="connector.deleted",
            resource_type="connector",
            resource_id=connector_id,
        )
        return {"deleted": True, "id": connector_id}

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
