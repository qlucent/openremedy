"""FastAPI control-plane server with GitHub/GHE & GitLab webhooks, PR rate limiting, and Prometheus metrics."""

from __future__ import annotations

import hashlib
import hmac
import html
import json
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


def _safe_json_for_script(data: Any) -> str:
    """Serialize JSON safely for embedding inside a <script type='application/json'> tag."""
    return (
        json.dumps(data)
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
    )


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

    pr_rows_list: list[str] = []
    for idx, p in enumerate(prs):
        risk = str(p.get("risk_level") or "low").lower()
        domain = str(p.get("domain") or "unknown").lower()
        outcome = str(p.get("outcome") or "open").lower()
        is_draft = bool(p.get("draft", False))
        pr_url = str(p.get("pr_url") or "")
        draft_pill = " <span class='badge draft'>DRAFT</span>" if is_draft else ""
        if pr_url.startswith(("http://", "https://")):
            url_cell = f"<a href='{esc(pr_url)}' target='_blank' rel='noopener noreferrer'><code>{esc(pr_url)}</code></a>"
        else:
            url_cell = f"<code>{esc(pr_url)}</code>"
        pr_rows_list.append(
            f"<tr class='pr-row' data-idx='{idx}' data-risk='{esc(risk)}' data-domain='{esc(domain)}' "
            f"data-outcome='{esc(outcome)}' data-search='{esc((str(p['fix_unit_id']) + ' ' + str(p['repo_url']) + ' ' + pr_url).lower())}'>"
            f"<td><code>{esc(str(p['fix_unit_id']))}</code></td>"
            f"<td>{esc(domain)}</td>"
            f"<td><span class='badge risk-{esc(risk)}'>{esc(risk.upper())}</span>{draft_pill}</td>"
            f"<td>{esc(str(p['severity']).upper())}</td>"
            f"<td><span class='badge {esc(outcome)}'>{esc(outcome)}</span></td>"
            f"<td>{url_cell}</td>"
            f"<td><button class='btn-sm' type='button' onclick='openImpact({idx})'>Inspect Impact</button></td>"
            f"</tr>"
        )
    pr_rows = "\n".join(pr_rows_list) or "<tr><td colspan='7'>No tracked PRs yet.</td></tr>"
    prs_json = _safe_json_for_script(prs)
    merge_pct = round(float(metrics.get("pr_merge_rate", 0.0)) * 100.0, 1)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>OpenRemedy Control Plane v{esc(__version__)}</title>
  <style>
    * {{ box-sizing: border-box; }}
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; background: #0b1220; color: #e2e8f0; }}
    header {{ padding: 1.1rem 2rem; background: #111c33; border-bottom: 1px solid #24324d; display: flex; justify-content: space-between; align-items: center; }}
    main {{ max-width: 1320px; margin: 1.5rem auto; padding: 0 1.5rem 3rem; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(165px, 1fr)); gap: 0.9rem; margin-bottom: 1.5rem; }}
    .card {{ background: #111c33; border: 1px solid #24324d; border-radius: 10px; padding: 1rem; }}
    .card .label {{ font-size: 0.75rem; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.06em; }}
    .card .value {{ font-size: 1.7rem; font-weight: 700; margin-top: 0.25rem; color: #38bdf8; }}
    .card .value.warn {{ color: #fb923c; }}
    .card .value.good {{ color: #4ade80; }}
    h2 {{ font-size: 1.05rem; margin: 1.5rem 0 0.75rem; color: #f8fafc; display: flex; justify-content: space-between; align-items: center; }}
    .toolbar {{ display: flex; flex-wrap: wrap; gap: 0.6rem; margin-bottom: 0.85rem; }}
    input, select {{ background: #111c33; color: #e2e8f0; border: 1px solid #334155; border-radius: 7px; padding: 0.45rem 0.7rem; font-size: 0.85rem; }}
    input {{ min-width: 240px; flex: 1; }}
    table {{ width: 100%; border-collapse: collapse; background: #111c33; border: 1px solid #24324d; border-radius: 10px; overflow: hidden; }}
    th, td {{ padding: 0.6rem 0.85rem; text-align: left; border-bottom: 1px solid #1e293b; font-size: 0.84rem; }}
    th {{ background: #0b1220; color: #94a3b8; font-weight: 600; }}
    tr.pr-row:hover {{ background: #172542; }}
    .badge {{ display: inline-block; padding: 0.14rem 0.5rem; border-radius: 999px; font-size: 0.72rem; font-weight: 700; background: #334155; color: #e2e8f0; }}
    .badge.completed, .badge.merged, .badge.merged_as_is, .badge.risk-low {{ background: #14532d; color: #86efac; }}
    .badge.risk-medium {{ background: #713f12; color: #fde047; }}
    .badge.risk-high {{ background: #7c2d12; color: #fdba74; }}
    .badge.failed, .badge.closed_rejected, .badge.risk-critical {{ background: #7f1d1d; color: #fca5a5; }}
    .badge.queued, .badge.open, .badge.running {{ background: #1e3a8a; color: #93c5fd; }}
    .badge.draft {{ background: #3b0764; color: #e9d5ff; margin-left: 4px; }}
    .btn-sm {{ background: #1d4ed8; color: #fff; border: none; border-radius: 6px; padding: 0.3rem 0.6rem; font-size: 0.78rem; cursor: pointer; }}
    .btn-sm:hover {{ background: #2563eb; }}
    .btn-ghost {{ background: transparent; color: #94a3b8; border: 1px solid #334155; border-radius: 6px; padding: 0.35rem 0.75rem; font-size: 0.8rem; cursor: pointer; }}
    a {{ color: #38bdf8; text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
    .drawer-backdrop {{ display: none; position: fixed; inset: 0; background: rgba(2,6,23,0.72); z-index: 50; justify-content: flex-end; }}
    .drawer-backdrop.open {{ display: flex; }}
    .drawer {{ width: min(640px, 95vw); height: 100%; overflow-y: auto; background: #0f172a; border-left: 1px solid #334155; padding: 1.5rem; }}
    .drawer-header {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 1rem; border-bottom: 1px solid #1e293b; padding-bottom: 1rem; margin-bottom: 1rem; }}
    .section {{ margin: 1rem 0; background: #111c33; border: 1px solid #24324d; border-radius: 8px; padding: 0.85rem 1rem; }}
    .section h3 {{ margin: 0 0 0.5rem; font-size: 0.85rem; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.05em; }}
    .section ul {{ margin: 0.25rem 0 0; padding-left: 1.2rem; }}
    .section li {{ margin: 0.3rem 0; font-size: 0.85rem; line-height: 1.45; }}
    .alert-box {{ background: #450a0a; border: 1px solid #991b1b; border-radius: 8px; padding: 0.85rem 1rem; margin: 0.8rem 0; }}
    .alert-box h3 {{ color: #fca5a5; margin: 0 0 0.4rem; font-size: 0.85rem; text-transform: uppercase; }}
    .enqueue-box {{ display: none; background: #111c33; border: 1px solid #24324d; border-radius: 10px; padding: 1rem; margin-bottom: 1rem; }}
    .enqueue-box.open {{ display: block; }}
  </style>
</head>
<body>
  <header>
    <div><strong>OpenRemedy</strong> Control Plane <small style="color:#94a3b8;">v{esc(__version__)}</small></div>
    <div style="display:flex;gap:1rem;align-items:center;">
      <button class="btn-sm" type="button" onclick="toggleEnqueue()">+ Enqueue Job</button>
      <a href="/metrics">Prometheus /metrics</a>
      <a href="/docs">OpenAPI /docs</a>
    </div>
  </header>
  <main>
    <div id="enqueue-box" class="enqueue-box">
      <div style="display:flex;gap:0.6rem;flex-wrap:wrap;align-items:center;">
        <input id="eq-repo" placeholder="https://github.com/org/repo" />
        <input id="eq-source" value="ui:manual" style="max-width:160px;min-width:120px;" />
        <button class="btn-sm" type="button" onclick="submitJob()">Submit Remediation Job</button>
        <span id="eq-status" style="font-size:0.82rem;color:#94a3b8;"></span>
      </div>
    </div>

    <div class="grid">
      <div class="card"><div class="label">Total Jobs</div><div class="value">{int(metrics['jobs_total'])}</div></div>
      <div class="card"><div class="label">Open PRs</div><div class="value">{int(metrics['open_prs'])}</div></div>
      <div class="card"><div class="label">High/Crit Risk PRs</div><div class="value warn">{int(metrics.get('high_risk_prs', 0))}</div></div>
      <div class="card"><div class="label">Auto-Draft PRs</div><div class="value">{int(metrics.get('draft_prs', 0))}</div></div>
      <div class="card"><div class="label">Merged PRs</div><div class="value good">{int(metrics['merged_prs'])}</div></div>
      <div class="card"><div class="label">PR Merge Rate</div><div class="value good">{merge_pct}%</div></div>
      <div class="card"><div class="label">VEX Suppressed</div><div class="value">{int(metrics['vex_suppressed_total'])}</div></div>
    </div>

    <h2>Tracked Pull Requests &amp; Blast Radius Explorer</h2>
    <div class="toolbar">
      <input id="f-search" type="search" placeholder="Filter by FixUnit, repository, or PR URL..." oninput="filterPRs()" />
      <select id="f-risk" onchange="filterPRs()">
        <option value="">All Blast Risks</option>
        <option value="critical">CRITICAL</option>
        <option value="high">HIGH</option>
        <option value="medium">MEDIUM</option>
        <option value="low">LOW</option>
      </select>
      <select id="f-domain" onchange="filterPRs()">
        <option value="">All Domains</option>
        <option value="package">package</option>
        <option value="container">container</option>
        <option value="code">code</option>
        <option value="iac">iac</option>
      </select>
      <select id="f-outcome" onchange="filterPRs()">
        <option value="">All Outcomes</option>
        <option value="open">open</option>
        <option value="merged">merged</option>
        <option value="closed_rejected">closed_rejected</option>
      </select>
    </div>
    <table>
      <thead><tr><th>FixUnit</th><th>Domain</th><th>Blast Risk</th><th>Severity</th><th>Outcome</th><th>PR URL</th><th>Impact</th></tr></thead>
      <tbody id="pr-tbody">{pr_rows}</tbody>
    </table>

    <h2>Recent Remediation Jobs</h2>
    <table>
      <thead><tr><th>Job ID</th><th>Repository</th><th>Source</th><th>Status</th><th>Findings</th><th>PRs</th><th>Created</th></tr></thead>
      <tbody>{job_rows}</tbody>
    </table>
  </main>

  <div id="impact-drawer" class="drawer-backdrop" onclick="if(event.target===this)closeImpact()">
    <div class="drawer">
      <div class="drawer-header">
        <div>
          <div id="d-title" style="font-size:1.1rem;font-weight:700;"></div>
          <div id="d-sub" style="font-size:0.83rem;color:#94a3b8;margin-top:0.25rem;"></div>
        </div>
        <button class="btn-ghost" type="button" onclick="closeImpact()">Close</button>
      </div>
      <div id="d-body"></div>
    </div>
  </div>

  <script id="pr-data" type="application/json">{prs_json}</script>
  <script>
    const PRS = JSON.parse(document.getElementById('pr-data').textContent || '[]');
    function filterPRs() {{
      const q = (document.getElementById('f-search').value || '').toLowerCase();
      const risk = document.getElementById('f-risk').value;
      const dom = document.getElementById('f-domain').value;
      const out = document.getElementById('f-outcome').value;
      document.querySelectorAll('#pr-tbody tr.pr-row').forEach((tr) => {{
        const ok = (!q || tr.dataset.search.includes(q))
          && (!risk || tr.dataset.risk === risk)
          && (!dom || tr.dataset.domain === dom)
          && (!out || tr.dataset.outcome === out);
        tr.style.display = ok ? '' : 'none';
      }});
    }}
    function addListSection(parent, title, items, alertMode) {{
      if (!items || !items.length) return;
      const box = document.createElement('div');
      box.className = alertMode ? 'alert-box' : 'section';
      const h = document.createElement('h3');
      h.textContent = title;
      box.appendChild(h);
      const ul = document.createElement('ul');
      items.forEach((txt) => {{
        const li = document.createElement('li');
        li.textContent = String(txt);
        ul.appendChild(li);
      }});
      box.appendChild(ul);
      parent.appendChild(box);
    }}
    function openImpact(idx) {{
      const pr = PRS[idx];
      if (!pr) return;
      const imp = pr.impact || {{}};
      const risk = (pr.risk_level || imp.risk_level || 'low').toUpperCase();
      document.getElementById('d-title').textContent = pr.fix_unit_id + ' — Blast Risk: ' + risk + (pr.draft ? ' (DRAFT PR)' : '');
      document.getElementById('d-sub').textContent = (imp.change_type || pr.domain || '') + ' · ' + pr.repo_url;
      const body = document.getElementById('d-body');
      body.textContent = '';
      if (imp.summary) {{
        const p = document.createElement('div');
        p.className = 'section';
        p.textContent = imp.summary;
        body.appendChild(p);
      }}
      addListSection(body, 'Peer / Sibling Compatibility Conflicts', imp.peer_conflicts, true);
      addListSection(body, 'Potential Runtime & Breaking Effects', imp.runtime_warnings, false);
      addListSection(body, 'Parent / Dependent Packages', imp.parent_dependencies, false);
      addListSection(body, 'Impacted Code Call-Sites', imp.code_call_sites, false);
      addListSection(body, 'Downstream Internal Modules', imp.downstream_modules, false);
      addListSection(body, 'Monorepo Sibling Manifests', imp.sibling_manifests, false);
      addListSection(body, 'Linked Infrastructure & Deployments', imp.related_infra_refs, false);
      addListSection(body, 'Cross-Service Consumers (Catalog)', imp.downstream_services, false);
      addListSection(body, 'Verified Checks', imp.verified_checks, false);
      addListSection(body, 'Not Verified (Blind Spots)', imp.blind_spots, false);
      addListSection(body, 'Pre-Merge Developer Checklist', imp.review_checklist, false);
      if (!body.childNodes.length) {{
        const empty = document.createElement('div');
        empty.className = 'section';
        empty.textContent = 'No detailed impact metadata recorded for this PR.';
        body.appendChild(empty);
      }}
      document.getElementById('impact-drawer').classList.add('open');
    }}
    function closeImpact() {{
      document.getElementById('impact-drawer').classList.remove('open');
    }}
    function toggleEnqueue() {{
      document.getElementById('enqueue-box').classList.toggle('open');
    }}
    async function submitJob() {{
      const repo = document.getElementById('eq-repo').value.trim();
      const source = document.getElementById('eq-source').value.trim() || 'ui:manual';
      const st = document.getElementById('eq-status');
      if (!repo) {{ st.textContent = 'Enter a repository URL first.'; return; }}
      st.textContent = 'Submitting...';
      const resp = await fetch('/api/v1/jobs', {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{ repo_url: repo, source: source, findings_count: 0 }})
      }});
      const data = await resp.json();
      if (resp.ok) {{
        st.textContent = 'Queued ' + data.id + ' — refreshing...';
        setTimeout(() => location.reload(), 600);
      }} else {{
        st.textContent = 'Error: ' + (data.detail || resp.status);
      }}
    }}
  </script>
</body>
</html>"""
