"""Self-contained, XSS-safe, enterprise-grade Control Plane UI for OpenRemedy (v2.3.1)."""

from __future__ import annotations

import html
import json
from typing import Any

from openremedy import __version__


def _safe_json_for_script(data: Any) -> str:
    """Serialize JSON safely for embedding inside a <script type='application/json'> tag."""
    return (
        json.dumps(data)
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
    )


def _short_pr_label(pr_url: str) -> str:
    if pr_url.startswith("shadow://"):
        return "SHADOW PREVIEW"
    if pr_url.startswith("dry-run://"):
        return "DRY-RUN"
    if "/pull/" in pr_url:
        return f"PR #{pr_url.rsplit('/pull/', 1)[-1]}"
    if "/merge_requests/" in pr_url:
        return f"MR !{pr_url.rsplit('/merge_requests/', 1)[-1]}"
    return pr_url[:28] + ("…" if len(pr_url) > 28 else "")


def render_dashboard_html(
    metrics: dict[str, Any],
    jobs: list[dict[str, Any]],
    prs: list[dict[str, Any]],
    max_open_prs_per_repo: int = 3,
    campaigns: list[dict[str, Any]] | None = None,
    waivers: list[dict[str, Any]] | None = None,
    sla_summary: dict[str, Any] | None = None,
    worker_enabled: bool = False,
) -> str:
    esc = html.escape
    campaign_list = campaigns or []
    waiver_list = waivers or []
    sla_data = sla_summary or {}

    sla_breached_count = int(sla_data.get("breached") or metrics.get("sla_breached") or 0)

    risk_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    dom_counts = {
        "package": 0,
        "container": 0,
        "code": 0,
        "iac": 0,
        "cloud": 0,
        "api": 0,
        "cicd": 0,
        "secrets": 0,
    }
    dom_high_crit = {k: 0 for k in dom_counts}
    peer_conflicts_total = 0
    runtime_warnings_total = 0
    inspected_prs = 0

    for p in prs:
        risk = str(p.get("risk_level") or "low").lower()
        dom = str(p.get("domain") or "unknown").lower()
        if risk in risk_counts:
            risk_counts[risk] += 1
        if dom in dom_counts:
            dom_counts[dom] += 1
            if risk in {"critical", "high"}:
                dom_high_crit[dom] += 1
        imp = p.get("impact") if isinstance(p.get("impact"), dict) else {}
        if imp:
            inspected_prs += 1
            peer_conflicts_total += len(imp.get("peer_conflicts") or [])
            runtime_warnings_total += len(imp.get("runtime_warnings") or [])

    total_prs = len(prs)
    inspected_pct = round((inspected_prs / total_prs) * 100) if total_prs else 100
    merged_cnt = int(metrics.get("merged_prs", 0))
    merge_approval_pct = round(float(metrics.get("pr_merge_rate", 0.0)) * 100.0, 1)
    closure_pct = round((merged_cnt / total_prs) * 100.0, 1) if total_prs else 0.0
    sla_comp_pct = float(sla_data.get("sla_compliance_pct", metrics.get("sla_compliance_pct", 100.0)))
    mttr_sec = float(metrics.get("mttr_seconds_avg", 0.0))
    mttr_lbl = (
        f"{round(mttr_sec / 3600.0, 1)}h"
        if mttr_sec >= 3600
        else (f"{round(mttr_sec / 60.0, 1)}m" if mttr_sec >= 60 else ("<1m" if merged_cnt else "—"))
    )

    pr_rows_html = "\n".join(_render_full_pr_row(idx, p, esc) for idx, p in enumerate(prs)) or (
        "<tr><td colspan='7' class='empty-row'>No remediation PRs tracked yet. Run <code>openremedy remediate --control-plane-url ...</code> to stream live PRs.</td></tr>"
    )
    job_rows_html = "\n".join(_render_job_row(j, esc) for j in jobs) or (
        "<tr><td colspan='8' class='empty-row'>No remediation jobs queued yet. Use <strong>+ Trigger Job</strong> or configure GitHub/GitLab webhooks.</td></tr>"
    )
    worker_badge_html = (
        "<span class='pill pill-emerald'>Embedded Worker: ACTIVE</span>"
        if worker_enabled
        else "<span class='pill pill-neutral'>Worker: On-Demand</span>"
    )
    tracked_repo_urls = sorted({str(p.get("repo_url") or "").strip() for p in prs if p.get("repo_url")})
    tracked_repos_default = "\n".join(tracked_repo_urls[:4])
    queued_jobs_count = sum(1 for j in jobs if str(j.get("status") or "").lower() == "queued")
    campaign_cards_html = _render_campaign_cards(campaign_list, esc)
    sla_waivers_html = _render_sla_waivers_view(sla_data, waiver_list, esc)
    domain_table_rows = _render_domain_overview_rows(dom_counts, dom_high_crit, esc)
    docs_html = _render_operator_docs_html()
    metrics_html = _render_metrics_view_html(
        metrics,
        sla_comp_pct,
        merge_approval_pct,
        closure_pct,
        total_prs,
        mttr_lbl,
        inspected_pct,
        peer_conflicts_total,
        runtime_warnings_total,
    )

    prs_json = _safe_json_for_script(prs)
    latest_ts = str(prs[0].get("opened_at", ""))[:16].replace("T", " ") + " UTC" if prs else "Live"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>OpenRemedy — Enterprise Remediation Control Plane</title>
<style>
  :root {{
    --bg: #f6f7f9;
    --surface: #ffffff;
    --surface-subtle: #fafbfc;
    --border: #e5e7eb;
    --border-strong: #d1d5db;
    --ink: #111827;
    --ink-2: #374151;
    --muted: #6b7280;
    --subtle: #9ca3af;

    --accent: #2563eb;
    --accent-soft: #eff6ff;
    --accent-border: #bfdbfe;

    --emerald: #047857;
    --emerald-soft: #ecfdf5;
    --emerald-border: #a7f3d0;

    --amber: #b45309;
    --amber-soft: #fffbeb;
    --amber-border: #fde68a;

    --rose: #be123c;
    --rose-soft: #fff1f2;
    --rose-border: #fecdd3;

    --indigo: #4338ca;
    --indigo-soft: #eef2ff;
    --indigo-border: #c7d2fe;

    /* High-contrast accessible dark sidebar */
    --sb-bg: #0f141e;
    --sb-border: #1e293b;
    --sb-text: #e2e8f0;
    --sb-label: #94a3b8;
    --sb-hover: #1a2333;
    --sb-active: #1e293b;
  }}

  * {{ box-sizing: border-box; }}
  html, body {{
    margin: 0; padding: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
    background: var(--bg); color: var(--ink);
    -webkit-font-smoothing: antialiased;
    font-size: 13.5px; line-height: 1.45;
  }}

  .app-shell {{ display: flex; min-height: 100vh; }}

  /* High-Contrast Left Sidebar */
  .sidebar {{
    width: 242px; flex-shrink: 0;
    background: var(--sb-bg); color: var(--sb-text);
    border-right: 1px solid var(--sb-border);
    position: sticky; top: 0; height: 100vh;
    display: flex; flex-direction: column; overflow-y: auto;
  }}
  .sb-brand {{
    padding: 17px 15px 13px; border-bottom: 1px solid var(--sb-border);
    display: flex; align-items: center; gap: 10px;
  }}
  .sb-logo {{
    width: 30px; height: 30px; border-radius: 8px;
    background: linear-gradient(135deg, #2563eb, #0284c7);
    display: grid; place-items: center; color: #fff; font-weight: 700; font-size: 14px; flex-shrink: 0;
  }}
  .sb-name {{ color: #ffffff; font-weight: 600; font-size: 14.5px; letter-spacing: 0.01em; }}
  .sb-sub {{ color: #94a3b8; font-size: 10.5px; letter-spacing: 0.06em; text-transform: uppercase; margin-top: 1px; }}
  .sb-group {{ padding: 13px 10px 4px; }}
  .sb-label {{
    font-size: 10.5px; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase;
    color: var(--sb-label); padding: 0 8px 6px;
  }}
  .nav-item {{
    width: 100%; border: none; border-left: 2px solid transparent; background: transparent;
    color: var(--sb-text);
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
    padding: 7.5px 10px; border-radius: 7px; cursor: pointer;
    font-size: 13px; font-weight: 500; text-align: left; text-decoration: none;
    margin-bottom: 2px; transition: all 0.14s ease;
  }}
  .nav-item:hover {{ background: var(--sb-hover); color: #ffffff; }}
  .nav-item.active {{
    background: var(--sb-active); color: #ffffff; font-weight: 600;
    border-left-color: #38bdf8;
  }}
  .nav-left {{ display: flex; align-items: center; gap: 9px; min-width: 0; }}
  .nav-dot {{ width: 6px; height: 6px; border-radius: 50%; background: #64748b; flex-shrink: 0; }}
  .nav-item.active .nav-dot {{ background: #38bdf8; box-shadow: 0 0 6px rgba(56,189,248,0.75); }}
  .nav-count {{
    font-size: 11px; font-weight: 600; padding: 1px 7px; border-radius: 99px;
    background: rgba(148,163,184,0.18); color: #f1f5f9; font-variant-numeric: tabular-nums;
  }}
  .nav-count.alert {{ background: rgba(244,63,94,0.28); color: #fecdd3; }}
  .sb-footer {{
    margin-top: auto; padding: 12px 15px; border-top: 1px solid var(--sb-border);
    font-size: 11.5px; color: #94a3b8; display: flex; justify-content: space-between;
  }}
  .sb-footer a {{ color: #cbd5e1; text-decoration: none; }}
  .sb-footer a:hover {{ color: #fff; }}

  /* Workspace */
  .workspace {{ flex: 1; min-width: 0; display: flex; flex-direction: column; }}
  .topbar {{
    background: var(--surface); border-bottom: 1px solid var(--border);
    padding: 14px 24px; display: flex; justify-content: space-between; align-items: center; gap: 14px; flex-wrap: wrap;
  }}
  .top-title {{ font-size: 18.5px; font-weight: 600; color: var(--ink); margin: 0; letter-spacing: -0.015em; }}
  .top-sub {{ font-size: 12.5px; color: var(--muted); margin-top: 2px; }}
  .top-actions {{ display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }}

  .btn {{
    border-radius: 7px; padding: 6.5px 12px; font-size: 12.5px; font-weight: 500;
    cursor: pointer; border: 1px solid var(--border-strong); background: var(--surface); color: var(--ink-2);
    display: inline-flex; align-items: center; gap: 6px; transition: all 0.14s ease; white-space: nowrap; text-decoration: none;
  }}
  .btn:hover {{ background: #f9fafb; border-color: #9ca3af; }}
  .btn-primary {{ background: var(--ink); color: #ffffff; border-color: var(--ink); }}
  .btn-primary:hover {{ background: #1f2937; }}
  .btn-accent {{ background: var(--accent); color: #ffffff; border-color: var(--accent); }}
  .btn-accent:hover {{ background: #1d4ed8; }}
  .btn-ghost {{
    border: none; background: transparent; color: var(--accent); padding: 4px 7px;
    border-radius: 6px; font-size: 12px; font-weight: 500; cursor: pointer;
    text-decoration: none; white-space: nowrap; display: inline-flex; align-items: center; gap: 3px;
  }}
  .btn-ghost:hover {{ background: var(--accent-soft); }}

  .content {{ padding: 20px 24px 40px; max-width: 1480px; width: 100%; min-width: 0; }}
  .view-section {{ display: none; }}
  .view-section.active {{ display: block; animation: fadeIn 0.14s ease; }}
  @keyframes fadeIn {{ from {{ opacity: 0; transform: translateY(3px); }} to {{ opacity: 1; transform: translateY(0); }} }}

  /* KPI & Cards */
  .kpi-grid {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px; margin-bottom: 16px; }}
  @media (max-width: 1080px) {{ .kpi-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }} }}
  .kpi-card {{
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
    padding: 15px 17px; box-shadow: 0 1px 2px rgba(16,24,40,0.03); transition: border-color 0.14s ease;
  }}
  .kpi-card.clickable {{ cursor: pointer; }}
  .kpi-card.clickable:hover {{ border-color: var(--border-strong); }}
  .kpi-lbl {{ font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.055em; color: var(--muted); }}
  .kpi-val {{
    font-size: 25px; font-weight: 600; color: var(--ink); letter-spacing: -0.025em;
    margin-top: 5px; font-variant-numeric: tabular-nums; display: flex; align-items: baseline; gap: 7px; flex-wrap: wrap;
  }}
  .kpi-val .unit {{ font-size: 12.5px; font-weight: 500; color: var(--muted); }}
  .kpi-sub {{ font-size: 11.8px; color: var(--muted); margin-top: 4px; }}

  .panel {{
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
    box-shadow: 0 1px 2px rgba(16,24,40,0.03); margin-bottom: 16px; overflow: hidden; min-width: 0;
  }}
  .panel-head {{
    padding: 13px 18px; border-bottom: 1px solid var(--border);
    display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap;
  }}
  .panel-title {{ font-size: 14px; font-weight: 600; color: var(--ink); margin: 0; }}
  .panel-sub {{ font-size: 12px; color: var(--muted); margin-top: 2px; }}
  .panel-meta {{ font-size: 11px; font-weight: 600; color: var(--muted); background: #f3f4f6; padding: 3px 9px; border-radius: 99px; white-space: nowrap; }}

  .two-col {{ display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; margin-bottom: 16px; }}
  @media (max-width: 980px) {{ .two-col {{ grid-template-columns: 1fr; }} }}

  /* Scoped Table Wrapper (zero clipping, never scrolls panel headers!) */
  .tbl-wrap {{ width: 100%; overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; table-layout: auto; }}
  th {{
    text-align: left; padding: 9px 12px; font-size: 10.5px; font-weight: 600;
    text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted);
    background: var(--surface-subtle); border-bottom: 1px solid var(--border); white-space: nowrap;
  }}
  td {{
    padding: 10.5px 12px; border-bottom: 1px solid #f1f5f9;
    font-size: 12.8px; color: var(--ink-2); vertical-align: middle;
  }}
  tr:last-child td {{ border-bottom: none; }}
  tbody tr:hover {{ background: #f9fafb; }}
  .empty-row {{ text-align: center; color: var(--muted); padding: 24px !important; }}
  .cell-primary {{ font-weight: 600; color: var(--ink); max-width: 245px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }}
  .cell-secondary {{ font-size: 11.5px; color: var(--muted); margin-top: 2px; max-width: 245px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }}
  .trunc {{ max-width: 190px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; display: inline-block; vertical-align: middle; }}
  .nowrap {{ white-space: nowrap; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11.8px; }}
  .code-chip {{ background: #f3f4f6; padding: 2px 6px; border-radius: 5px; font-size: 11px; color: var(--ink-2); white-space: nowrap; }}
  code {{ background: #f3f4f6; padding: 1px 5px; border-radius: 4px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11.5px; color: var(--ink); }}

  /* Soft Pills */
  .pill {{
    display: inline-flex; align-items: center; gap: 4px;
    font-size: 10.8px; font-weight: 600; padding: 2px 7px; border-radius: 6px;
    border: 1px solid transparent; white-space: nowrap;
  }}
  .pill-neutral {{ background: #f3f4f6; color: #374151; border-color: #e5e7eb; }}
  .pill-rose {{ background: var(--rose-soft); color: var(--rose); border-color: var(--rose-border); }}
  .pill-amber {{ background: var(--amber-soft); color: var(--amber); border-color: var(--amber-border); }}
  .pill-emerald {{ background: var(--emerald-soft); color: var(--emerald); border-color: var(--emerald-border); }}
  .pill-indigo {{ background: var(--indigo-soft); color: var(--indigo); border-color: var(--indigo-border); }}
  .pill-blue {{ background: var(--accent-soft); color: var(--accent); border-color: var(--accent-border); }}

  .meter-wrap {{ display: flex; align-items: center; gap: 7px; white-space: nowrap; }}
  .meter-track {{ width: 54px; height: 6px; background: #e5e7eb; border-radius: 99px; overflow: hidden; flex-shrink: 0; }}
  .meter-fill {{ height: 100%; border-radius: 99px; }}

  /* Forms & Filters */
  .search-input {{
    flex: 1; min-width: 240px; padding: 8.5px 13px; font-size: 13.5px;
    border: 1px solid var(--border-strong); border-radius: 8px; background: #f9fafb; color: var(--ink);
  }}
  .search-input:focus {{ outline: none; border-color: var(--accent); background: #fff; box-shadow: 0 0 0 3px rgba(37,99,235,0.1); }}
  .field-lbl {{ font-size: 11.5px; font-weight: 600; color: var(--ink-2); margin-bottom: 4px; display: block; }}
  .field-in {{ width: 100%; padding: 7.5px 10px; border-radius: 7px; border: 1px solid var(--border-strong); font-size: 12.8px; background: #fff; color: var(--ink); }}
  .slide-panel {{ display: none; padding: 16px 18px; border-bottom: 1px solid var(--border); background: #f9fafb; }}
  .slide-panel.open {{ display: block; }}
  .form-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 11px; align-items: end; }}

  .chip-row {{ display: flex; gap: 7px; flex-wrap: wrap; margin-top: 11px; align-items: center; }}
  .q-chip {{
    font-size: 12px; font-weight: 500; padding: 4px 11px; border-radius: 99px;
    border: 1px solid var(--border); background: var(--surface-subtle); color: var(--ink-2);
    cursor: pointer; transition: all 0.12s;
  }}
  .q-chip:hover {{ border-color: var(--ink); color: var(--ink); }}
  .q-chip.active, .q-chip.active:hover {{ background: var(--ink); color: #ffffff !important; border-color: var(--ink); font-weight: 600; }}

  /* Isometric Dependency Graph (100% fits 1440px viewport with ZERO clipping!) */
  .graph-toolbar {{
    padding: 11px 16px; border-bottom: 1px solid var(--border); background: var(--surface);
    display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap;
  }}
  .seg-group {{
    display: inline-flex; background: #f3f4f6; padding: 3px; border-radius: 8px; border: 1px solid var(--border);
  }}
  .seg-btn {{
    border: none; background: transparent; padding: 5px 11px; border-radius: 6px;
    font-size: 12px; font-weight: 500; color: var(--muted); cursor: pointer; transition: all 0.14s; white-space: nowrap;
  }}
  .seg-btn.active {{ background: #fff; color: var(--ink); font-weight: 600; box-shadow: 0 1px 2px rgba(0,0,0,0.06); }}

  .pr-select {{
    height: 32px; max-width: 265px; padding: 0 10px; border-radius: 7px;
    border: 1px solid var(--border-strong); font-size: 12px; background: #fff; color: var(--ink);
    white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
  }}
  .graph-shell {{ display: grid; grid-template-columns: minmax(0, 1fr) 360px; min-height: 510px; }}
  @media (max-width: 1120px) {{ .graph-shell {{ grid-template-columns: 1fr; }} }}
  .graph-stage {{
    position: relative; overflow: hidden; border-right: 1px solid var(--border);
    background-color: #f8f9fb; transition: background-color 0.2s ease;
    display: flex; align-items: center; justify-content: center;
  }}
  .graph-stage.dark-canvas {{ background-color: #07090e; border-right-color: #1c2230; }}
  #iso-svg {{ width: 100%; height: auto; max-height: 530px; display: block; }}

  .inspector {{ background: var(--surface); display: flex; flex-direction: column; max-height: 545px; min-width: 0; }}
  .insp-tabs {{
    display: flex; border-bottom: 1px solid var(--border); background: var(--surface-subtle); padding: 0 8px;
  }}
  .insp-tab {{
    border: none; background: transparent; padding: 10px 10px; font-size: 12px; font-weight: 600;
    color: var(--muted); cursor: pointer; border-bottom: 2px solid transparent; transition: all 0.14s; white-space: nowrap;
  }}
  .insp-tab:hover {{ color: var(--ink); }}
  .insp-tab.active {{ color: var(--ink); border-bottom-color: var(--ink); }}
  .insp-body {{ padding: 14px; overflow-y: auto; flex: 1; display: flex; flex-direction: column; gap: 11px; }}

  .diff-card {{ border: 1px solid var(--border); border-radius: 8px; overflow: hidden; background: #0d1117; }}
  .diff-hdr {{
    padding: 7px 11px; background: #161b22; border-bottom: 1px solid #30363d;
    display: flex; justify-content: space-between; align-items: center; font-size: 11px; color: #c9d1d9;
  }}
  .diff-lines {{
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 11.2px; line-height: 1.5; padding: 7px 0; margin: 0; overflow-x: auto;
  }}
  .dl {{ padding: 1px 11px; white-space: pre; display: block; color: #c9d1d9; }}
  .dl.hunk {{ color: #79c0ff; background: rgba(56,139,253,0.12); }}
  .dl.del {{ color: #ffa198; background: rgba(248,81,73,0.18); }}
  .dl.add {{ color: #7ee787; background: rgba(46,160,67,0.2); }}
  .dl.cofix {{ color: #fcd34d; background: rgba(245,158,11,0.16); border-left: 3px solid #f59e0b; padding-left: 8px; }}

  .insp-box {{ border: 1px solid var(--border); border-radius: 8px; padding: 11px 13px; background: var(--surface-subtle); }}
  .insp-kicker {{ font-size: 10.5px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); margin-bottom: 5px; }}
  .cofix-row {{
    display: flex; gap: 7px; align-items: flex-start; font-size: 12px; color: var(--ink-2);
    padding: 6px 8px; border-radius: 6px; background: var(--emerald-soft); border: 1px solid var(--emerald-border); margin-bottom: 5px;
  }}
  .conflict-row {{
    display: flex; gap: 7px; align-items: flex-start; font-size: 12px; color: var(--rose);
    padding: 6px 8px; border-radius: 6px; background: var(--rose-soft); border: 1px solid var(--rose-border); margin-bottom: 5px;
  }}
  .mermaid-box {{
    background: #0d1117; color: #c9d1d9; border-radius: 8px; padding: 11px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 10.8px; overflow-x: auto; margin: 0; line-height: 1.5;
  }}
  .legend-bar {{
    padding: 9px 16px; border-top: 1px solid var(--border); background: var(--surface);
    display: flex; gap: 16px; flex-wrap: wrap; align-items: center; font-size: 11.8px; color: var(--ink-2);
  }}
  .leg-item {{ display: inline-flex; align-items: center; gap: 6px; }}
  .leg-dot {{ width: 9px; height: 9px; border-radius: 50%; }}
  .leg-cube {{ width: 10px; height: 10px; border: 1.5px solid #475569; background: #1e293b; transform: rotate(45deg); border-radius: 2px; }}
  .leg-dash {{ width: 20px; height: 0; border-top: 1.8px dashed #f97316; }}

  /* Centered Modal for + Trigger Job (never leaks across tabs!) */
  .modal-backdrop {{
    position: fixed; inset: 0; background: rgba(15,23,42,0.45); backdrop-filter: blur(2px);
    display: none; align-items: center; justify-content: center; z-index: 70;
  }}
  .modal-backdrop.open {{ display: flex; }}
  .modal-card {{
    width: min(520px, 94vw); background: var(--surface); border-radius: 12px;
    box-shadow: 0 20px 45px rgba(15,23,42,0.22); overflow: hidden;
  }}

  /* Full Slide-Over Impact Drawer */
  .drawer-backdrop {{
    position: fixed; inset: 0; background: rgba(15,23,42,0.45); backdrop-filter: blur(2px);
    display: none; justify-content: flex-end; z-index: 60;
  }}
  .drawer-backdrop.open {{ display: flex; }}
  .drawer {{
    width: min(760px, 96vw); height: 100vh; background: var(--surface);
    box-shadow: -12px 0 32px rgba(15,23,42,0.18); display: flex; flex-direction: column;
  }}
  .drawer-head {{
    padding: 16px 20px; border-bottom: 1px solid var(--border);
    display: flex; justify-content: space-between; align-items: flex-start; gap: 12px;
  }}
  .drawer-body {{ padding: 16px 20px 26px; overflow-y: auto; display: flex; flex-direction: column; gap: 13px; }}
  .stat-strip {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 8px; }}
  .stat-mini {{ border: 1px solid var(--border); border-radius: 8px; padding: 9px; background: var(--surface-subtle); }}
  .stat-mini .l {{ font-size: 10px; font-weight: 600; text-transform: uppercase; color: var(--muted); }}
  .stat-mini .v {{ font-size: 18px; font-weight: 700; margin-top: 2px; }}
  .check-row {{ display: flex; gap: 8px; align-items: flex-start; font-size: 12.5px; padding: 4px 0; cursor: pointer; }}
  .check-done {{ text-decoration: line-through; color: var(--muted); }}

  /* Campaign & Docs */
  .camp-bar {{ height: 7px; background: #e5e7eb; border-radius: 99px; overflow: hidden; margin: 8px 0 10px; }}
  .camp-fill {{ height: 100%; background: linear-gradient(90deg, #2563eb, #059669); border-radius: 99px; }}
  .doc-grid {{ display: grid; grid-template-columns: 225px 1fr; gap: 16px; }}
  @media (max-width: 900px) {{ .doc-grid {{ grid-template-columns: 1fr; }} }}
  .doc-nav {{ display: flex; flex-direction: column; gap: 4px; }}
  .doc-nav-btn {{
    text-align: left; padding: 8px 12px; border-radius: 7px; border: 1px solid transparent;
    background: transparent; font-size: 13px; font-weight: 500; color: var(--ink-2); cursor: pointer;
  }}
  .doc-nav-btn:hover {{ background: #fff; border-color: var(--border); }}
  .doc-nav-btn.active {{ background: #fff; border-color: var(--border-strong); color: var(--ink); font-weight: 600; }}
  .doc-sec {{ display: none; }}
  .doc-sec.active {{ display: block; }}
  .code-block {{
    background: #0d1117; color: #e2e8f0; padding: 12px 14px; border-radius: 8px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; overflow-x: auto; line-height: 1.55;
  }}
</style>
</head>
<body>
<div class="app-shell">
  <!-- HIGH-CONTRAST LEFT SIDEBAR -->
  <aside class="sidebar">
    <div class="sb-brand">
      <div class="sb-logo">O</div>
      <div>
        <div class="sb-name">OpenRemedy</div>
        <div class="sb-sub">Remediation Control Plane</div>
      </div>
    </div>

    <div class="sb-group">
      <div class="sb-label">Executive</div>
      <button class="nav-item active" type="button" data-nav="exec" onclick="showView('exec')">
        <span class="nav-left"><span class="nav-dot"></span>C-Level Exec View</span>
      </button>
      <button class="nav-item" type="button" data-nav="warroom" onclick="showView('warroom')">
        <span class="nav-left"><span class="nav-dot"></span>War Room</span>
        <span class="nav-count alert">LIVE</span>
      </button>
      <button class="nav-item" type="button" data-nav="jewels" onclick="showView('jewels')">
        <span class="nav-left"><span class="nav-dot"></span>Crown Jewels</span>
        <span id="nav-cj-badge" class="nav-count">0</span>
      </button>
    </div>

    <div class="sb-group">
      <div class="sb-label">Remediation</div>
      <button class="nav-item" type="button" data-nav="overview" onclick="showView('overview')">
        <span class="nav-left"><span class="nav-dot"></span>Platform Overview</span>
      </button>
      <button class="nav-item" type="button" data-nav="graph" onclick="showView('graph')">
        <span class="nav-left"><span class="nav-dot"></span>Dependency Graph</span>
        <span class="nav-count">Flow</span>
      </button>
      <button class="nav-item" type="button" data-nav="prs" onclick="showPRsFiltered('','')">
        <span class="nav-left"><span class="nav-dot"></span>Pull Requests</span>
        <span class="nav-count">{total_prs}</span>
      </button>
      <button class="nav-item" type="button" data-nav="campaigns" onclick="showView('campaigns')">
        <span class="nav-left"><span class="nav-dot"></span>Fleet Campaigns</span>
        <span class="nav-count">{len(campaign_list)}</span>
      </button>
      <button class="nav-item" type="button" data-nav="sla" onclick="showView('sla')">
        <span class="nav-left"><span class="nav-dot"></span>SLA &amp; Waivers</span>
        <span class="nav-count {'alert' if sla_breached_count else ''}">{sla_breached_count if sla_breached_count else len(waiver_list)}</span>
      </button>
      <button class="nav-item" type="button" data-nav="jobs" onclick="showView('jobs')">
        <span class="nav-left"><span class="nav-dot"></span>Jobs &amp; Pipelines</span>
        <span class="nav-count">{len(jobs)}</span>
      </button>
    </div>

    <div class="sb-group">
      <div class="sb-label">Security Domains</div>
      <button class="nav-item" type="button" data-nav="dom-package" onclick="showPRsFiltered('package','')"><span class="nav-left"><span class="nav-dot"></span>Packages (SCA)</span><span class="nav-count">{dom_counts['package']}</span></button>
      <button class="nav-item" type="button" data-nav="dom-container" onclick="showPRsFiltered('container','')"><span class="nav-left"><span class="nav-dot"></span>Containers</span><span class="nav-count">{dom_counts['container']}</span></button>
      <button class="nav-item" type="button" data-nav="dom-code" onclick="showPRsFiltered('code','')"><span class="nav-left"><span class="nav-dot"></span>Code (SAST)</span><span class="nav-count">{dom_counts['code']}</span></button>
      <button class="nav-item" type="button" data-nav="dom-iac" onclick="showPRsFiltered('iac','')"><span class="nav-left"><span class="nav-dot"></span>Infra-as-Code</span><span class="nav-count">{dom_counts['iac']}</span></button>
      <button class="nav-item" type="button" data-nav="dom-cloud" onclick="showPRsFiltered('cloud','')"><span class="nav-left"><span class="nav-dot"></span>Cloud Posture</span><span class="nav-count">{dom_counts['cloud']}</span></button>
      <button class="nav-item" type="button" data-nav="dom-api" onclick="showPRsFiltered('api','')"><span class="nav-left"><span class="nav-dot"></span>API Security</span><span class="nav-count">{dom_counts['api']}</span></button>
      <button class="nav-item" type="button" data-nav="dom-cicd" onclick="showPRsFiltered('cicd','')"><span class="nav-left"><span class="nav-dot"></span>CI/CD Supply Chain</span><span class="nav-count">{dom_counts['cicd']}</span></button>
      <button class="nav-item" type="button" data-nav="dom-secrets" onclick="showPRsFiltered('secrets','')"><span class="nav-left"><span class="nav-dot"></span>Secrets</span><span class="nav-count">{dom_counts['secrets']}</span></button>
    </div>

    <div class="sb-group">
      <div class="sb-label">Operations</div>
      <button class="nav-item" type="button" data-nav="reports" onclick="showView('reports')">
        <span class="nav-left"><span class="nav-dot"></span>Reports</span>
        <span class="nav-count">PDF</span>
      </button>
      <button class="nav-item" type="button" data-nav="connectors" onclick="showView('connectors')">
        <span class="nav-left"><span class="nav-dot"></span>Connectors</span>
        <span id="nav-conn-badge" class="nav-count">UI</span>
      </button>
      <button class="nav-item" type="button" data-nav="metrics" onclick="showView('metrics')">
        <span class="nav-left"><span class="nav-dot"></span>Metrics &amp; Prometheus</span>
      </button>
      <button class="nav-item" type="button" data-nav="docs" onclick="showView('docs')">
        <span class="nav-left"><span class="nav-dot"></span>Documentation</span>
      </button>
      <a class="nav-item" href="/docs" target="_blank" rel="noopener noreferrer">
        <span class="nav-left"><span class="nav-dot"></span>OpenAPI /docs</span>
        <span class="nav-count">API</span>
      </a>
      <button class="nav-item" type="button" data-nav="guardrails" onclick="showView('guardrails')">
        <span class="nav-left"><span class="nav-dot"></span>Policy &amp; Guardrails</span>
      </button>
    </div>

    <div class="sb-footer">
      <span>v{esc(__version__)} &middot; Apache-2.0</span>
      <a href="/healthz" target="_blank" rel="noopener noreferrer">Healthz</a>
    </div>
  </aside>

  <!-- RIGHT WORKSPACE -->
  <div class="workspace">
    <header class="topbar">
      <div>
        <h1 id="page-title" class="top-title">C-Level Exec View</h1>
        <div id="page-sub" class="top-sub">Crown Jewel risk posture, engineering velocity, bottleneck split &amp; waiver debt &middot; {esc(latest_ts)}</div>
      </div>
      <div class="top-actions">
        <button class="btn btn-primary" type="button" onclick="openJobModal()">+ Trigger Job</button>
      </div>
    </header>

    <div class="content">
      <!-- ==================== VIEW 1: C-LEVEL EXEC VIEW ==================== -->
      <section id="view-exec" class="view-section active">
        <div id="ciso-kpis" class="kpi-grid"></div>

        <!-- Row 2: Above Toxic Combinations (Bottlenecks + Waiver Debt) -->
        <div class="two-col">
          <div class="panel" style="margin-bottom:0;">
            <div class="panel-head">
              <div>
                <h2 class="panel-title">PR Review Bottlenecks &amp; Automation Velocity</h2>
                <div class="panel-sub">Verified PR speed (MTTVP) vs. engineering review wait (MTTM) by team</div>
              </div>
              <span class="panel-meta">VELOCITY</span>
            </div>
            <div id="ciso-velocity-box" style="padding:15px 18px;"></div>
          </div>

          <div class="panel" style="margin-bottom:0;">
            <div class="panel-head">
              <div>
                <h2 class="panel-title">Risk-Acceptance Debt Ledger</h2>
                <div class="panel-sub">Active time-bound waivers requiring executive visibility</div>
              </div>
              <span id="ciso-debt-count" class="panel-meta">0 ACTIVE</span>
            </div>
            <div class="tbl-wrap">
              <table>
                <thead><tr><th>CVE / Rule</th><th>Asset</th><th>Approver</th><th>Expires</th></tr></thead>
                <tbody id="ciso-debt-tbody"><tr><td colspan="4" class="empty-row">Loading ledger...</td></tr></tbody>
              </table>
            </div>
          </div>
        </div>

        <!-- Row 3: Toxic Combinations Spotlight -->
        <div class="panel">
          <div class="panel-head">
            <div>
              <h2 class="panel-title">Toxic Combinations Spotlight</h2>
              <div class="panel-sub">Crown Jewel + exposure + exploitability + verified patch readiness</div>
            </div>
            <span id="ciso-tox-count" class="panel-meta">0 ACTIVE</span>
          </div>
          <div class="tbl-wrap">
            <table>
              <thead>
                <tr><th>Business Asset</th><th>Sev</th><th>Blast Risk</th><th>Score</th><th>Risk Factors</th><th>Owner</th><th style="text-align:right;">Inspect</th></tr>
              </thead>
              <tbody id="ciso-tox-tbody"><tr><td colspan="7" class="empty-row">Loading executive intelligence...</td></tr></tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- ==================== VIEW 2: DEDICATED WAR ROOM ==================== -->
      <section id="view-warroom" class="view-section">
        <div class="panel" style="padding:16px 18px;">
          <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
            <input id="zd-input" class="search-input" placeholder="Search any CVE ID (e.g. CVE-2024, CVE-2023), package (urllib3, xstream), app, API, or rule..." onkeydown="if(event.key==='Enter')runWarRoomSearch()" />
            <button class="btn btn-primary" type="button" onclick="runWarRoomSearch()">Search Fleet</button>
            <button class="btn" type="button" onclick="resetWarRoom()">Reset</button>
            <button id="zd-launch-btn" class="btn" type="button" style="display:none;border-color:var(--rose-border);color:var(--rose);" onclick="launchWarRoomCampaign()">Launch Canary Campaign</button>
          </div>
          <div class="chip-row">
            <span style="font-size:11.5px;color:var(--muted);font-weight:600;">Quick Queries:</span>
            <button class="q-chip" type="button" data-q="*" onclick="quickWarQuery('*', this)">All Tracked PRs</button>
            <button class="q-chip" type="button" data-q="CVE-2024" onclick="quickWarQuery('CVE-2024', this)">CVE-2024</button>
            <button class="q-chip" type="button" data-q="CVE-2023" onclick="quickWarQuery('CVE-2023', this)">CVE-2023</button>
            <button class="q-chip" type="button" data-q="urllib3" onclick="quickWarQuery('urllib3', this)">urllib3</button>
            <button class="q-chip" type="button" data-q="xstream" onclick="quickWarQuery('xstream', this)">xstream</button>
            <button class="q-chip" type="button" data-q="aws" onclick="quickWarQuery('aws', this)">Cloud / AWS</button>
            <span id="zd-status" style="font-size:12px;color:var(--muted);margin-left:auto;font-weight:500;"></span>
          </div>
        </div>

        <div class="kpi-grid">
          <div class="kpi-card"><div class="kpi-lbl">Matched Crown Jewels</div><div class="kpi-val" id="wr-k-cj">0</div><div class="kpi-sub">Tier-0 &amp; Tier-1 priority assets</div></div>
          <div class="kpi-card"><div class="kpi-lbl">Internet-Facing</div><div class="kpi-val" id="wr-k-inet">0</div><div class="kpi-sub">Public Ingress / LoadBalancer exposed</div></div>
          <div class="kpi-card"><div class="kpi-lbl">Verified Fixes</div><div class="kpi-val" id="wr-k-ready" style="color:var(--emerald);">0</div><div class="kpi-sub">Sandbox build &amp; tests verified</div></div>
          <div class="kpi-card"><div class="kpi-lbl">Repos Impacted</div><div class="kpi-val" id="wr-k-repos">0</div><div class="kpi-sub">Eligible for Canary Fleet Campaign</div></div>
        </div>

        <div class="panel">
          <div class="panel-head">
            <div><h2 class="panel-title">Affected Applications, CVEs &amp; Packages</h2><div class="panel-sub">Sorted Crown Jewels &amp; internet-facing assets first</div></div>
            <span id="wr-count" class="panel-meta">READY</span>
          </div>
          <div class="tbl-wrap">
            <table>
              <thead><tr><th>Application / Asset</th><th>Tier &amp; Exposure</th><th>Matched CVEs / FixUnit</th><th>Patch Status</th><th>Owner</th><th style="text-align:right;">Inspect</th></tr></thead>
              <tbody id="wr-tbody"><tr><td colspan="6" class="empty-row">Click any Quick Query chip (e.g., <strong>CVE-2024</strong> or <strong>All Tracked PRs</strong>) or search any CVE/package above.</td></tr></tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- ==================== VIEW 3: CROWN JEWELS ==================== -->
      <section id="view-jewels" class="view-section">
        <div class="panel">
          <div class="panel-head">
            <div>
              <h2 class="panel-title">Registered Crown Jewels &amp; Business-Critical Assets</h2>
              <div class="panel-sub">Tier-0 and Tier-1 assets enforce mandatory Auto-Draft PR guardrails and tighter SLAs</div>
            </div>
            <div style="display:flex;gap:8px;align-items:center;">
              <span id="cj-total-badge" class="panel-meta">0 TAGGED</span>
              <button class="btn btn-primary" type="button" onclick="openCrownJewelForm(null)">+ Tag Asset</button>
            </div>
          </div>
          <div id="cj-slide" class="slide-panel">
            <div id="cj-form-title" style="font-size:12.5px;font-weight:700;color:var(--ink);margin-bottom:10px;">Add Business-Critical Asset</div>
            <div class="form-grid">
              <div><label class="field-lbl">Asset Key (Repo URL / API / Cloud)</label><input id="cj-key" class="field-in" placeholder="https://github.com/org/payments-api" /></div>
              <div><label class="field-lbl">Display Name</label><input id="cj-name" class="field-in" placeholder="Payments Checkout API" /></div>
              <div>
                <label class="field-lbl">Business Tier</label>
                <select id="cj-tier" class="field-in">
                  <option value="tier_0">Tier-0 Crown Jewel</option>
                  <option value="tier_1">Tier-1 Mission Critical</option>
                  <option value="tier_2">Tier-2 Internal</option>
                  <option value="tier_3">Tier-3 Dev / Sandbox</option>
                </select>
              </div>
              <div><label class="field-lbl">Attributes (comma-separated)</label><input id="cj-attrs" class="field-in" placeholder="internet-facing, pci-dss, pii" /></div>
              <div><label class="field-lbl">Owner / Team</label><input id="cj-owner" class="field-in" placeholder="platform-sec@company.com" /></div>
              <div style="display:flex;gap:6px;align-items:center;">
                <button class="btn btn-accent" type="button" onclick="saveCrownJewel()">Save Asset</button>
                <button class="btn" type="button" onclick="closeCrownJewelForm()">Cancel</button>
                <span id="cj-toast" style="font-size:12px;font-weight:600;"></span>
              </div>
            </div>
          </div>
          <div class="tbl-wrap">
            <table>
              <thead><tr><th>Asset</th><th>Business Tier</th><th>Critical Attributes</th><th>Owner</th><th>Open Crit/High</th><th>Posture</th><th style="text-align:right;">Actions</th></tr></thead>
              <tbody id="cj-tbody"><tr><td colspan="7" class="empty-row">Loading Crown Jewels...</td></tr></tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- ==================== VIEW 4: PLATFORM OVERVIEW ==================== -->
      <section id="view-overview" class="view-section">
        <div class="kpi-grid">
          <div class="kpi-card">
            <div class="kpi-lbl">Blast Radius Guard</div>
            <div class="kpi-val" style="color:var(--emerald);">{inspected_pct}% <span class="pill pill-emerald">Healthy</span></div>
            <div class="kpi-sub">{inspected_prs}/{total_prs} PRs inspected &middot; {peer_conflicts_total} peer conflict(s)</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-lbl">Auto-Draft Safety Gate</div>
            <div class="kpi-val">{int(metrics.get('draft_prs', 0))} <span class="unit">draft PRs</span></div>
            <div class="kpi-sub">Medium / High / Critical risk never auto-merged</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-lbl">PR Closure &amp; Approval</div>
            <div class="kpi-val">{merged_cnt}/{total_prs} <span class="unit">merged ({closure_pct}%)</span></div>
            <div class="kpi-sub">{merge_approval_pct}% closed approval &middot; {int(metrics.get('vex_suppressed_total', 0))} OpenVEX</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-lbl">Pipeline Jobs &amp; SLA</div>
            <div class="kpi-val" style="color:{'var(--rose)' if sla_breached_count else 'var(--emerald)'};">{sla_comp_pct:.1f}% <span class="unit">SLA</span></div>
            <div class="kpi-sub">{int(metrics.get('jobs_total', 0))} job(s) &middot; cap {int(max_open_prs_per_repo)} open PRs/repo</div>
          </div>
        </div>

        <div class="panel">
          <div class="panel-head">
            <div><h2 class="panel-title">8-Domain Remediation Coverage</h2><div class="panel-sub">Click any domain to filter tracked Pull Requests</div></div>
            <span class="panel-meta">8 DOMAINS ACTIVE</span>
          </div>
          <div class="tbl-wrap">
            <table>
              <thead><tr><th>Security Domain</th><th>Supported Scanners</th><th>Tracked PRs</th><th>High/Crit</th><th>Status</th><th style="text-align:right;">Explore</th></tr></thead>
              <tbody>{domain_table_rows}</tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- ==================== VIEW 5: ISOMETRIC DEPENDENCY & BLAST-RADIUS GRAPH ==================== -->
      <section id="view-graph" class="view-section">
        <div class="panel">
          <div class="graph-toolbar">
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
              <div class="seg-group">
                <button id="mode-fleet-btn" class="seg-btn active" type="button" onclick="setGraphMode('fleet')">Fleet Flow (Expand / Collapse)</button>
                <button id="mode-pr-btn" class="seg-btn" type="button" onclick="setGraphMode('pr')">Focused Draft PR Flow</button>
              </div>
              <select id="pr-picker" class="pr-select" style="display:none;" onchange="selectPRGraph(this.value)"></select>
              <button id="collapse-all-btn" class="btn" type="button" style="padding:5px 10px;font-size:12px;" onclick="collapseAllFleet()">Collapse All</button>
            </div>
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
              <button class="btn" type="button" style="padding:5px 10px;font-size:12px;" onclick="openSelectedPRDrawer()">Full Impact Drawer &rarr;</button>
              <div class="seg-group">
                <button id="theme-light-btn" class="seg-btn active" type="button" onclick="setGraphTheme('light')">Light Isometric</button>
                <button id="theme-dark-btn" class="seg-btn" type="button" onclick="setGraphTheme('dark')">Dark Factory</button>
              </div>
            </div>
          </div>

          <div class="graph-shell">
            <div id="graph-stage" class="graph-stage">
              <svg id="iso-svg" viewBox="0 0 800 475" preserveAspectRatio="xMidYMid meet"></svg>
            </div>

            <div class="inspector">
              <div class="insp-tabs">
                <button class="insp-tab active" type="button" data-it="diff" onclick="switchInspTab('diff')">Draft PR Diff</button>
                <button class="insp-tab" type="button" data-it="impact" onclick="switchInspTab('impact')">Impact &amp; Co-Fixes</button>
                <button class="insp-tab" type="button" data-it="mermaid" onclick="switchInspTab('mermaid')">Mermaid Evidence</button>
              </div>
              <div class="insp-body">
                <div id="it-diff">
                  <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:8px;margin-bottom:8px;">
                    <div style="min-width:0;">
                      <div id="g-pr-title" style="font-weight:600;font-size:13px;color:var(--ink);">Select an asset or Draft PR</div>
                      <div id="g-pr-sub" style="font-size:11.5px;color:var(--muted);word-break:break-all;"></div>
                    </div>
                    <span id="g-pr-badge" class="pill pill-amber">AUTO-DRAFT PR</span>
                  </div>
                  <div class="diff-card" style="margin-bottom:10px;">
                    <div class="diff-hdr">
                      <span id="g-file-name" class="mono">Proposed Patch Diff</span>
                      <span style="color:#7ee787;">Verified Diff</span>
                    </div>
                    <pre id="g-diff-pre" class="diff-lines"></pre>
                  </div>
                  <div class="insp-box">
                    <div class="insp-kicker">Draft PR Rationale &amp; Next Action</div>
                    <div id="g-why-txt" style="font-size:12px;color:var(--ink-2);">Click any asset cube to expand or switch to Focused Draft PR Flow to inspect exact code diffs and dependency co-fixes.</div>
                  </div>
                </div>

                <div id="it-impact" style="display:none;">
                  <div class="insp-kicker">Breaking Conflicts &amp; Runtime Risks</div>
                  <div id="g-conflicts-list" style="margin-bottom:10px;"></div>
                  <div class="insp-kicker">Suggested Co-Fixes &amp; Review Checklist</div>
                  <div id="g-cofix-list"></div>
                </div>

                <div id="it-mermaid" style="display:none;">
                  <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
                    <span class="insp-kicker" style="margin:0;">PR-Ready Mermaid Source</span>
                    <button id="copy-mmd-btn" class="btn-ghost" type="button" onclick="copyMermaid()">Copy Mermaid</button>
                  </div>
                  <pre id="insp-mermaid" class="mermaid-box"></pre>
                </div>
              </div>
            </div>
          </div>

          <div class="legend-bar">
            <strong style="font-size:11px;text-transform:uppercase;letter-spacing:0.06em;color:var(--muted);">Legend:</strong>
            <span class="leg-item"><span class="leg-cube"></span>Asset / Service Node (3D Isometric)</span>
            <span class="leg-item"><span class="leg-dot" style="background:#f97316;"></span>Review Gate / Breaking Conflict</span>
            <span class="leg-item"><span class="leg-dot" style="background:#10b981;"></span>Sandbox Verified / Co-Fix Ready</span>
            <span class="leg-item"><span class="leg-dot" style="background:#d97706;"></span>Crown Jewel (Tier-0 / Tier-1)</span>
            <span class="leg-item"><span class="leg-dash"></span>Conflict Feedback / Breaking Path</span>
          </div>
        </div>
      </section>

      <!-- ==================== VIEW 6: PULL REQUESTS ==================== -->
      <section id="view-prs" class="view-section">
        <div class="panel">
          <div class="panel-head">
            <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
              <input id="pr-search" class="field-in" style="width:240px;" placeholder="Search CVE, package, FixUnit, repo..." oninput="filterPRs()" />
              <select id="f-domain" class="field-in" style="width:165px;" onchange="handleDomainSelectChange(this.value)">
                <option value="">All Domains</option>
                <option value="package">Packages (SCA)</option>
                <option value="container">Containers</option>
                <option value="code">Code (SAST)</option>
                <option value="iac">Infra-as-Code</option>
                <option value="cloud">Cloud Posture</option>
                <option value="api">API Security</option>
                <option value="cicd">CI/CD Supply Chain</option>
                <option value="secrets">Secrets</option>
              </select>
              <select id="f-risk" class="field-in" style="width:145px;" onchange="filterPRs()">
                <option value="">All Blast Risks</option>
                <option value="critical">CRITICAL</option>
                <option value="high">HIGH</option>
                <option value="medium">MEDIUM</option>
                <option value="low">LOW</option>
              </select>
              <button class="btn" type="button" onclick="clearPRFilters()">Reset</button>
            </div>
            <span id="pr-count-badge" class="panel-meta">Showing {total_prs} of {total_prs}</span>
          </div>
          <div class="tbl-wrap">
            <table>
              <thead>
                <tr><th>Remediation &amp; FixUnit</th><th>Domain</th><th>Blast Risk</th><th>Sev</th><th>Outcome</th><th>PR / Mode</th><th style="text-align:right;">Actions</th></tr>
              </thead>
              <tbody id="pr-tbody">
                {pr_rows_html}
                <tr id="pr-empty-filter" style="display:none;"><td colspan="7" class="empty-row">No Pull Requests match your current filters. <button class="btn-ghost" type="button" onclick="clearPRFilters()">Clear Filters</button></td></tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- ==================== VIEW 7: FLEET CAMPAIGNS ==================== -->
      <section id="view-campaigns" class="view-section">
        <div class="panel">
          <div class="panel-head">
            <div>
              <h2 class="panel-title">Fleet Campaign Orchestration</h2>
              <div class="panel-sub">Create canary-first campaigns, switch Shadow Preview vs Draft/Live PR mode, advance waves, run worker jobs, or abort/delete campaigns</div>
            </div>
            <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
              {worker_badge_html}
              <button class="btn" type="button" onclick="runWorkerOnce('camp-toast')">Run Queued Jobs ({queued_jobs_count})</button>
              <button class="btn" type="button" onclick="syncAllCampaigns()">Sync All</button>
              <button class="btn btn-primary" type="button" onclick="toggleNewCampaignForm()">+ New Campaign</button>
            </div>
          </div>
          <div id="camp-slide" class="slide-panel">
            <div style="font-size:12.5px;font-weight:700;color:var(--ink);margin-bottom:10px;">Create Fleet Remediation Campaign</div>
            <div class="form-grid">
              <div><label class="field-lbl">Campaign Name</label><input id="nc-name" class="field-in" placeholder="Q4 Critical CVE Burn-Down" /></div>
              <div>
                <label class="field-lbl">Execution Mode</label>
                <select id="nc-mode" class="field-in">
                  <option value="shadow" selected>Shadow Preview (Audit-Only, 0 PRs)</option>
                  <option value="draft_pr">Draft PR (Human Review Required)</option>
                  <option value="live_pr">Live Auto-PR (Verified Patches)</option>
                </select>
              </div>
              <div><label class="field-lbl">Target CVEs / Packages (comma-separated, optional)</label><input id="nc-cves" class="field-in" placeholder="CVE-2024-35195, urllib3" /></div>
              <div><label class="field-lbl">Wave 0 Canary Count</label><input id="nc-canary" class="field-in" type="number" min="0" value="1" /></div>
              <div><label class="field-lbl">Wave Size (Repos / Wave)</label><input id="nc-wave" class="field-in" type="number" min="1" value="5" /></div>
              <div><label class="field-lbl">Description (optional)</label><input id="nc-desc" class="field-in" placeholder="Canary-gated remediation campaign" /></div>
            </div>
            <div style="margin-top:10px;">
              <label class="field-lbl">Target Repositories (one URL per line)</label>
              <textarea id="nc-repos" class="field-in mono" rows="3" placeholder="https://github.com/org/repo-1">{esc(tracked_repos_default)}</textarea>
            </div>
            <div style="display:flex;gap:8px;align-items:center;margin-top:12px;">
              <button class="btn btn-accent" type="button" onclick="createCampaignFromUI()">Create Campaign</button>
              <button class="btn" type="button" onclick="toggleNewCampaignForm(false)">Cancel</button>
              <span id="nc-toast" style="font-size:12px;font-weight:600;"></span>
            </div>
          </div>
          <div id="camp-toast" style="display:none;padding:10px 18px;font-size:12.5px;font-weight:600;border-top:1px solid var(--border);background:var(--surface-subtle);"></div>
        </div>
        {campaign_cards_html}
      </section>

      <!-- ==================== VIEW 8: SLA & WAIVERS ==================== -->
      <section id="view-sla" class="view-section">
        <div id="sla-toast" style="font-size:12.5px;font-weight:600;color:var(--accent);margin-bottom:10px;"></div>
        {sla_waivers_html}
      </section>

      <!-- ==================== VIEW 9: JOBS & PIPELINES ==================== -->
      <section id="view-jobs" class="view-section">
        <div class="panel">
          <div class="panel-head">
            <div><h2 class="panel-title">Remediation Pipeline Jobs</h2><div class="panel-sub">Queued via webhooks, Fleet Campaigns, CI workflows, or ad-hoc triggers (Shadow Preview / Draft PR / Live PR)</div></div>
            <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
              {worker_badge_html}
              <span class="panel-meta">{len(jobs)} TOTAL</span>
              <button class="btn" type="button" onclick="runWorkerOnce('jobs-toast')">Run Queued Jobs ({queued_jobs_count})</button>
              <button class="btn btn-primary" type="button" onclick="openJobModal()">+ Queue Job</button>
            </div>
          </div>
          <div id="jobs-toast" style="display:none;padding:10px 18px;font-size:12.5px;font-weight:600;border-bottom:1px solid var(--border);background:var(--surface-subtle);"></div>
          <div class="tbl-wrap">
            <table>
              <thead><tr><th>Job ID</th><th>Repository</th><th>Mode</th><th>Trigger</th><th>Status</th><th>Findings / PRs</th><th>Created</th><th style="text-align:right;">Action</th></tr></thead>
              <tbody>{job_rows_html}</tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- ==================== VIEW 10: REPORTS CENTER & CUSTOM BUILDER ==================== -->
      <section id="view-reports" class="view-section">
        <div class="panel">
          <div class="panel-head">
            <div>
              <h2 class="panel-title">Ready-to-Export Report Presets</h2>
              <div class="panel-sub">Board-ready Executive Briefs (1:1 match with C-Level Exec View), remediation ledgers, compliance audit packs &amp; fleet reports</div>
            </div>
            <span class="panel-meta">HTML / PDF &middot; MD &middot; CSV &middot; JSON</span>
          </div>
          <div style="padding:16px 18px;display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;">
            <div style="border:1px solid var(--border);border-radius:10px;padding:14px 16px;background:var(--surface-subtle);">
              <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
                <strong style="font-size:13.8px;color:var(--ink);">C-Level Executive Board Brief</strong>
                <span class="pill pill-indigo">1:1 EXEC VIEW</span>
              </div>
              <div style="font-size:12px;color:var(--muted);margin:5px 0 11px;">Matches the live C-Level Exec View: KPIs, PR Review Bottlenecks, Risk-Acceptance Debt Ledger &amp; Toxic Combinations Spotlight.</div>
              <div style="display:flex;gap:6px;flex-wrap:wrap;">
                <button class="btn btn-primary" type="button" onclick="runPresetReport('executive','html','tab')">Board Brief (PDF) &#8599;</button>
                <button class="btn" type="button" onclick="runPresetReport('executive','markdown','download')">Export Markdown</button>
                <button class="btn-ghost" type="button" onclick="runPresetReport('executive','html','preview')">Preview</button>
              </div>
            </div>

            <div style="border:1px solid var(--border);border-radius:10px;padding:14px 16px;background:var(--surface-subtle);">
              <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
                <strong style="font-size:13.8px;color:var(--ink);">Vulnerability &amp; PR Remediation Ledger</strong>
                <span class="pill pill-emerald">APPSEC / ENG</span>
              </div>
              <div style="font-size:12px;color:var(--muted);margin:5px 0 11px;">All verified PRs, matched CVEs, security domains, blast-radius risk levels &amp; peer dependency conflicts.</div>
              <div style="display:flex;gap:6px;flex-wrap:wrap;">
                <button class="btn btn-primary" type="button" onclick="runPresetReport('remediation','html','tab')">Open PDF View &#8599;</button>
                <button class="btn" type="button" onclick="runPresetReport('remediation','csv','download')">Download CSV</button>
                <button class="btn-ghost" type="button" onclick="runPresetReport('remediation','html','preview')">Preview</button>
              </div>
            </div>

            <div style="border:1px solid var(--border);border-radius:10px;padding:14px 16px;background:var(--surface-subtle);">
              <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
                <strong style="font-size:13.8px;color:var(--ink);">Compliance, SLA &amp; Audit Evidence</strong>
                <span class="pill pill-amber">GRC / SOC2</span>
              </div>
              <div style="font-size:12px;color:var(--muted);margin:5px 0 11px;">SLA compliance %, expiring waivers with business justifications, connector health &amp; immutable RBAC audit log.</div>
              <div style="display:flex;gap:6px;flex-wrap:wrap;">
                <button class="btn btn-primary" type="button" onclick="runPresetReport('compliance','html','tab')">Open PDF View &#8599;</button>
                <button class="btn" type="button" onclick="runPresetReport('compliance','markdown','download')">Download MD</button>
                <button class="btn-ghost" type="button" onclick="runPresetReport('compliance','html','preview')">Preview</button>
              </div>
            </div>

            <div style="border:1px solid var(--border);border-radius:10px;padding:14px 16px;background:var(--surface-subtle);">
              <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
                <strong style="font-size:13.8px;color:var(--ink);">Fleet Campaigns &amp; Blast-Radius Report</strong>
                <span class="pill pill-neutral">SECOPS / SRE</span>
              </div>
              <div style="font-size:12px;color:var(--muted);margin:5px 0 11px;">Canary wave status, Shadow vs. Draft/Live execution modes, org burn-down &amp; flagged dependency conflicts.</div>
              <div style="display:flex;gap:6px;flex-wrap:wrap;">
                <button class="btn btn-primary" type="button" onclick="runPresetReport('fleet','html','tab')">Open PDF View &#8599;</button>
                <button class="btn" type="button" onclick="runPresetReport('fleet','json','download')">Download JSON</button>
                <button class="btn-ghost" type="button" onclick="runPresetReport('fleet','html','preview')">Preview</button>
              </div>
            </div>
          </div>
        </div>

        <div class="panel">
          <div class="panel-head">
            <div>
              <h2 class="panel-title">Custom Report Builder</h2>
              <div class="panel-sub">Select exact sections, scope filters (domain, severity, asset tier, CVE/repo) &amp; output format for any stakeholder</div>
            </div>
            <div style="display:flex;gap:6px;flex-wrap:wrap;">
              <button class="q-chip" type="button" onclick="selectReportSections(['executive_kpis','bottlenecks','risk_acceptance','toxic_combinations'])">Exec Only</button>
              <button class="q-chip" type="button" onclick="selectReportSections(['executive_kpis','risk_acceptance','connectors_audit'])">Audit / GRC</button>
              <button class="q-chip" type="button" onclick="selectReportSections(['executive_kpis','bottlenecks','risk_acceptance','toxic_combinations','remediation_ledger','campaigns','dependency_risks','connectors_audit'])">Select All</button>
            </div>
          </div>
          <div style="padding:16px 18px;">
            <div class="form-grid" style="margin-bottom:14px;">
              <div><label class="field-lbl">Custom Report Title</label><input id="rp-title" class="field-in" value="OpenRemedy Custom Security &amp; Remediation Report" /></div>
              <div><label class="field-lbl">Prepared For / Audience</label><input id="rp-audience" class="field-in" value="CISO &amp; Engineering Leadership" /></div>
              <div>
                <label class="field-lbl">Output Format</label>
                <select id="rp-format" class="field-in">
                  <option value="html" selected>Printable HTML / PDF</option>
                  <option value="markdown">Markdown (.md)</option>
                  <option value="csv">CSV Remediation Ledger (.csv)</option>
                  <option value="json">Structured JSON (.json)</option>
                </select>
              </div>
              <div>
                <label class="field-lbl">Domain Filter</label>
                <select id="rp-domain" class="field-in">
                  <option value="">All Security Domains</option>
                  <option value="package">Packages (SCA)</option>
                  <option value="container">Containers</option>
                  <option value="code">Code (SAST)</option>
                  <option value="iac">Infra-as-Code</option>
                  <option value="cloud">Cloud Posture</option>
                  <option value="api">API Security</option>
                  <option value="cicd">CI/CD Supply Chain</option>
                  <option value="secrets">Secrets</option>
                </select>
              </div>
              <div>
                <label class="field-lbl">Minimum Severity</label>
                <select id="rp-sev" class="field-in">
                  <option value="">All Severities</option>
                  <option value="critical">Critical Only</option>
                  <option value="high">High &amp; Above</option>
                  <option value="medium">Medium &amp; Above</option>
                  <option value="low">Low &amp; Above</option>
                </select>
              </div>
              <div>
                <label class="field-lbl">Business Asset Tier</label>
                <select id="rp-tier" class="field-in">
                  <option value="">All Assets</option>
                  <option value="crown_jewels">Crown Jewels (Tier-0 &amp; Tier-1)</option>
                  <option value="tier_0">Tier-0 Crown Jewels Only</option>
                  <option value="tier_1">Tier-1 Mission Critical Only</option>
                </select>
              </div>
            </div>

            <div style="margin-bottom:14px;">
              <label class="field-lbl">Keyword / CVE / Repository Filter (optional)</label>
              <input id="rp-search" class="field-in" placeholder="e.g. CVE-2024, urllib3, openremedy-demo-app (leave blank for full fleet)" />
            </div>

            <div style="margin-bottom:14px;">
              <label class="field-lbl">Include Sections</label>
              <div style="display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;padding:11px 13px;background:var(--surface-subtle);border:1px solid var(--border);border-radius:8px;font-size:12.2px;">
                <label style="display:flex;gap:6px;align-items:center;cursor:pointer;"><input type="checkbox" class="rp-sec" value="executive_kpis" checked /> Executive KPIs</label>
                <label style="display:flex;gap:6px;align-items:center;cursor:pointer;"><input type="checkbox" class="rp-sec" value="bottlenecks" checked /> PR Bottlenecks</label>
                <label style="display:flex;gap:6px;align-items:center;cursor:pointer;"><input type="checkbox" class="rp-sec" value="risk_acceptance" checked /> Risk-Acceptance Debt</label>
                <label style="display:flex;gap:6px;align-items:center;cursor:pointer;"><input type="checkbox" class="rp-sec" value="toxic_combinations" checked /> Toxic Combinations</label>
                <label style="display:flex;gap:6px;align-items:center;cursor:pointer;"><input type="checkbox" class="rp-sec" value="remediation_ledger" /> PR &amp; CVE Ledger</label>
                <label style="display:flex;gap:6px;align-items:center;cursor:pointer;"><input type="checkbox" class="rp-sec" value="campaigns" /> Fleet Campaigns</label>
                <label style="display:flex;gap:6px;align-items:center;cursor:pointer;"><input type="checkbox" class="rp-sec" value="dependency_risks" /> Dependency Conflicts</label>
                <label style="display:flex;gap:6px;align-items:center;cursor:pointer;"><input type="checkbox" class="rp-sec" value="connectors_audit" /> Connectors &amp; Audit</label>
              </div>
            </div>

            <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
              <button class="btn btn-primary" type="button" onclick="previewCustomReport()">Generate Live Preview</button>
              <button class="btn btn-accent" type="button" onclick="openCustomReportTab()">Open Printable Tab / PDF &#8599;</button>
              <button class="btn" type="button" onclick="downloadCustomReport()">Download Report File</button>
              <span id="rp-status" style="font-size:12px;font-weight:600;color:var(--muted);"></span>
            </div>
          </div>
        </div>

        <div class="panel">
          <div class="panel-head">
            <div>
              <h2 class="panel-title">Live Report Preview</h2>
              <div id="rp-preview-sub" class="panel-sub">Click any Preset Preview or Generate Live Preview above</div>
            </div>
            <button class="btn-ghost" type="button" onclick="printReportPreview()">Print Preview &#8599;</button>
          </div>
          <div id="rp-preview-wrap" style="padding:14px 18px;background:var(--surface-subtle);">
            <iframe id="rp-preview-frame" title="Report Preview" style="width:100%;height:620px;border:1px solid var(--border);border-radius:8px;background:#fff;"></iframe>
            <pre id="rp-preview-text" class="code-block" style="display:none;max-height:560px;overflow:auto;margin:0;"></pre>
          </div>
        </div>
      </section>

      <!-- ==================== VIEW 10: ENTERPRISE CONNECTORS (FULL CRUD) ==================== -->
      <section id="view-connectors" class="view-section">
        <div class="panel">
          <div class="panel-head">
            <div>
              <h2 class="panel-title">Enterprise Connectors &amp; Integrations</h2>
              <div class="panel-sub">Add, inspect, edit, test, and toggle scanners, SCM, SIEM sinks, ITSM/ChatOps, and LLMs directly in the UI</div>
            </div>
            <div style="display:flex;gap:8px;align-items:center;">
              <span id="conn-count-badge" class="panel-meta">0 CONFIGURED</span>
              <button class="btn btn-primary" type="button" onclick="openConnectorForm(null)">+ Add Connector</button>
            </div>
          </div>

          <div id="conn-slide" class="slide-panel">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
              <span id="cn-form-title" style="font-size:12.5px;font-weight:700;color:var(--ink);">Configure Connector</span>
              <label style="font-size:12px;display:inline-flex;align-items:center;gap:6px;cursor:pointer;">
                <input id="cn-enabled" type="checkbox" checked /> Enabled
              </label>
            </div>
            <input id="cn-id" type="hidden" value="" />
            <div class="form-grid">
              <div>
                <label class="field-lbl">Provider</label>
                <select id="cn-provider" class="field-in" onchange="applyConnectorPreset(this.value)">
                  <option value="wiz">Wiz (Scanner / OCSF)</option>
                  <option value="qualys">Qualys VMDR (Scanner)</option>
                  <option value="tenable">Tenable.io / Tenable.sc</option>
                  <option value="traceable">Traceable AI (API Security)</option>
                  <option value="akamai">Akamai API Security</option>
                  <option value="github">GitHub / GitHub Enterprise</option>
                  <option value="gitlab">GitLab / Self-Hosted</option>
                  <option value="splunk_hec">Splunk HEC (Event Sink)</option>
                  <option value="datadog">Datadog Logs (Event Sink)</option>
                  <option value="elastic">Elasticsearch / OpenSearch</option>
                  <option value="servicenow">ServiceNow Table API (ITSM)</option>
                  <option value="jira">Jira Cloud / Server (ITSM)</option>
                  <option value="teams">Microsoft Teams (ChatOps)</option>
                  <option value="slack">Slack Webhook (ChatOps)</option>
                  <option value="pagerduty">PagerDuty Events v2</option>
                  <option value="ollama">Local LLM (Ollama / vLLM)</option>
                </select>
              </div>
              <div><label class="field-lbl">Display Name</label><input id="cn-name" class="field-in" placeholder="Wiz Cloud &amp; AppSec" /></div>
              <div>
                <label class="field-lbl">Category</label>
                <select id="cn-category" class="field-in">
                  <option value="scanner">Scanner Ingestion</option>
                  <option value="scm">SCM / Auto-PR</option>
                  <option value="siem_sink">SIEM / Data Lake Sink</option>
                  <option value="itsm_chatops">ITSM &amp; ChatOps</option>
                  <option value="llm">Local / Private LLM</option>
                </select>
              </div>
              <div><label class="field-lbl">Endpoint / Webhook URL</label><input id="cn-url" class="field-in" placeholder="https://api.example.com/v1" /></div>
              <div><label class="field-lbl">Auth Secret Env Var</label><input id="cn-env" class="field-in" placeholder="WIZ_API_TOKEN" /></div>
              <div><label class="field-lbl">Extra Config (JSON, optional)</label><input id="cn-cfg" class="field-in mono" placeholder='{{"index":"secops"}}' /></div>
            </div>
            <div style="display:flex;gap:8px;align-items:center;margin-top:12px;">
              <button class="btn btn-accent" type="button" onclick="saveConnector()">Save Connector</button>
              <button class="btn" type="button" onclick="closeConnectorForm()">Cancel</button>
              <span id="cn-toast" style="font-size:12px;font-weight:600;"></span>
            </div>
          </div>

          <div style="padding:11px 18px;border-bottom:1px solid var(--border);background:var(--surface-subtle);display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
            <span style="font-size:11.5px;font-weight:600;color:var(--muted);margin-right:4px;">Quick Add:</span>
            <button class="q-chip" type="button" onclick="quickConnector('wiz')">+ Wiz</button>
            <button class="q-chip" type="button" onclick="quickConnector('splunk_hec')">+ Splunk HEC</button>
            <button class="q-chip" type="button" onclick="quickConnector('servicenow')">+ ServiceNow</button>
            <button class="q-chip" type="button" onclick="quickConnector('teams')">+ MS Teams</button>
            <button class="q-chip" type="button" onclick="quickConnector('pagerduty')">+ PagerDuty</button>
            <button class="q-chip" type="button" onclick="quickConnector('ollama')">+ Local Ollama</button>
          </div>

          <div class="tbl-wrap">
            <table>
              <thead><tr><th>Connector</th><th>Category</th><th>Endpoint</th><th>Secret Env</th><th>Status</th><th style="text-align:right;">Actions</th></tr></thead>
              <tbody id="conn-tbody"><tr><td colspan="6" class="empty-row">Loading connectors...</td></tr></tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- ==================== VIEW 11: METRICS & PROMETHEUS ==================== -->
      <section id="view-metrics" class="view-section">
        {metrics_html}
      </section>

      <!-- ==================== VIEW 12: IN-APP OPERATOR DOCUMENTATION ==================== -->
      <section id="view-docs" class="view-section">
        {docs_html}
      </section>

      <!-- ==================== VIEW 13: POLICY, GUARDRAILS & LIVE AUDIT LOG ==================== -->
      <section id="view-guardrails" class="view-section">
        <div class="two-col">
          <div class="panel" style="padding:16px 18px;margin-bottom:0;"><h3 style="margin:0 0 6px;font-size:14px;">1. Auto-Draft High-Impact &amp; Crown Jewel Gate</h3><p style="margin:0;color:var(--muted);font-size:12.8px;">Default <code>auto_draft_min_risk: medium</code> plus mandatory Tier-0/Tier-1 Crown Jewel overrides ensure risky upgrades always open as Draft PRs and never merge blindly.</p></div>
          <div class="panel" style="padding:16px 18px;margin-bottom:0;"><h3 style="margin:0 0 6px;font-size:14px;">2. Offline Dependency &amp; Runtime Impact</h3><p style="margin:0;color:var(--muted);font-size:12.8px;">Detects sibling peer conflicts (<code>requests &lt; 2.31</code> vs <code>urllib3 2.x</code>), code call-sites, shared Docker base images, and Backstage service consumers with zero external network calls.</p></div>
          <div class="panel" style="padding:16px 18px;margin-bottom:0;"><h3 style="margin:0 0 6px;font-size:14px;">3. Anti-Cheat &amp; Secret Redaction</h3><p style="margin:0;color:var(--muted);font-size:12.8px;"><code>PatchPolicyGuard</code> blocks inline scanner suppressions (<code># nosec</code>, <code>nosemgrep</code>), deleted test assertions, and hardcoded credentials before any PR is opened.</p></div>
          <div class="panel" style="padding:16px 18px;margin-bottom:0;"><h3 style="margin:0 0 6px;font-size:14px;">4. OIDC RBAC &amp; Immutable Audit Trail</h3><p style="margin:0;color:var(--muted);font-size:12.8px;">Enforces <code>viewer</code> / <code>operator</code> / <code>admin</code> roles via reverse-proxy SSO headers or Bearer tokens and records every mutation below.</p></div>
        </div>

        <div class="panel">
          <div class="panel-head">
            <div><h2 class="panel-title">Recent Immutable Audit Events</h2><div class="panel-sub">Live feed from <code>GET /api/v1/audit</code></div></div>
            <span id="audit-count-badge" class="panel-meta">LIVE</span>
          </div>
          <div class="tbl-wrap">
            <table>
              <thead><tr><th>Time</th><th>Actor &amp; Role</th><th>Action</th><th>Resource</th><th>Details</th></tr></thead>
              <tbody id="audit-tbody"><tr><td colspan="5" class="empty-row">Loading audit log...</td></tr></tbody>
            </table>
          </div>
        </div>
      </section>
    </div>
  </div>
</div>

<!-- CENTERED MODAL: TRIGGER REMEDIATION JOB -->
<div id="job-modal" class="modal-backdrop" onclick="if(event.target===this)closeJobModal()">
  <div class="modal-card" role="dialog" aria-modal="true" aria-labelledby="jm-title">
    <div class="panel-head">
      <div>
        <h2 id="jm-title" class="panel-title">Enqueue Remediation Job</h2>
        <div class="panel-sub">Ad-hoc Shadow Preview bypasses the open PR cap ({int(max_open_prs_per_repo)} PRs/repo) and opens 0 PRs</div>
      </div>
      <button class="btn-ghost" type="button" onclick="closeJobModal()">Close</button>
    </div>
    <div style="padding:18px 20px;display:flex;flex-direction:column;gap:12px;">
      <div><label class="field-lbl">Repository URL</label><input id="eq-repo" class="field-in" placeholder="https://github.com/org/service-repo" /></div>
      <div>
        <label class="field-lbl">Execution Mode</label>
        <select id="eq-mode" class="field-in">
          <option value="shadow" selected>Shadow Preview (Audit-Only, 0 PRs, bypasses cap)</option>
          <option value="draft_pr">Draft PR (Human Review Required)</option>
          <option value="live_pr">Live Auto-PR (Verified Patches)</option>
        </select>
      </div>
      <div><label class="field-lbl">Trigger Source</label><input id="eq-source" class="field-in" value="ui:manual" /></div>
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-top:4px;">
        <span id="eq-status" style="font-size:12px;font-weight:600;color:var(--accent);"></span>
        <div style="display:flex;gap:8px;">
          <button class="btn" type="button" onclick="closeJobModal()">Cancel</button>
          <button class="btn btn-primary" type="button" onclick="submitJob()">Queue Job</button>
        </div>
      </div>
    </div>
  </div>
</div>

<!-- CENTERED MODAL: CONFIRM WAR ROOM CANARY CAMPAIGN -->
<div id="wr-camp-modal" class="modal-backdrop" onclick="if(event.target===this)closeWarRoomCampaignModal()">
  <div class="modal-card" role="dialog" aria-modal="true" aria-labelledby="wrc-title">
    <div class="panel-head">
      <div>
        <h2 id="wrc-title" class="panel-title">Create Canary Fleet Campaign</h2>
        <div class="panel-sub">Review matched repositories and choose Shadow Preview or PR rollout mode before launching</div>
      </div>
      <button class="btn-ghost" type="button" onclick="closeWarRoomCampaignModal()">Close</button>
    </div>
    <div style="padding:18px 20px;display:flex;flex-direction:column;gap:12px;">
      <div><label class="field-lbl">Campaign Name</label><input id="wrc-name" class="field-in" /></div>
      <div>
        <label class="field-lbl">Execution Mode</label>
        <select id="wrc-mode" class="field-in">
          <option value="shadow" selected>Shadow Preview (Safe Audit First — 0 PRs opened)</option>
          <option value="draft_pr">Draft PR (Opens Draft PRs for human review)</option>
          <option value="live_pr">Live Auto-PR (Opens ready PRs after sandbox pass)</option>
        </select>
      </div>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
        <div><label class="field-lbl">Wave 0 Canary Repos</label><input id="wrc-canary" class="field-in" type="number" min="0" value="1" /></div>
        <div><label class="field-lbl">Wave Size (Repos / Wave)</label><input id="wrc-wave" class="field-in" type="number" min="1" value="5" /></div>
      </div>
      <div>
        <label class="field-lbl">Matched Repositories</label>
        <div id="wrc-repos-preview" style="font-size:12px;color:var(--ink-2);background:var(--surface-subtle);border:1px solid var(--border);border-radius:7px;padding:9px 11px;max-height:110px;overflow-y:auto;"></div>
      </div>
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-top:4px;">
        <span id="wrc-status" style="font-size:12px;font-weight:600;color:var(--accent);"></span>
        <div style="display:flex;gap:8px;">
          <button class="btn" type="button" onclick="closeWarRoomCampaignModal()">Cancel</button>
          <button class="btn btn-primary" type="button" onclick="confirmWarRoomCampaign()">Create Campaign</button>
        </div>
      </div>
    </div>
  </div>
</div>

<!-- FULL SLIDE-OVER BLAST RADIUS IMPACT & PROPOSED PATCH DIFF DRAWER -->
<div id="impact-drawer" class="drawer-backdrop" onclick="if(event.target===this)closeImpact()">
  <div class="drawer" role="dialog" aria-modal="true" aria-labelledby="d-title">
    <div class="drawer-head">
      <div>
        <div id="d-badges" style="margin-bottom:6px;display:flex;gap:6px;flex-wrap:wrap;"></div>
        <div id="d-title" style="font-size:15.5px;font-weight:700;color:var(--ink);"></div>
        <div id="d-sub" style="font-size:12px;color:var(--muted);margin-top:2px;"></div>
      </div>
      <div style="display:flex;gap:6px;flex-shrink:0;">
        <button class="btn" type="button" onclick="openDrawerPRGraph()">View Graph &rarr;</button>
        <a id="d-pr-link" class="btn btn-accent" href="#" target="_blank" rel="noopener noreferrer" style="display:none;">Open PR &#8599;</a>
        <button class="btn btn-primary" type="button" onclick="closeImpact()">Close</button>
      </div>
    </div>
    <div id="d-body" class="drawer-body"></div>
  </div>
</div>

<script id="pr-data" type="application/json">{prs_json}</script>
<script>
  const PRS = JSON.parse(document.getElementById('pr-data').textContent || '[]');
  let CONNECTORS_CACHE = [];
  let JEWELS_CACHE = [];
  let LAST_WR_QUERY = '';
  let LAST_WR_EXPOSURE = null;
  let CURRENT_DRAWER_FIX_ID = '';
  let REPORTS_LOADED = false;

  const VIEW_META = {{
    exec: ['C-Level Exec View', 'Crown Jewel risk posture, engineering velocity, bottleneck split & waiver debt'],
    warroom: ['War Room', 'Search any CVE, package, app, API, cloud rule, or zero-day across your fleet'],
    jewels: ['Crown Jewels', 'Business-critical asset registry with mandatory Tier-0/Tier-1 Auto-Draft guardrails'],
    overview: ['Platform Overview', 'Consolidated 8-domain remediation coverage, blast-radius guard & closed-loop telemetry'],
    graph: ['Dependency & Blast-Radius Graph', 'Factory-style isometric architectural flow with expand/collapse and live Draft PR diff evidence'],
    prs: ['Pull Requests', 'Verified remediation PRs with full Blast Radius Impact Drawer and Focused Isometric Graph'],
    campaigns: ['Fleet Campaigns', 'Canary-first cross-repo waves, automatic failure-rate circuit breakers & CVE burn-down'],
    sla: ['SLA & Waivers', 'Policy-driven remediation deadlines and auditable expiring risk-acceptance waivers'],
    jobs: ['Jobs & Pipelines', 'Asynchronous remediation jobs queued via webhooks, CI pipelines, or manual triggers'],
    reports: ['Reports & Custom Exports', 'Executive Board Briefs (1:1 C-Level match), compliance packs & custom filtered reports'],
    connectors: ['Connectors & Integrations', 'Zero-code UI configuration for Scanners, SCM, SIEM/Data Lake Sinks, ITSM/ChatOps & Local LLMs'],
    metrics: ['Metrics & Prometheus', 'Live control-plane telemetry, Prometheus scrape setup, Grafana PromQL & external SIEM guides'],
    docs: ['Operator Documentation', 'Section-by-section guide to operating OpenRemedy (CLI, UI, War Room, Graph, Connectors)'],
    guardrails: ['Policy & Guardrails', 'Defense-in-depth safety controls and live immutable audit trail'],
  }};

  function escHtml(s) {{
    return String(s == null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
  }}

  function fmtInlineCode(s) {{
    return escHtml(s).replace(/`([^`]+)`/g, '<code>$1</code>');
  }}

  function shortTxt(s, maxLen) {{
    const txt = String(s || '');
    return txt.length > maxLen ? txt.slice(0, maxLen - 1) + '…' : txt;
  }}

  function setActiveNav(key) {{
    document.querySelectorAll('.nav-item[data-nav]').forEach((el) => el.classList.toggle('active', el.dataset.nav === key));
  }}

  function showView(viewName, navOverride, skipHash) {{
    const valid = VIEW_META[viewName] ? viewName : 'exec';
    document.querySelectorAll('.view-section').forEach((s) => s.classList.toggle('active', s.id === 'view-' + valid));
    setActiveNav(navOverride || valid);
    const meta = VIEW_META[valid];
    document.getElementById('page-title').textContent = meta[0];
    document.getElementById('page-sub').textContent = meta[1];
    if (!skipHash && window.location.hash !== '#' + valid) {{
      history.replaceState(null, '', '#' + valid);
    }}
    if (valid === 'exec') loadExecutiveView();
    if (valid === 'jewels') loadCrownJewels();
    if (valid === 'graph') initGraphExplorer();
    if (valid === 'connectors') loadConnectors();
    if (valid === 'reports' && !REPORTS_LOADED) {{ REPORTS_LOADED = true; runPresetReport('executive', 'html', 'preview'); }}
    if (valid === 'guardrails') loadAuditEvents();
  }}

  function reloadKeepingTab() {{
    location.reload();
  }}

  // --- JOB MODAL ---
  function openJobModal() {{
    document.getElementById('eq-status').textContent = '';
    document.getElementById('job-modal').classList.add('open');
  }}
  function closeJobModal() {{ document.getElementById('job-modal').classList.remove('open'); }}

  async function submitJob() {{
    const repo = (document.getElementById('eq-repo').value || '').trim();
    const execution_mode = (document.getElementById('eq-mode').value || 'shadow').trim();
    const source = (document.getElementById('eq-source').value || 'ui:manual').trim();
    const st = document.getElementById('eq-status');
    if (!repo) {{ st.style.color = '#be123c'; st.textContent = 'Repository URL required'; return; }}
    st.style.color = '#2563eb'; st.textContent = 'Queuing (' + execution_mode + ')...';
    const res = await fetch('/api/v1/jobs', {{
      method: 'POST', headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{ repo_url: repo, source, execution_mode }}),
    }});
    const d = await res.json();
    if (res.ok) {{
      st.style.color = '#047857'; st.textContent = 'Queued ' + d.id + ' (' + execution_mode.toUpperCase() + ')';
      history.replaceState(null, '', '#jobs');
      setTimeout(() => reloadKeepingTab(), 600);
    }} else {{
      st.style.color = '#be123c'; st.textContent = d.detail || ('HTTP ' + res.status);
    }}
  }}

  // --- C-LEVEL EXEC VIEW ---
  async function loadExecutiveView() {{
    try {{
      const res = await fetch('/api/v1/executive/summary');
      if (!res.ok) return;
      const data = await res.json();
      const cj = data.crown_jewel_posture || {{}};
      const tox = data.toxic_combinations || {{}};
      const cto = data.cto_velocity || {{}};
      const debt = data.risk_acceptance_ledger || {{}};

      const navCj = document.getElementById('nav-cj-badge');
      if (navCj && cj.total_registered != null) navCj.textContent = String(cj.total_registered);

      const t23 = Number(cj.tier_2_3_count || 0);
      const cjSub = `${{cj.tier_0_count || 0}} Tier-0 &middot; ${{cj.tier_1_count || 0}} Tier-1` + (t23 ? ` &middot; ${{t23}} Tier-2/3 tracked` : '');
      const waitHrs = Number(cto.open_pr_avg_wait_hours || cto.mttm_hours_avg || 0);
      document.getElementById('ciso-kpis').innerHTML = `
        <div class="kpi-card clickable" onclick="showView('jewels')">
          <div class="kpi-lbl">Crown Jewel Posture</div>
          <div class="kpi-val">${{cj.posture_score_pct ?? 100}}% <span class="pill ${{cj.crown_jewels_exposed > 0 ? 'pill-amber' : 'pill-emerald'}}">${{cj.crown_jewels_exposed || 0}} T0/T1 exposed</span></div>
          <div class="kpi-sub">${{cjSub}}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-lbl">Engineering Velocity (ROI)</div>
          <div class="kpi-val">${{cto.estimated_eng_hours_saved || 0}} <span class="unit">hrs saved</span></div>
          <div class="kpi-sub">${{cto.merged_prs_total || 0}}/${{cto.total_prs_tracked || 0}} merged (${{cto.pr_closure_rate_pct || 0}}%) &middot; ${{cto.pr_merge_rate_pct || 0}}% closed approval</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-lbl">Auto-PR vs. Open Review Wait</div>
          <div class="kpi-val">${{cto.mttvp_minutes_avg || 0}}m <span class="unit">vs</span> ${{waitHrs}}h</div>
          <div class="kpi-sub">Sandbox auto-PR speed vs. avg open review age</div>
        </div>
        <div class="kpi-card clickable" onclick="showView('sla')">
          <div class="kpi-lbl">Risk-Acceptance &amp; SLA Debt</div>
          <div class="kpi-val">${{debt.sla_compliance_pct ?? 100}}% <span class="pill ${{debt.sla_breached > 0 ? 'pill-rose' : 'pill-emerald'}}">${{debt.sla_breached > 0 ? debt.sla_breached + ' breached' : 'On SLA'}}</span></div>
          <div class="kpi-sub">${{debt.active_waivers || 0}} active waivers &middot; ${{debt.expiring_within_14d || 0}} expiring &le;14d</div>
        </div>
      `;

      const bnecks = cto.team_bottlenecks || [];
      const maxWait = Math.max(0.5, ...bnecks.map((b) => Number(b.avg_wait_hours || 0)));
      const mttmVal = Number(cto.mttm_hours_avg || 0);
      const waitDisp = mttmVal > 0 ? `${{mttmVal}}h merged (${{waitHrs}}h open)` : `${{waitHrs}}h open`;
      const velocitySummary = `
        <div style="display:flex;flex-direction:column;border-bottom:1px solid var(--border);padding-bottom:10px;margin-bottom:12px;">
          <div style="display:flex;justify-content:space-between;padding:5px 0;font-size:12.5px;border-bottom:1px solid var(--surface-subtle);">
            <span style="color:var(--ink-2);">Automated Patch Generation (MTTVP)</span>
            <span class="mono" style="font-weight:700;color:var(--emerald);">${{cto.mttvp_minutes_avg || 0}}m</span>
          </div>
          <div style="display:flex;justify-content:space-between;padding:5px 0;font-size:12.5px;border-bottom:1px solid var(--surface-subtle);">
            <span style="color:var(--ink-2);">Engineering Review / Merge Wait</span>
            <span class="mono" style="font-weight:700;color:var(--amber);">${{escHtml(waitDisp)}}</span>
          </div>
          <div style="display:flex;justify-content:space-between;padding:5px 0;font-size:12.5px;border-bottom:1px solid var(--surface-subtle);">
            <span style="color:var(--ink-2);">PR Merge Approval Rate</span>
            <span class="mono" style="font-weight:700;color:var(--ink);">${{cto.pr_merge_rate_pct || 0}}% <span style="font-weight:400;color:var(--muted);">(${{cto.pr_reject_revert_rate_pct || 0}}% reject)</span></span>
          </div>
          <div style="display:flex;justify-content:space-between;padding:5px 0;font-size:12.5px;">
            <span style="color:var(--ink-2);">Noisy Findings Eliminated (VEX / Dedup)</span>
            <span class="mono" style="font-weight:700;color:var(--ink);">${{cto.noisy_prs_eliminated || 0}}</span>
          </div>
        </div>
      `;
      const teamBars = bnecks.length
        ? `<div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.05em;color:var(--muted);margin-bottom:8px;">Open PR Review Wait by Team (${{cto.open_prs_waiting_review || 0}} Live PRs${{cto.shadow_previews_count ? ' · ' + cto.shadow_previews_count + ' Shadow Previews excluded' : ''}})</div>`
          + `<div style="display:flex;flex-direction:column;gap:9px;">` + bnecks.slice(0, 5).map((b) => {{
            const pct = Math.max(12, Math.min(100, Math.round((Number(b.avg_wait_hours || 0) / maxWait) * 100)));
            const clr = b.avg_wait_hours > 24 ? '#d97706' : '#2563eb';
            const prWord = Number(b.open_prs) === 1 ? 'open PR' : 'open PRs';
            return `<div>
              <div style="display:flex;justify-content:space-between;gap:8px;font-size:12.3px;margin-bottom:4px;">
                <span class="trunc" style="max-width:70%;font-weight:600;color:var(--ink);" title="${{escHtml(b.owner)}}">${{escHtml(b.owner)}} <span style="font-weight:400;color:var(--muted);">(${{b.open_prs}} ${{prWord}})</span></span>
                <span class="mono nowrap" style="font-weight:600;color:${{clr}};">${{b.avg_wait_hours}}h avg</span>
              </div>
              <div class="meter-track" style="width:100%;height:6px;"><div class="meter-fill" style="width:${{pct}}%;background:${{clr}};"></div></div>
            </div>`;
          }}).join('') + `</div>`
        : '<div style="color:var(--muted);font-size:12.5px;">No live open PRs waiting on engineering review.</div>';
      document.getElementById('ciso-velocity-box').innerHTML = velocitySummary + teamBars;

      document.getElementById('ciso-debt-count').textContent = (debt.active_waivers || 0) + ' ACTIVE';
      const dEntries = debt.entries || [];
      document.getElementById('ciso-debt-tbody').innerHTML = dEntries.length ? dEntries.slice(0, 6).map((w) => `
        <tr>
          <td class="mono nowrap" style="font-weight:600;">${{escHtml(w.cve_or_rule_id)}}</td>
          <td><span class="trunc" style="max-width:165px;" title="${{escHtml(w.repo_url)}}">${{escHtml(String(w.repo_url).split('/').pop())}}</span> ${{w.is_crown_jewel ? "<span class='pill pill-amber'>CJ</span>" : ''}}</td>
          <td class="nowrap">${{escHtml(w.approved_by)}}</td>
          <td class="nowrap"><span class="pill ${{w.expiring_soon || w.expired ? 'pill-rose' : 'pill-neutral'}}">${{w.days_left}}d left</span></td>
        </tr>
      `).join('') : '<tr><td colspan="4" class="empty-row">Zero active risk-acceptance waivers.</td></tr>';

      document.getElementById('ciso-tox-count').textContent = (tox.count || 0) + ' PRIORITY RISKS';
      const toxItems = tox.items || [];
      document.getElementById('ciso-tox-tbody').innerHTML = toxItems.length ? toxItems.slice(0, 12).map((t) => {{
        const barClr = t.toxicity_score >= 85 ? '#e11d48' : '#d97706';
        const shortFactors = (t.factors || []).slice(0, 3).map((f) => {{
          const lbl = f.replace('TIER-0 CROWN JEWEL', 'TIER-0').replace('TIER-1 MISSION CRITICAL', 'TIER-1').replace('INTERNET-FACING', 'INTERNET').replace('VERIFIED FIX READY', 'FIX READY');
          return `<span class="pill ${{f.includes('TIER-0') ? 'pill-amber' : f.includes('INTERNET') || f.includes('KEV') ? 'pill-rose' : f.includes('FIX') ? 'pill-emerald' : 'pill-neutral'}}" style="margin:1px 2px;">${{escHtml(lbl)}}</span>`;
        }}).join('');
        return `<tr>
          <td><div class="cell-primary" title="${{escHtml(t.asset_name)}}">${{escHtml(t.asset_name)}}</div><div class="cell-secondary"><span class="mono">${{escHtml(t.fix_unit_id)}}</span></div></td>
          <td class="nowrap"><span class="pill ${{t.severity === 'critical' ? 'pill-rose' : 'pill-amber'}}">${{escHtml(String(t.severity).toUpperCase())}}</span></td>
          <td class="nowrap"><span class="pill ${{t.risk_level === 'critical' ? 'pill-rose' : t.risk_level === 'high' ? 'pill-amber' : 'pill-emerald'}}">${{escHtml(String(t.risk_level).toUpperCase())}}${{t.draft ? ' · DRAFT' : ''}}</span></td>
          <td><div class="meter-wrap"><div class="meter-track"><div class="meter-fill" style="width:${{t.toxicity_score}}%;background:${{barClr}};"></div></div><span class="mono" style="font-weight:600;">${{t.toxicity_score}}</span></div></td>
          <td>${{shortFactors}}</td>
          <td><span class="trunc" style="max-width:135px;" title="${{escHtml(t.owner)}}">${{escHtml(t.owner)}}</span></td>
          <td class="nowrap" style="text-align:right;">
            <button class="btn-ghost" type="button" onclick="openImpactByFixId('${{escHtml(t.fix_unit_id)}}')">Impact</button>
            <button class="btn-ghost" type="button" onclick="openFocusedPRGraph('${{escHtml(t.fix_unit_id)}}')">Graph &rarr;</button>
          </td>
        </tr>`;
      }}).join('') : '<tr><td colspan="7" class="empty-row">No active Toxic Combinations detected on Crown Jewels.</td></tr>';
    }} catch (err) {{
      console.error(err);
    }}
  }}

  // --- DEDICATED WAR ROOM (REAL CVE SEARCH + ACTIVE CHIPS + RESET) ---
  function quickWarQuery(q, chipEl) {{
    document.querySelectorAll('#view-warroom .q-chip').forEach((c) => c.classList.toggle('active', c === chipEl));
    document.getElementById('zd-input').value = q === '*' ? '' : q;
    runWarRoomSearch(q);
  }}

  function resetWarRoom() {{
    LAST_WR_QUERY = '';
    document.getElementById('zd-input').value = '';
    document.querySelectorAll('#view-warroom .q-chip').forEach((c) => c.classList.remove('active'));
    document.getElementById('zd-status').textContent = '';
    document.getElementById('zd-launch-btn').style.display = 'none';
    document.getElementById('wr-k-cj').textContent = '0';
    document.getElementById('wr-k-inet').textContent = '0';
    document.getElementById('wr-k-ready').textContent = '0';
    document.getElementById('wr-k-repos').textContent = '0';
    document.getElementById('wr-count').textContent = 'READY';
    document.getElementById('wr-tbody').innerHTML = '<tr><td colspan="6" class="empty-row">Click any Quick Query chip (e.g., <strong>CVE-2024</strong> or <strong>All Tracked PRs</strong>) or search any CVE/package above.</td></tr>';
  }}

  async function runWarRoomSearch(overrideQ) {{
    const q = (overrideQ != null ? overrideQ : document.getElementById('zd-input').value || '').trim();
    if (!q) {{ resetWarRoom(); return; }}
    LAST_WR_QUERY = q;
    if (overrideQ == null) {{
      document.querySelectorAll('#view-warroom .q-chip').forEach((c) => c.classList.toggle('active', (c.dataset.q || '').toLowerCase() === q.toLowerCase()));
    }}
    const st = document.getElementById('zd-status');
    const lbtn = document.getElementById('zd-launch-btn');
    st.textContent = 'Scanning fleet...';
    const res = await fetch('/api/v1/executive/zero-day?q=' + encodeURIComponent(q));
    if (!res.ok) {{ st.textContent = 'Query failed'; return; }}
    const d = await res.json();
    LAST_WR_EXPOSURE = d;
    document.getElementById('wr-k-cj').textContent = String(d.crown_jewels_affected || 0);
    document.getElementById('wr-k-inet').textContent = String(d.internet_facing_affected || 0);
    document.getElementById('wr-k-ready').textContent = String(d.verified_prs_ready || 0);
    document.getElementById('wr-k-repos').textContent = String(d.unique_repos_affected || 0);
    document.getElementById('wr-count').textContent = (d.total_matches || 0) + ' MATCHES';
    st.textContent = d.total_matches + ' match(es) across ' + d.unique_repos_affected + ' repo(s)';
    lbtn.style.display = d.suggested_campaign ? 'inline-flex' : 'none';
    const items = d.items || [];
    document.getElementById('wr-tbody').innerHTML = items.length ? items.map((it) => {{
      const cves = (it.matched_cves || []).slice(0, 2).map((c) => `<span class="pill pill-rose" style="margin-right:3px;">${{escHtml(c)}}</span>`).join('');
      const extraCve = (it.matched_cves || []).length > 2 ? `<span class="pill pill-neutral">+${{it.matched_cves.length - 2}}</span>` : '';
      const stPill = it.draft && it.has_conflicts
        ? "<span class='pill pill-rose'>DRAFT · CONFLICT</span>"
        : (it.draft ? "<span class='pill pill-amber'>DRAFT · REVIEW</span>" : "<span class='pill pill-emerald'>READY PR</span>");
      return `<tr>
        <td><div class="cell-primary" title="${{escHtml(it.asset_name)}}">${{escHtml(it.asset_name)}}</div><div class="cell-secondary mono" title="${{escHtml(it.repo_url)}}">${{escHtml(String(it.repo_url).split('/').slice(-2).join('/'))}}</div></td>
        <td class="nowrap"><span class="pill ${{it.is_crown_jewel ? 'pill-amber' : 'pill-neutral'}}">${{escHtml(it.tier_label.replace(' Crown Jewel','').replace(' Mission Critical',''))}}</span> ${{it.internet_facing ? "<span class='pill pill-rose'>INTERNET</span>" : ''}}</td>
        <td><div>${{cves}}${{extraCve}}</div><div style="margin-top:3px;"><span class="mono code-chip">${{escHtml(it.fix_unit_id)}}</span> <span class="pill ${{it.severity === 'critical' ? 'pill-rose' : 'pill-amber'}}">${{escHtml(String(it.severity).toUpperCase())}}</span></div></td>
        <td class="nowrap">${{stPill}}</td>
        <td><span class="trunc" style="max-width:130px;" title="${{escHtml(it.owner)}}">${{escHtml(it.owner)}}</span></td>
        <td class="nowrap" style="text-align:right;">
          <button class="btn-ghost" type="button" onclick="openImpactByFixId('${{escHtml(it.fix_unit_id)}}')">Impact</button>
          <button class="btn-ghost" type="button" onclick="openFocusedPRGraph('${{escHtml(it.fix_unit_id)}}')">Graph &rarr;</button>
        </td>
      </tr>`;
    }}).join('') : '<tr><td colspan="6" class="empty-row">No exposed apps, CVEs, or packages matched "' + escHtml(q) + '".</td></tr>';
  }}

  function launchWarRoomCampaign() {{
    if (!LAST_WR_QUERY || !LAST_WR_EXPOSURE || !LAST_WR_EXPOSURE.suggested_campaign) return;
    const sc = LAST_WR_EXPOSURE.suggested_campaign;
    document.getElementById('wrc-name').value = sc.name || ('War Room Response: ' + LAST_WR_QUERY);
    document.getElementById('wrc-mode').value = 'shadow';
    document.getElementById('wrc-canary').value = String((sc.rollout && sc.rollout.canary_count) != null ? sc.rollout.canary_count : 1);
    document.getElementById('wrc-wave').value = String((sc.rollout && sc.rollout.wave_size) || 5);
    const repos = sc.repos || [];
    document.getElementById('wrc-repos-preview').innerHTML = repos.length
      ? repos.map((r, i) => `<div class="mono" style="margin-bottom:3px;">${{i === 0 ? 'Wave 0 (Canary): ' : 'Wave 1+: '}}${{escHtml(r.repo_url)}}</div>`).join('')
      : 'No repositories matched.';
    document.getElementById('wrc-status').textContent = '';
    document.getElementById('wr-camp-modal').classList.add('open');
  }}

  function closeWarRoomCampaignModal() {{
    document.getElementById('wr-camp-modal').classList.remove('open');
  }}

  async function confirmWarRoomCampaign() {{
    if (!LAST_WR_QUERY) return;
    const st = document.getElementById('wrc-status');
    const name = (document.getElementById('wrc-name').value || '').trim();
    const execution_mode = (document.getElementById('wrc-mode').value || 'shadow').trim();
    const canary_count = Math.max(0, parseInt(document.getElementById('wrc-canary').value || '1', 10) || 0);
    const wave_size = Math.max(1, parseInt(document.getElementById('wrc-wave').value || '5', 10) || 5);
    st.style.color = '#2563eb';
    st.textContent = 'Creating ' + execution_mode.toUpperCase() + ' campaign...';
    const res = await fetch('/api/v1/executive/zero-day/launch-campaign', {{
      method: 'POST', headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{ query: LAST_WR_QUERY, name, execution_mode, canary_count, wave_size }}),
    }});
    const d = await res.json();
    if (res.ok) {{
      st.style.color = '#047857';
      st.textContent = 'Created Campaign ' + d.id + '. Opening Fleet Campaigns...';
      history.replaceState(null, '', '#campaigns');
      setTimeout(() => reloadKeepingTab(), 600);
    }} else {{
      st.style.color = '#be123c';
      st.textContent = 'Error: ' + (d.detail || res.status);
    }}
  }}

  // --- CROWN JEWELS FULL CRUD ---
  function openCrownJewelForm(asset) {{
    document.getElementById('cj-toast').textContent = '';
    if (asset) {{
      document.getElementById('cj-form-title').textContent = 'Edit Asset: ' + asset.name;
      document.getElementById('cj-key').value = asset.asset_key || '';
      document.getElementById('cj-name').value = asset.name || '';
      document.getElementById('cj-tier').value = asset.tier || 'tier_0';
      document.getElementById('cj-attrs').value = (asset.attributes || []).join(', ');
      document.getElementById('cj-owner').value = asset.owner || '';
    }} else {{
      document.getElementById('cj-form-title').textContent = 'Tag Business-Critical Asset';
      document.getElementById('cj-key').value = '';
      document.getElementById('cj-name').value = '';
      document.getElementById('cj-tier').value = 'tier_0';
      document.getElementById('cj-attrs').value = '';
      document.getElementById('cj-owner').value = '';
    }}
    document.getElementById('cj-slide').classList.add('open');
  }}

  function closeCrownJewelForm() {{ document.getElementById('cj-slide').classList.remove('open'); }}

  function editCrownJewelById(id) {{
    const found = JEWELS_CACHE.find((a) => a.id === id);
    if (found) openCrownJewelForm(found);
  }}

  async function loadCrownJewels() {{
    const res = await fetch('/api/v1/executive/summary');
    if (!res.ok) return;
    const data = await res.json();
    const assets = (data.crown_jewel_posture && data.crown_jewel_posture.assets) || [];
    JEWELS_CACHE = assets;
    document.getElementById('cj-total-badge').textContent = assets.length + ' TAGGED';
    document.getElementById('nav-cj-badge').textContent = String(assets.length);
    document.getElementById('cj-tbody').innerHTML = assets.length ? assets.map((a) => `
      <tr>
        <td><div class="cell-primary" title="${{escHtml(a.name)}}">${{escHtml(a.name)}}</div><div class="cell-secondary mono" title="${{escHtml(a.asset_key)}}">${{escHtml(String(a.asset_key).split('/').slice(-2).join('/'))}}</div></td>
        <td class="nowrap"><span class="pill ${{a.tier === 'tier_0' ? 'pill-amber' : a.tier === 'tier_1' ? 'pill-indigo' : 'pill-neutral'}}">${{escHtml(a.tier_label)}}</span></td>
        <td>${{(a.attributes || []).slice(0, 3).map((at) => `<span class="pill pill-neutral" style="margin:1px 2px;">${{escHtml(at)}}</span>`).join('') || '—'}}</td>
        <td><span class="trunc" style="max-width:130px;" title="${{escHtml(a.owner)}}">${{escHtml(a.owner)}}</span></td>
        <td class="mono nowrap">${{a.critical_high_open}} open</td>
        <td class="nowrap"><span class="pill ${{a.status === 'at_risk' ? 'pill-rose' : 'pill-emerald'}}">${{a.status === 'at_risk' ? 'At Risk' : 'Protected'}}</span></td>
        <td class="nowrap" style="text-align:right;">
          <button class="btn-ghost" type="button" onclick="editCrownJewelById('${{escHtml(a.id)}}')">Edit</button>
          <button class="btn-ghost" type="button" onclick="deleteCrownJewel('${{escHtml(a.id)}}')">Remove</button>
        </td>
      </tr>
    `).join('') : '<tr><td colspan="7" class="empty-row">No Crown Jewels tagged yet. Click <strong>+ Tag Asset</strong> above.</td></tr>';
  }}

  async function saveCrownJewel() {{
    const toast = document.getElementById('cj-toast');
    const key = (document.getElementById('cj-key').value || '').trim();
    const name = (document.getElementById('cj-name').value || '').trim() || key;
    const tier = document.getElementById('cj-tier').value;
    const attrs = (document.getElementById('cj-attrs').value || '').split(',').map((s) => s.trim()).filter(Boolean);
    const owner = (document.getElementById('cj-owner').value || '').trim();
    if (!key) {{ toast.style.color = '#be123c'; toast.textContent = 'Asset Key required'; return; }}
    const res = await fetch('/api/v1/crown-jewels', {{
      method: 'POST', headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{ asset_key: key, name, tier, attributes: attrs, owner }}),
    }});
    if (res.ok) {{
      closeCrownJewelForm();
      loadCrownJewels();
    }} else {{
      const d = await res.json(); toast.style.color = '#be123c'; toast.textContent = d.detail || 'Error';
    }}
  }}

  async function deleteCrownJewel(id) {{
    const res = await fetch('/api/v1/crown-jewels/' + encodeURIComponent(id), {{ method: 'DELETE' }});
    if (res.ok) loadCrownJewels();
  }}

  // --- CONNECTORS FULL CRUD (ADD, EDIT, INSPECT, TEST, ENABLE/DISABLE, REMOVE) ---
  const CONN_PRESETS = {{
    wiz: {{ name: 'Wiz Cloud & AppSec (OCSF)', category: 'scanner', url: 'https://api.us1.app.wiz.io/graphql', env: 'WIZ_API_TOKEN' }},
    qualys: {{ name: 'Qualys VMDR', category: 'scanner', url: 'https://qualysapi.qualys.com/api/2.0/fo/', env: 'QUALYS_API_TOKEN' }},
    tenable: {{ name: 'Tenable.io Vulnerability Mgmt', category: 'scanner', url: 'https://cloud.tenable.com', env: 'TENABLE_API_KEYS' }},
    traceable: {{ name: 'Traceable AI (API Security)', category: 'scanner', url: 'https://api.traceable.ai/graphql', env: 'TRACEABLE_API_TOKEN' }},
    akamai: {{ name: 'Akamai API Security', category: 'scanner', url: 'https://api.akamai.com/apisec/v1', env: 'AKAMAI_API_TOKEN' }},
    github: {{ name: 'GitHub / GitHub Enterprise', category: 'scm', url: 'https://api.github.com', env: 'GITHUB_TOKEN' }},
    gitlab: {{ name: 'GitLab Enterprise', category: 'scm', url: 'https://gitlab.com', env: 'GITLAB_TOKEN' }},
    splunk_hec: {{ name: 'Splunk HEC Telemetry Sink', category: 'siem_sink', url: 'https://splunk.internal:8088/services/collector/event', env: 'SPLUNK_HEC_TOKEN' }},
    datadog: {{ name: 'Datadog Logs Sink', category: 'siem_sink', url: 'https://http-intake.logs.datadoghq.com/api/v2/logs', env: 'DD_API_KEY' }},
    elastic: {{ name: 'Elasticsearch / OpenSearch', category: 'siem_sink', url: 'https://es.internal:9200/openremedy/_doc', env: 'ELASTIC_API_KEY' }},
    servicenow: {{ name: 'ServiceNow Table API', category: 'itsm_chatops', url: 'https://corp.service-now.com', env: 'SERVICENOW_API_TOKEN' }},
    jira: {{ name: 'Jira Cloud / Data Center', category: 'itsm_chatops', url: 'https://corp.atlassian.net', env: 'JIRA_API_TOKEN' }},
    teams: {{ name: 'Microsoft Teams Adaptive Cards', category: 'itsm_chatops', url: 'https://outlook.office.com/webhook/REPLACE_WITH_CHANNEL_HOOK', env: 'TEAMS_WEBHOOK_URL' }},
    slack: {{ name: 'Slack Security Alerts', category: 'itsm_chatops', url: 'https://hooks.slack.com/services/T000/B000/REPLACE', env: 'SLACK_WEBHOOK_URL' }},
    pagerduty: {{ name: 'PagerDuty Events v2 (KEV/Crit)', category: 'itsm_chatops', url: 'https://events.pagerduty.com/v2/enqueue', env: 'PAGERDUTY_ROUTING_KEY' }},
    ollama: {{ name: 'Local Ollama / vLLM Endpoint', category: 'llm', url: 'http://127.0.0.1:11434/v1', env: '' }},
  }};

  function applyConnectorPreset(p) {{
    const pr = CONN_PRESETS[p];
    if (!pr) return;
    document.getElementById('cn-name').value = pr.name;
    document.getElementById('cn-category').value = pr.category;
    document.getElementById('cn-url').value = pr.url;
    document.getElementById('cn-env').value = pr.env;
  }}

  function openConnectorForm(connObj) {{
    document.getElementById('cn-toast').textContent = '';
    if (connObj) {{
      document.getElementById('cn-form-title').textContent = 'Edit Connector (' + connObj.id + ')';
      document.getElementById('cn-id').value = connObj.id || '';
      document.getElementById('cn-provider').value = connObj.provider || 'wiz';
      document.getElementById('cn-name').value = connObj.name || '';
      document.getElementById('cn-category').value = connObj.category || 'scanner';
      document.getElementById('cn-url').value = connObj.endpoint_url || '';
      document.getElementById('cn-env').value = connObj.auth_env_var || '';
      document.getElementById('cn-enabled').checked = connObj.enabled !== false;
      const cfg = connObj.config && Object.keys(connObj.config).length ? JSON.stringify(connObj.config) : '';
      document.getElementById('cn-cfg').value = cfg;
    }} else {{
      document.getElementById('cn-form-title').textContent = 'Add Enterprise Connector';
      document.getElementById('cn-id').value = '';
      document.getElementById('cn-provider').value = 'wiz';
      applyConnectorPreset('wiz');
      document.getElementById('cn-enabled').checked = true;
      document.getElementById('cn-cfg').value = '';
    }}
    document.getElementById('conn-slide').classList.add('open');
  }}

  function closeConnectorForm() {{ document.getElementById('conn-slide').classList.remove('open'); }}

  function quickConnector(p) {{
    openConnectorForm(null);
    document.getElementById('cn-provider').value = p;
    applyConnectorPreset(p);
  }}

  function editConnectorById(id) {{
    const c = CONNECTORS_CACHE.find((x) => x.id === id);
    if (c) openConnectorForm(c);
  }}

  async function loadConnectors() {{
    const res = await fetch('/api/v1/connectors');
    if (!res.ok) return;
    const list = await res.json();
    CONNECTORS_CACHE = list;
    document.getElementById('conn-count-badge').textContent = list.length + ' CONFIGURED';
    document.getElementById('nav-conn-badge').textContent = String(list.length);
    document.getElementById('conn-tbody').innerHTML = list.length ? list.map((c) => {{
      const effectiveStatus = !c.enabled ? 'disabled' : (c.status === 'connected' && c.auth_env_var && !c.auth_env_present ? 'needs_attention' : c.status);
      const stCls = effectiveStatus === 'connected' ? 'pill-emerald' : (effectiveStatus === 'needs_attention' ? 'pill-amber' : 'pill-neutral');
      return `<tr>
        <td><div class="cell-primary" style="max-width:190px;" title="${{escHtml(c.name)}}">${{escHtml(c.name)}}</div><div class="cell-secondary mono">${{escHtml(c.provider)}} &middot; ${{escHtml(c.id)}}</div></td>
        <td class="nowrap"><span class="pill pill-neutral">${{escHtml(c.category.toUpperCase())}}</span></td>
        <td><span class="mono trunc" style="max-width:205px;" title="${{escHtml(c.endpoint_url || '')}}">${{escHtml(c.endpoint_url || '—')}}</span></td>
        <td class="nowrap"><span class="mono code-chip">${{escHtml(c.auth_env_var || 'none')}}</span> ${{c.auth_env_present ? "<span class='pill pill-emerald'>SET</span>" : (c.auth_env_var ? "<span class='pill pill-amber'>UNSET</span>" : '')}}</td>
        <td><span class="pill ${{stCls}}">${{escHtml(effectiveStatus.toUpperCase())}}</span>${{c.last_test_message ? `<div class="cell-secondary" style="max-width:170px;" title="${{escHtml(c.last_test_message)}}">${{escHtml(c.last_test_message)}}</div>` : ''}}</td>
        <td class="nowrap" style="text-align:right;">
          <button class="btn-ghost" type="button" onclick="editConnectorById('${{escHtml(c.id)}}')">Edit</button>
          <button class="btn-ghost" type="button" onclick="testConnector('${{escHtml(c.id)}}')">Test</button>
          <button class="btn-ghost" type="button" onclick="deleteConnector('${{escHtml(c.id)}}')">Remove</button>
        </td>
      </tr>`;
    }}).join('') : '<tr><td colspan="6" class="empty-row">No connectors configured yet. Click any <strong>Quick Add</strong> preset or <strong>+ Add Connector</strong> above.</td></tr>';
  }}

  async function saveConnector() {{
    const toast = document.getElementById('cn-toast');
    const rawCfg = (document.getElementById('cn-cfg').value || '').trim();
    let cfgObj = {{}};
    if (rawCfg) {{
      try {{ cfgObj = JSON.parse(rawCfg); }}
      catch (_e) {{ toast.style.color = '#be123c'; toast.textContent = 'Invalid JSON in Extra Config'; return; }}
    }}
    const existingId = (document.getElementById('cn-id').value || '').trim();
    const payload = {{
      id: existingId || null,
      provider: document.getElementById('cn-provider').value,
      name: (document.getElementById('cn-name').value || '').trim(),
      category: document.getElementById('cn-category').value,
      endpoint_url: (document.getElementById('cn-url').value || '').trim(),
      auth_env_var: (document.getElementById('cn-env').value || '').trim(),
      enabled: document.getElementById('cn-enabled').checked,
      config: cfgObj,
    }};
    if (!payload.name) {{ toast.style.color = '#be123c'; toast.textContent = 'Display Name required'; return; }}
    const res = await fetch('/api/v1/connectors', {{
      method: 'POST', headers: {{ 'Content-Type': 'application/json' }}, body: JSON.stringify(payload),
    }});
    if (res.ok) {{
      closeConnectorForm();
      loadConnectors();
    }} else {{
      const d = await res.json(); toast.style.color = '#be123c'; toast.textContent = d.detail || 'Error';
    }}
  }}

  async function testConnector(id) {{
    await fetch('/api/v1/connectors/' + encodeURIComponent(id) + '/test', {{ method: 'POST' }});
    loadConnectors();
  }}

  async function deleteConnector(id) {{
    await fetch('/api/v1/connectors/' + encodeURIComponent(id), {{ method: 'DELETE' }});
    loadConnectors();
  }}

  // --- AUDIT LOG IN POLICY & GUARDRAILS ---
  async function loadAuditEvents() {{
    try {{
      const res = await fetch('/api/v1/audit?limit=25');
      if (!res.ok) return;
      const events = await res.json();
      document.getElementById('audit-count-badge').textContent = events.length + ' RECENT';
      document.getElementById('audit-tbody').innerHTML = events.length ? events.map((ev) => `
        <tr>
          <td class="mono nowrap">${{escHtml(String(ev.created_at || '').slice(0, 19).replace('T', ' '))}}</td>
          <td class="nowrap"><strong>${{escHtml(ev.actor)}}</strong> <span class="pill pill-neutral">${{escHtml(ev.role)}}</span></td>
          <td class="mono nowrap">${{escHtml(ev.action)}}</td>
          <td class="mono nowrap">${{escHtml(ev.resource_type)}}:${{escHtml(ev.resource_id || '-')}}</td>
          <td><span class="mono trunc" style="max-width:260px;" title="${{escHtml(JSON.stringify(ev.details || {{}}))}}">${{escHtml(JSON.stringify(ev.details || {{}}))}}</span></td>
        </tr>
      `).join('') : '<tr><td colspan="5" class="empty-row">No mutations recorded yet. Actions like Tag Asset, Test Connector, or Advance Wave appear here automatically.</td></tr>';
    }} catch (_e) {{}}
  }}

  // --- PULL REQUESTS FILTERING & SIDEBAR SYNC ---
  function showPRsFiltered(domain, risk) {{
    const navKey = domain ? 'dom-' + domain : 'prs';
    showView('prs', navKey);
    document.getElementById('f-domain').value = domain || '';
    document.getElementById('f-risk').value = risk || '';
    filterPRs();
  }}

  function handleDomainSelectChange(domainVal) {{
    setActiveNav(domainVal ? 'dom-' + domainVal : 'prs');
    filterPRs();
  }}

  function clearPRFilters() {{
    document.getElementById('pr-search').value = '';
    document.getElementById('f-domain').value = '';
    document.getElementById('f-risk').value = '';
    setActiveNav('prs');
    filterPRs();
  }}

  function filterPRs() {{
    const dom = document.getElementById('f-domain').value;
    const risk = document.getElementById('f-risk').value;
    const q = (document.getElementById('pr-search').value || '').trim().toLowerCase();
    const rows = document.querySelectorAll('#pr-tbody tr.pr-row');
    let shown = 0;
    rows.forEach((tr) => {{
      const ok = (!dom || tr.dataset.domain === dom) && (!risk || tr.dataset.risk === risk) && (!q || tr.dataset.search.includes(q));
      tr.style.display = ok ? '' : 'none';
      if (ok) shown += 1;
    }});
    document.getElementById('pr-count-badge').textContent = 'Showing ' + shown + ' of ' + rows.length;
    const emptyRow = document.getElementById('pr-empty-filter');
    if (emptyRow) emptyRow.style.display = shown === 0 && rows.length > 0 ? '' : 'none';
  }}

  // --- ISOMETRIC FACTORY-STYLE DEPENDENCY GRAPH (FITS 100% INSIDE 800x475 VIEWBOX — ZERO CLIPPING!) ---
  let GRAPH_MODE = 'fleet';
  let GRAPH_THEME = 'light';
  let EXPANDED_REPO = null;
  let SELECTED_PR_ID = PRS.length ? PRS[0].fix_unit_id : '';
  let CURRENT_MERMAID = '';

  function initGraphExplorer() {{
    const sel = document.getElementById('pr-picker');
    if (sel && sel.options.length === 0) {{
      PRS.forEach((p) => {{
        const opt = document.createElement('option');
        opt.value = p.fix_unit_id;
        opt.textContent = p.fix_unit_id + ' · ' + String(p.risk_level || 'low').toUpperCase() + (p.draft ? ' [DRAFT]' : '');
        sel.appendChild(opt);
      }});
      if (SELECTED_PR_ID) sel.value = SELECTED_PR_ID;
    }}
    renderIsoGraph();
  }}

  function setGraphMode(m) {{
    GRAPH_MODE = m;
    document.getElementById('mode-fleet-btn').classList.toggle('active', m === 'fleet');
    document.getElementById('mode-pr-btn').classList.toggle('active', m === 'pr');
    document.getElementById('pr-picker').style.display = m === 'pr' ? 'inline-block' : 'none';
    document.getElementById('collapse-all-btn').style.display = m === 'fleet' ? 'inline-flex' : 'none';
    renderIsoGraph();
  }}

  function setGraphTheme(t) {{
    GRAPH_THEME = t;
    document.getElementById('theme-light-btn').classList.toggle('active', t === 'light');
    document.getElementById('theme-dark-btn').classList.toggle('active', t === 'dark');
    document.getElementById('graph-stage').classList.toggle('dark-canvas', t === 'dark');
    renderIsoGraph();
  }}

  function openFocusedPRGraph(fixId) {{
    SELECTED_PR_ID = fixId || SELECTED_PR_ID;
    showView('graph');
    const sel = document.getElementById('pr-picker');
    if (sel && SELECTED_PR_ID) sel.value = SELECTED_PR_ID;
    setGraphMode('pr');
  }}

  function selectPRGraph(fixId) {{ SELECTED_PR_ID = fixId; renderIsoGraph(); }}
  function collapseAllFleet() {{ EXPANDED_REPO = null; renderIsoGraph(); }}
  function toggleFleetAsset(repoUrl) {{
    EXPANDED_REPO = (EXPANDED_REPO === repoUrl) ? null : repoUrl;
    const match = PRS.find((p) => p.repo_url === repoUrl);
    if (match) SELECTED_PR_ID = match.fix_unit_id;
    renderIsoGraph();
  }}

  function switchInspTab(tab) {{
    document.querySelectorAll('.insp-tab').forEach((b) => b.classList.toggle('active', b.dataset.it === tab));
    ['diff', 'impact', 'mermaid'].forEach((t) => document.getElementById('it-' + t).style.display = t === tab ? 'block' : 'none');
  }}

  function copyMermaid() {{
    if (navigator.clipboard && CURRENT_MERMAID) navigator.clipboard.writeText(CURRENT_MERMAID);
    const b = document.getElementById('copy-mmd-btn');
    b.textContent = 'Copied ✓';
    setTimeout(() => b.textContent = 'Copy Mermaid', 1400);
  }}

  function openSelectedPRDrawer() {{ if (SELECTED_PR_ID) openImpactByFixId(SELECTED_PR_ID); }}

  function formatDiffHtml(diffText) {{
    if (!diffText || !diffText.trim()) return '<span class="dl">No unified diff stored for this PR.</span>';
    return diffText.split('\\n').map((line) => {{
      let cls = '';
      if (line.startsWith('@@')) cls = 'hunk';
      else if (line.startsWith('+') && !line.startsWith('+++')) cls = line.toLowerCase().includes('co-fix') ? 'cofix' : 'add';
      else if (line.startsWith('-') && !line.startsWith('---')) cls = 'del';
      return `<span class="dl ${{cls}}">${{escHtml(line)}}</span>`;
    }}).join('');
  }}

  async function hydrateGraphInspector(pr) {{
    if (!pr) return;
    const imp = pr.impact || {{}};
    const risk = String(pr.risk_level || imp.risk_level || 'low').toUpperCase();
    document.getElementById('g-pr-title').textContent = pr.fix_unit_id + ' · ' + (imp.change_type || 'Security Remediation');
    document.getElementById('g-pr-sub').textContent = pr.repo_url;
    const badge = document.getElementById('g-pr-badge');
    badge.textContent = pr.draft ? 'AUTO-DRAFT · ' + risk : 'READY · ' + risk;
    badge.className = 'pill ' + (pr.draft ? 'pill-amber' : 'pill-emerald');
    const diffMatch = (pr.patch_diff || '').match(/^\\+\\+\\+\\s+b\\/([^\\s]+)/m);
    document.getElementById('g-file-name').textContent = diffMatch ? diffMatch[1] : 'Proposed Patch Diff';
    document.getElementById('g-diff-pre').innerHTML = formatDiffHtml(pr.patch_diff);
    document.getElementById('g-why-txt').innerHTML = fmtInlineCode(imp.summary || (pr.draft ? 'Auto-drafted by OpenRemedy Blast Radius / Crown Jewel policy.' : 'Verified cleanly in isolated sandbox.'));

    const conflicts = Array.from(new Set([...(imp.peer_conflicts || []), ...(imp.runtime_warnings || [])].map((x) => typeof x === 'string' ? x : JSON.stringify(x))));
    document.getElementById('g-conflicts-list').innerHTML = conflicts.length
      ? conflicts.map((c) => `<div class="conflict-row"><span>&#9888;</span><span>${{fmtInlineCode(c)}}</span></div>`).join('')
      : '<div style="font-size:12px;color:var(--emerald);padding:4px 0;">&#10003; Zero breaking conflicts or runtime warnings detected.</div>';

    const conflictSet = new Set(conflicts.map((c) => c.toLowerCase()));
    const checklist = (imp.review_checklist || []).filter((item) => !conflictSet.has(String(item).toLowerCase()));
    document.getElementById('g-cofix-list').innerHTML = checklist.length
      ? checklist.map((c) => `<div class="cofix-row"><span>&#10003;</span><span>${{fmtInlineCode(c)}}</span></div>`).join('')
      : '<div class="cofix-row"><span>&#10003;</span><span>Standard review &amp; merge after CI passes.</span></div>';

    try {{
      const gRes = await fetch('/api/v1/prs/' + encodeURIComponent(pr.fix_unit_id) + '/graph');
      if (gRes.ok) {{
        const gData = await gRes.json();
        CURRENT_MERMAID = gData.mermaid || '';
        document.getElementById('insp-mermaid').textContent = CURRENT_MERMAID;
      }}
    }} catch (_e) {{}}
  }}

  function isoGrid(isDark) {{
    const stroke = isDark ? '#141a24' : '#e6e9ef';
    let lines = '';
    for (let i = -480; i < 1260; i += 44) {{
      lines += `<line x1="${{i}}" y1="0" x2="${{i + 480}}" y2="480" stroke="${{stroke}}" stroke-width="0.9" />`;
      lines += `<line x1="${{i}}" y1="480" x2="${{i + 480}}" y2="0" stroke="${{stroke}}" stroke-width="0.9" />`;
    }}
    return `<g opacity="${{isDark ? '0.85' : '0.65'}}">${{lines}}</g>`;
  }}

  function isoPillar(cx, cy, h, isDark, strokeAccent) {{
    const topF = isDark ? '#232935' : '#e2e8f0';
    const leftF = isDark ? '#181d26' : '#cbd5e1';
    const rightF = isDark ? '#11151d' : '#f1f5f9';
    const st = strokeAccent || (isDark ? '#4b5563' : '#64748b');
    const w = 20, d = 11;
    return `
      <polygon points="${{cx}},${{cy-h-d}} ${{cx+w}},${{cy-h}} ${{cx}},${{cy-h+d}} ${{cx-w}},${{cy-h}}" fill="${{topF}}" stroke="${{st}}" stroke-width="1.2" />
      <polygon points="${{cx-w}},${{cy-h}} ${{cx}},${{cy-h+d}} ${{cx}},${{cy+d}} ${{cx-w}},${{cy}}" fill="${{leftF}}" stroke="${{st}}" stroke-width="1.2" />
      <polygon points="${{cx+w}},${{cy-h}} ${{cx}},${{cy-h+d}} ${{cx}},${{cy+d}} ${{cx+w}},${{cy}}" fill="${{rightF}}" stroke="${{st}}" stroke-width="1.2" />
    `;
  }}

  function isoTray(cx, cy, isDark, accentColor, countBadge) {{
    const baseF = isDark ? '#131720' : '#f1f5f9';
    const st = isDark ? '#525e70' : '#64748b';
    const w = 22, d = 11;
    let s = `
      <polygon points="${{cx}},${{cy-d}} ${{cx+w}},${{cy}} ${{cx}},${{cy+d}} ${{cx-w}},${{cy}}" fill="${{baseF}}" stroke="${{st}}" stroke-width="1.2" />
      <polygon points="${{cx-w}},${{cy}} ${{cx}},${{cy+d}} ${{cx}},${{cy+d+10}} ${{cx-w}},${{cy+10}}" fill="${{isDark ? '#1a202c' : '#cbd5e1'}}" stroke="${{st}}" stroke-width="1.2" />
      <polygon points="${{cx+w}},${{cy}} ${{cx}},${{cy+d}} ${{cx}},${{cy+d+10}} ${{cx+w}},${{cy+10}}" fill="${{isDark ? '#0f131b' : '#e2e8f0'}}" stroke="${{st}}" stroke-width="1.2" />
      <polygon points="${{cx-10}},${{cy-3}} ${{cx-2}},${{cy+2}} ${{cx-2}},${{cy-13}} ${{cx-10}},${{cy-18}}" fill="${{accentColor}}" opacity="0.92" />
      <polygon points="${{cx+1}},${{cy+2}} ${{cx+9}},${{cy-3}} ${{cx+9}},${{cy-16}} ${{cx+1}},${{cy-11}}" fill="${{accentColor}}" opacity="0.62" />
    `;
    if (countBadge != null) {{
      s += `<circle cx="${{cx + 20}}" cy="${{cy - 16}}" r="8.5" fill="${{accentColor}}" />
            <text x="${{cx + 20}}" y="${{cy - 12.8}}" text-anchor="middle" font-size="9" font-weight="700" fill="#ffffff">${{countBadge}}</text>`;
    }}
    return s;
  }}

  function stageTag(x, y, num, label, isDark) {{
    const bg = isDark ? '#1c2230' : '#e5e7eb';
    const numC = isDark ? '#cbd5e1' : '#111827';
    const lblC = isDark ? '#94a3b8' : '#4b5563';
    return `<rect x="${{x}}" y="${{y}}" width="20" height="16" rx="3" fill="${{bg}}" />
            <text x="${{x + 10}}" y="${{y + 11.5}}" text-anchor="middle" font-size="9" font-weight="700" font-family="ui-monospace,monospace" fill="${{numC}}">${{num}}</text>
            <text x="${{x + 26}}" y="${{y + 11.5}}" font-size="9.5" font-weight="700" letter-spacing="0.06em" font-family="ui-monospace,monospace" fill="${{lblC}}">${{label}}</text>`;
  }}

  function statusPill(cx, cy, text, accent, isDark) {{
    const w = Math.max(76, text.length * 6.1 + 14);
    const bg = isDark ? 'rgba(15,20,30,0.9)' : '#ffffff';
    return `<rect x="${{cx - w/2}}" y="${{cy}}" width="${{w}}" height="18" rx="4" fill="${{bg}}" stroke="${{accent}}" stroke-width="1.1" />
            <text x="${{cx}}" y="${{cy + 12}}" text-anchor="middle" font-size="9" font-weight="700" font-family="ui-monospace,monospace" letter-spacing="0.04em" fill="${{accent}}">${{escHtml(text)}}</text>`;
  }}

  function renderIsoGraph() {{
    const svg = document.getElementById('iso-svg');
    if (!svg) return;
    const isDark = GRAPH_THEME === 'dark';
    const txt = isDark ? '#f1f5f9' : '#0f172a';
    const sub = isDark ? '#8b97ab' : '#64748b';
    const lineC = isDark ? '#475569' : '#94a3b8';
    const orange = '#f97316';
    const green = '#10b981';
    const gold = '#d97706';

    let out = isoGrid(isDark);

    if (GRAPH_MODE === 'fleet') {{
      // Compact 800px coordinate space: ALL 4 stages cleanly visible with ZERO clipping!
      out += stageTag(24, 22, '01', 'INGEST', isDark);
      out += stageTag(166, 22, '02', 'ORCHESTRATOR', isDark);
      out += stageTag(340, 22, '03', 'ASSETS (CLICK)', isDark);
      out += stageTag(578, 22, '04', 'DRAFT PR & DEPS', isDark);

      out += `<text x="26" y="216" font-size="10" font-family="ui-monospace,monospace" fill="${{sub}}">Trivy</text>
              <text x="26" y="234" font-size="10" font-family="ui-monospace,monospace" fill="${{sub}}">CodeQL</text>
              <text x="26" y="252" font-size="10" font-family="ui-monospace,monospace" fill="${{sub}}">Prowler</text>`;
      out += isoPillar(108, 250, 52, isDark);
      out += `<text x="108" y="280" text-anchor="middle" font-size="9.5" font-family="ui-monospace,monospace" fill="${{sub}}">8 domains</text>`;
      out += `<path d="M 130 236 L 194 236" fill="none" stroke="${{lineC}}" stroke-width="1.3" stroke-dasharray="4 4" />`;
      out += `<circle cx="162" cy="236" r="3" fill="${{isDark ? '#e2e8f0' : '#475569'}}" />`;
      out += isoPillar(218, 248, 24, isDark);
      out += `<text x="218" y="279" text-anchor="middle" font-size="9.5" font-family="ui-monospace,monospace" fill="${{sub}}">blast guard</text>`;

      const byRepo = new Map();
      PRS.forEach((p) => {{
        const key = p.repo_url || 'repository';
        if (!byRepo.has(key)) byRepo.set(key, []);
        byRepo.get(key).push(p);
      }});
      const repos = Array.from(byRepo.entries()).slice(0, 4);
      const stepY = repos.length <= 3 ? 114 : 94;
      const startY = repos.length <= 3 ? 108 : 92;

      repos.forEach(([repoUrl, rPrs], idx) => {{
        const y = startY + idx * stepY;
        const shortName = shortTxt((repoUrl.replace(/\\/+$/, '').split('/').pop() || repoUrl).replace('openremedy-eval-', ''), 18);
        const isExp = EXPANDED_REPO === repoUrl;
        const dimmed = EXPANDED_REPO && !isExp;
        const op = dimmed ? 0.25 : 1;
        const highCnt = rPrs.filter((p) => ['critical', 'high'].includes(String(p.risk_level || '').toLowerCase())).length;
        const topPr = rPrs[0];

        out += `<path d="M 240 236 C 292 236, 312 ${{y}}, 368 ${{y}}" fill="none" stroke="${{isExp ? orange : lineC}}" stroke-width="${{isExp ? 1.8 : 1.3}}" stroke-dasharray="4 4" opacity="${{op}}" />`;
        out += `<g style="cursor:pointer;" opacity="${{op}}" onclick="toggleFleetAsset('${{escHtml(repoUrl)}}')">
          <title>${{escHtml(repoUrl)}}</title>
          ${{isoPillar(398, y + 12, 25, isDark, isExp ? orange : gold)}}
          <circle cx="418" cy="${{y - 14}}" r="8.5" fill="${{highCnt ? orange : green}}" />
          <text x="418" y="${{y - 10.8}}" text-anchor="middle" font-size="9" font-weight="700" fill="#fff">${{rPrs.length}}</text>
          <text x="398" y="${{y + 40}}" text-anchor="middle" font-size="10.5" font-weight="600" font-family="ui-monospace,monospace" fill="${{txt}}">${{escHtml(shortName)}}</text>
          <text x="398" y="${{y + 53}}" text-anchor="middle" font-size="9" font-family="ui-monospace,monospace" fill="${{gold}}">${{highCnt}} high/crit · ${{isExp ? 'collapse' : 'expand +'}}</text>
        </g>`;

        if (isExp && topPr) {{
          const imp = topPr.impact || {{}};
          const confs = [...(imp.peer_conflicts || []), ...(imp.runtime_warnings || [])];
          if (confs.length) {{
            out += `<path d="M 656 125 L 656 64 L 218 64 L 218 210" fill="none" stroke="${{orange}}" stroke-width="1.3" stroke-dasharray="5 4" />`;
            out += `<text x="438" y="58" text-anchor="middle" font-size="9.5" font-family="ui-monospace,monospace" fill="${{orange}}">blast conflict -> auto-draft + co-fix guidance</text>`;
          }}
          out += `<path d="M 424 ${{y}} C 508 ${{y}}, 540 175, 626 175" fill="none" stroke="${{topPr.draft ? orange : green}}" stroke-width="1.6" stroke-dasharray="4 4" />`;
          out += `<g style="cursor:pointer;" onclick="openFocusedPRGraph('${{escHtml(topPr.fix_unit_id)}}')">
            ${{isoTray(656, 175, isDark, topPr.draft ? orange : green, rPrs.length)}}
            <text x="656" y="144" text-anchor="middle" font-size="10" font-weight="700" font-family="ui-monospace,monospace" fill="${{txt}}">${{escHtml(shortTxt(topPr.fix_unit_id, 18))}}</text>
            ${{statusPill(656, 202, topPr.draft ? 'YOU REVIEW DRAFT' : 'READY PR', topPr.draft ? orange : green, isDark)}}
            <text x="656" y="236" text-anchor="middle" font-size="9" font-family="ui-monospace,monospace" fill="${{sub}}">click for 4-stage flow →</text>
          </g>`;

          const items = [
            ...confs.slice(0, 2).map((c) => ({{ label: shortTxt(String(c).replace(/`/g, ''), 18), sub: 'conflict / risk', brk: true }})),
            ...(imp.code_call_sites || []).slice(0, 1).map((c) => ({{ label: shortTxt(String(c), 18), sub: 'call-site', brk: false }})),
          ];
          if (!items.length) items.push({{ label: 'sandbox verified', sub: '0 conflicts', brk: false }});
          items.forEach((im, ci) => {{
            const iy = 286 + ci * 62;
            const c = im.brk ? orange : green;
            out += `<path d="M 424 ${{y}} C 515 ${{y}}, 545 ${{iy}}, 588 ${{iy}}" fill="none" stroke="${{c}}" stroke-width="1.3" stroke-dasharray="4 4" />`;
            out += `<ellipse cx="660" cy="${{iy}}" rx="72" ry="16" fill="none" stroke="${{c}}" stroke-width="1.3" stroke-dasharray="3 3" />`;
            out += `<circle cx="596" cy="${{iy - 7}}" r="3.2" fill="${{c}}" />`;
            out += `<text x="660" y="${{iy + 3}}" text-anchor="middle" font-size="9.5" font-weight="600" font-family="ui-monospace,monospace" fill="${{txt}}">${{escHtml(im.label)}}</text>`;
            out += `<text x="660" y="${{iy + 27}}" text-anchor="middle" font-size="9" font-family="ui-monospace,monospace" fill="${{sub}}">${{escHtml(im.sub)}}</text>`;
          }});
        }}
      }});

      if (!EXPANDED_REPO) {{
        out += `<ellipse cx="658" cy="236" rx="92" ry="36" fill="none" stroke="${{lineC}}" stroke-width="1.2" stroke-dasharray="4 4" opacity="0.75" />
                <text x="658" y="232" text-anchor="middle" font-size="10.5" font-family="ui-monospace,monospace" fill="${{sub}}">click any asset cube</text>
                <text x="658" y="248" text-anchor="middle" font-size="9.5" font-family="ui-monospace,monospace" fill="${{sub}}">to expand draft PR &amp; deps</text>`;
      }}
      const activePr = PRS.find((p) => p.fix_unit_id === SELECTED_PR_ID) || PRS[0];
      hydrateGraphInspector(activePr);
    }} else {{
      // MODE 2: FOCUSED 4-STAGE PR FLOW (Compact 800px coordinate space — Stage 04 100% visible!)
      const pr = PRS.find((p) => p.fix_unit_id === SELECTED_PR_ID) || PRS[0];
      if (!pr) {{
        svg.innerHTML = `<text x="40" y="60" fill="${{sub}}" font-size="13">No tracked PRs available yet.</text>`;
        return;
      }}
      const imp = pr.impact || {{}};
      const confs = imp.peer_conflicts || [];
      const warns = imp.runtime_warnings || [];
      const sites = imp.code_call_sites || [];
      const checks = imp.review_checklist || [];
      const shortRepo = shortTxt((pr.repo_url || 'repository').replace(/\\/+$/, '').split('/').pop().replace('openremedy-eval-', ''), 18);

      out += stageTag(24, 22, '01', 'VULN / DRAFT PR', isDark);
      out += stageTag(206, 22, '02', 'TARGET ASSET', isDark);
      out += stageTag(384, 22, '03', 'AFFECTED DEPS', isDark);
      out += stageTag(596, 22, '04', 'CO-FIX / MERGE', isDark);

      if (confs.length || warns.length) {{
        out += `<path d="M 464 134 L 464 68 L 96 68 L 96 196" fill="none" stroke="${{orange}}" stroke-width="1.4" stroke-dasharray="5 4" />`;
        out += `<text x="280" y="61" text-anchor="middle" font-size="9.5" font-family="ui-monospace,monospace" fill="${{orange}}">dependency risk loops back -> auto-draft + co-fix checklist</text>`;
      }}

      out += isoTray(96, 236, isDark, pr.draft ? orange : green, 1);
      out += `<text x="96" y="202" text-anchor="middle" font-size="10" font-weight="700" font-family="ui-monospace,monospace" fill="${{txt}}">${{escHtml(shortTxt(pr.fix_unit_id, 16))}}</text>`;
      out += statusPill(96, 266, pr.draft ? 'AUTO-DRAFT PR' : 'READY PR', pr.draft ? orange : green, isDark);
      out += `<text x="96" y="300" text-anchor="middle" font-size="9.5" font-family="ui-monospace,monospace" fill="${{sub}}">${{escHtml(String(pr.domain || '').toUpperCase())}} · ${{escHtml(String(pr.risk_level || '').toUpperCase())}}</text>`;

      out += `<path d="M 122 236 L 236 236" fill="none" stroke="${{lineC}}" stroke-width="1.4" stroke-dasharray="4 4" />`;
      out += `<circle cx="179" cy="236" r="3.5" fill="${{green}}" />`;

      out += isoPillar(264, 248, 28, isDark, gold);
      out += `<text x="264" y="280" text-anchor="middle" font-size="10.5" font-weight="600" font-family="ui-monospace,monospace" fill="${{txt}}">${{escHtml(shortRepo)}}</text>`;
      out += `<text x="264" y="295" text-anchor="middle" font-size="9" font-family="ui-monospace,monospace" fill="${{gold}}">${{escHtml(String(pr.severity || 'medium').toUpperCase())}} severity</text>`;

      const depNodes = [
        ...confs.slice(0, 2).map((c) => ({{ name: shortTxt(String(c).replace(/`/g, ''), 18), sub: 'peer conflict', brk: true }})),
        ...warns.slice(0, 1).map((w) => ({{ name: shortTxt(String(w).replace(/`/g, ''), 18), sub: 'runtime risk', brk: true }})),
        ...sites.slice(0, 1).map((s) => ({{ name: shortTxt(String(s), 18), sub: 'call-site', brk: false }})),
      ].slice(0, 3);
      if (!depNodes.length) depNodes.push({{ name: 'sandbox verified', sub: '0 conflicts', brk: false }});

      const sy = depNodes.length === 1 ? 236 : (depNodes.length === 2 ? 178 : 138);
      depNodes.forEach((dn, idx) => {{
        const y = sy + idx * 96;
        const c = dn.brk ? orange : green;
        out += `<path d="M 288 236 C 340 236, 352 ${{y}}, 394 ${{y}}" fill="none" stroke="${{c}}" stroke-width="${{dn.brk ? 1.7 : 1.3}}" stroke-dasharray="4 4" />`;
        out += `<ellipse cx="468" cy="${{y}}" rx="74" ry="17" fill="none" stroke="${{c}}" stroke-width="1.4" stroke-dasharray="3 3" />`;
        out += `<circle cx="402" cy="${{y - 8}}" r="3.5" fill="${{c}}" />`;
        out += `<circle cx="534" cy="${{y + 8}}" r="3.2" fill="${{green}}" />`;
        out += `<text x="468" y="${{y + 3}}" text-anchor="middle" font-size="9.5" font-weight="600" font-family="ui-monospace,monospace" fill="${{txt}}">${{escHtml(dn.name)}}</text>`;
        out += `<text x="468" y="${{y + 30}}" text-anchor="middle" font-size="9" font-family="ui-monospace,monospace" fill="${{sub}}">${{escHtml(dn.sub)}}</text>`;
        out += `<path d="M 542 ${{y}} C 590 ${{y}}, 604 236, 650 236" fill="none" stroke="${{green}}" stroke-width="1.4" stroke-dasharray="4 4" />`;
      }});

      out += isoTray(682, 236, isDark, green, Math.max(1, checks.length));
      out += `<text x="682" y="202" text-anchor="middle" font-size="10" font-weight="700" font-family="ui-monospace,monospace" fill="${{txt}}">CO-FIX VERIFIED</text>`;
      out += statusPill(682, 266, 'YOU REVIEW & MERGE', green, isDark);
      out += statusPill(420, 434, 'SANDBOX VERIFIED · DIFF + CO-FIX READY IN RIGHT PANEL', green, isDark);

      hydrateGraphInspector(pr);
    }}

    svg.innerHTML = out;
  }}

  // --- FULL SLIDE-OVER BLAST RADIUS IMPACT DRAWER ---
  function openImpactByFixId(fixId) {{
    const idx = PRS.findIndex((p) => p.fix_unit_id === fixId);
    if (idx >= 0) openImpact(idx);
  }}

  function openDrawerPRGraph() {{
    if (!CURRENT_DRAWER_FIX_ID) return;
    closeImpact();
    openFocusedPRGraph(CURRENT_DRAWER_FIX_ID);
  }}

  function closeImpact() {{ document.getElementById('impact-drawer').classList.remove('open'); }}

  function openImpact(idx) {{
    const pr = PRS[idx];
    if (!pr) return;
    CURRENT_DRAWER_FIX_ID = pr.fix_unit_id || '';
    const imp = pr.impact || {{}};
    const risk = String(pr.risk_level || imp.risk_level || 'low').toLowerCase();
    const riskCls = risk === 'critical' ? 'pill-rose' : (risk === 'high' ? 'pill-amber' : (risk === 'medium' ? 'pill-indigo' : 'pill-emerald'));

    const cvePills = (pr.cve_ids || []).slice(0, 4).map((c) => `<span class="pill pill-rose">${{escHtml(c)}}</span>`).join('');
    document.getElementById('d-badges').innerHTML =
      `<span class="pill ${{riskCls}}">BLAST RISK: ${{escHtml(risk.toUpperCase())}}</span>` +
      `<span class="pill pill-neutral">${{escHtml(String(pr.domain || 'unknown').toUpperCase())}}</span>` +
      (pr.draft ? `<span class="pill pill-amber">AUTO-DRAFT PR</span>` : `<span class="pill pill-emerald">READY PR</span>`) +
      cvePills;
    document.getElementById('d-title').textContent = pr.fix_unit_id + ' — ' + (imp.change_type || 'Security Remediation');
    document.getElementById('d-sub').textContent = (imp.summary ? imp.summary + ' · ' : '') + pr.repo_url;

    const linkEl = document.getElementById('d-pr-link');
    if (pr.pr_url && (pr.pr_url.startsWith('http://') || pr.pr_url.startsWith('https://'))) {{
      linkEl.href = pr.pr_url; linkEl.style.display = 'inline-flex';
    }} else {{
      linkEl.style.display = 'none';
    }}

    const mkList = (title, items, tone) => {{
      if (!items || !items.length) return '';
      const bg = tone === 'rose' ? 'background:var(--rose-soft);border-color:var(--rose-border);'
        : (tone === 'amber' ? 'background:var(--amber-soft);border-color:var(--amber-border);'
        : (tone === 'emerald' ? 'background:var(--emerald-soft);border-color:var(--emerald-border);' : ''));
      return `<div class="insp-box" style="${{bg}}"><div class="insp-kicker">${{escHtml(title)}}</div>` +
        items.map((x) => `<div style="font-size:12.5px;margin-bottom:4px;">&bull; ${{fmtInlineCode(typeof x === 'string' ? x : JSON.stringify(x))}}</div>`).join('') +
        `</div>`;
    }};

    const checks = imp.review_checklist || [];
    const checklistHtml = checks.length
      ? `<div class="insp-box"><div class="insp-kicker">Interactive Pre-Merge Developer Checklist</div>` +
        checks.map((c) => `<label class="check-row"><input type="checkbox" onchange="this.nextSibling.classList.toggle('check-done', this.checked)" /><span>${{fmtInlineCode(c)}}</span></label>`).join('') +
        `</div>`
      : '';

    const diffHtml = pr.patch_diff && pr.patch_diff.trim()
      ? `<div class="diff-card"><div class="diff-hdr"><span class="mono">Proposed Patch Diff</span><span style="color:#7ee787;">Verified prior to PR</span></div><pre class="diff-lines">${{formatDiffHtml(pr.patch_diff)}}</pre></div>`
      : '';

    document.getElementById('d-body').innerHTML = `
      <div class="stat-strip">
        <div class="stat-mini"><div class="l">Peer Conflicts</div><div class="v" style="color:${{(imp.peer_conflicts || []).length ? 'var(--rose)' : 'var(--ink)'}};">${{(imp.peer_conflicts || []).length}}</div></div>
        <div class="stat-mini"><div class="l">Warnings</div><div class="v" style="color:${{(imp.runtime_warnings || []).length ? 'var(--amber)' : 'var(--ink)'}};">${{(imp.runtime_warnings || []).length}}</div></div>
        <div class="stat-mini"><div class="l">Call-Sites</div><div class="v">${{(imp.code_call_sites || []).length}}</div></div>
        <div class="stat-mini"><div class="l">Linked Infra</div><div class="v">${{(imp.related_infra_refs || []).length}}</div></div>
        <div class="stat-mini"><div class="l">Services</div><div class="v">${{(imp.downstream_services || []).length}}</div></div>
      </div>
      ${{mkList('Peer & Sibling Compatibility Conflicts', imp.peer_conflicts, 'rose')}}
      ${{mkList('Potential Runtime & Breaking Effects', imp.runtime_warnings, 'amber')}}
      ${{mkList('Parent & Dependent Packages', imp.parent_dependencies, '')}}
      ${{mkList('Impacted Code Call-Sites', imp.code_call_sites, '')}}
      ${{mkList('Linked Infrastructure & Deployments', imp.related_infra_refs, '')}}
      ${{mkList('Cross-Service Consumers (Catalog)', imp.downstream_services, '')}}
      <div class="two-col" style="margin-bottom:0;gap:12px;">
        ${{mkList('Verified E2E by OpenRemedy', imp.verified_checks, 'emerald')}}
        ${{mkList('Not Verified (Blind Spots)', imp.blind_spots, 'amber')}}
      </div>
      ${{checklistHtml}}
      ${{diffHtml}}
    `;
    document.getElementById('impact-drawer').classList.add('open');
  }}

  // --- DOCS SECTION SWITCHER ---
  function showDocSec(secId) {{
    document.querySelectorAll('.doc-sec').forEach((s) => s.classList.toggle('active', s.id === 'doc-' + secId));
    document.querySelectorAll('.doc-nav-btn').forEach((b) => b.classList.toggle('active', b.dataset.doc === secId));
  }}

  // --- REPORTS CENTER & CUSTOM REPORT BUILDER ---
  function selectReportSections(sectionIds) {{
    const set = new Set(sectionIds || []);
    document.querySelectorAll('#view-reports input.rp-sec').forEach((cb) => {{ cb.checked = set.has(cb.value); }});
  }}

  function buildCustomReportUrl(formatOverride, download) {{
    const secs = Array.from(document.querySelectorAll('#view-reports input.rp-sec:checked')).map((c) => c.value);
    const fmt = formatOverride || (document.getElementById('rp-format').value || 'html');
    const p = new URLSearchParams();
    p.set('preset', 'custom');
    if (secs.length) p.set('sections', secs.join(','));
    const title = (document.getElementById('rp-title').value || '').trim();
    const audience = (document.getElementById('rp-audience').value || '').trim();
    const domain = (document.getElementById('rp-domain').value || '').trim();
    const sev = (document.getElementById('rp-sev').value || '').trim();
    const tier = (document.getElementById('rp-tier').value || '').trim();
    const search = (document.getElementById('rp-search').value || '').trim();
    if (title) p.set('title', title);
    if (audience) p.set('audience', audience);
    if (domain) p.set('domain', domain);
    if (sev) p.set('min_severity', sev);
    if (tier) p.set('tier', tier);
    if (search) p.set('search', search);
    p.set('format', fmt);
    if (download) p.set('download', 'true');
    return '/api/v1/reports/generate?' + p.toString();
  }}

  async function renderReportIntoPreview(url, fmt, label) {{
    const st = document.getElementById('rp-status');
    const sub = document.getElementById('rp-preview-sub');
    const frame = document.getElementById('rp-preview-frame');
    const pre = document.getElementById('rp-preview-text');
    if (st) {{ st.style.color = '#2563eb'; st.textContent = 'Generating ' + fmt.toUpperCase() + ' preview...'; }}
    const res = await fetch(url);
    if (!res.ok) {{
      if (st) {{ st.style.color = '#be123c'; st.textContent = 'Report error: HTTP ' + res.status; }}
      return;
    }}
    const text = await res.text();
    if (sub) sub.textContent = 'Previewing: ' + label + ' (' + fmt.toUpperCase() + ')';
    if (fmt === 'html') {{
      pre.style.display = 'none';
      frame.style.display = 'block';
      frame.srcdoc = text;
    }} else {{
      frame.style.display = 'none';
      pre.style.display = 'block';
      pre.textContent = text;
    }}
    if (st) {{ st.style.color = '#047857'; st.textContent = 'Preview ready (' + fmt.toUpperCase() + ')'; }}
  }}

  function runPresetReport(preset, fmt, action) {{
    const p = new URLSearchParams({{ preset, format: fmt }});
    if (action === 'download') p.set('download', 'true');
    const url = '/api/v1/reports/generate?' + p.toString();
    if (action === 'tab') {{
      window.open(url, '_blank', 'noopener,noreferrer');
    }} else if (action === 'download') {{
      window.location.href = url;
    }} else {{
      renderReportIntoPreview(url, fmt, preset.toUpperCase() + ' preset');
    }}
  }}

  function previewCustomReport() {{
    const fmt = document.getElementById('rp-format').value || 'html';
    const title = (document.getElementById('rp-title').value || 'Custom Report').trim();
    const url = buildCustomReportUrl(fmt, false);
    renderReportIntoPreview(url, fmt, title);
  }}

  function openCustomReportTab() {{
    const url = buildCustomReportUrl('html', false);
    window.open(url, '_blank', 'noopener,noreferrer');
  }}

  function downloadCustomReport() {{
    const fmt = document.getElementById('rp-format').value || 'html';
    const url = buildCustomReportUrl(fmt, true);
    window.location.href = url;
  }}

  function printReportPreview() {{
    const frame = document.getElementById('rp-preview-frame');
    if (frame && frame.style.display !== 'none' && frame.contentWindow) {{
      frame.contentWindow.print();
    }} else {{
      openCustomReportTab();
    }}
  }}

  // --- CAMPAIGN & WAIVER ACTIONS (KEEP ACTIVE TAB ON RELOAD!) ---
  async function createWaiverFromUI() {{
    const toast = document.getElementById('sla-toast');
    const payload = {{
      cve_or_rule_id: (document.getElementById('wv-cve').value || '').trim(),
      repo_url: (document.getElementById('wv-repo').value || '').trim(),
      approved_by: (document.getElementById('wv-approver').value || '').trim(),
      reason: (document.getElementById('wv-reason').value || '').trim(),
      expires_at: (document.getElementById('wv-exp').value || '').trim(),
    }};
    if (!payload.cve_or_rule_id || !payload.approved_by || !payload.reason || !payload.expires_at) {{
      toast.style.color = '#be123c'; toast.textContent = 'CVE/Rule, Approver, Reason, and Expiry Date are required.'; return;
    }}
    if (payload.expires_at.length === 10) payload.expires_at += 'T00:00:00Z';
    const res = await fetch('/api/v1/waivers', {{
      method: 'POST', headers: {{ 'Content-Type': 'application/json' }}, body: JSON.stringify(payload),
    }});
    if (res.ok) {{
      history.replaceState(null, '', '#sla');
      reloadKeepingTab();
    }} else {{
      const d = await res.json(); toast.style.color = '#be123c'; toast.textContent = d.detail || 'Error';
    }}
  }}

  async function revokeWaiver(waiverId) {{
    const toast = document.getElementById('sla-toast');
    if (toast) toast.textContent = 'Revoking waiver ' + waiverId + '...';
    const res = await fetch('/api/v1/waivers/' + encodeURIComponent(waiverId) + '/revoke', {{ method: 'POST' }});
    if (res.ok) {{
      history.replaceState(null, '', '#sla');
      setTimeout(() => reloadKeepingTab(), 450);
    }}
  }}

  function showBannerToast(elId, msg, isError, htmlExtra) {{
    const el = document.getElementById(elId);
    if (!el) return;
    el.style.display = 'block';
    el.style.color = isError ? '#be123c' : '#1d4ed8';
    el.innerHTML = escHtml(msg) + (htmlExtra || '');
  }}

  function toggleNewCampaignForm(openState) {{
    const el = document.getElementById('camp-slide');
    if (!el) return;
    if (openState === false) el.classList.remove('open');
    else el.classList.toggle('open');
  }}

  async function createCampaignFromUI() {{
    const toast = document.getElementById('nc-toast');
    const name = (document.getElementById('nc-name').value || '').trim();
    const description = (document.getElementById('nc-desc').value || '').trim();
    const execution_mode = (document.getElementById('nc-mode').value || 'shadow').trim();
    const canary_count = Math.max(0, parseInt(document.getElementById('nc-canary').value || '1', 10) || 0);
    const wave_size = Math.max(1, parseInt(document.getElementById('nc-wave').value || '5', 10) || 5);
    const target_cves = (document.getElementById('nc-cves').value || '').split(',').map((s) => s.trim()).filter(Boolean);
    const rawRepos = (document.getElementById('nc-repos').value || '').split(/[\\r\\n,]+/).map((s) => s.trim()).filter(Boolean);
    if (!name || !rawRepos.length) {{
      toast.style.color = '#be123c'; toast.textContent = 'Campaign Name and at least one Repository URL are required.'; return;
    }}
    toast.style.color = '#2563eb'; toast.textContent = 'Creating campaign...';
    const res = await fetch('/api/v1/campaigns', {{
      method: 'POST', headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{
        name, description, target_cves,
        rollout: {{ canary_count, wave_size, execution_mode }},
        repos: rawRepos.map((u) => ({{ repo_url: u }})),
      }}),
    }});
    const d = await res.json();
    if (res.ok) {{
      toast.style.color = '#047857'; toast.textContent = 'Created ' + d.id;
      history.replaceState(null, '', '#campaigns');
      setTimeout(() => reloadKeepingTab(), 450);
    }} else {{
      toast.style.color = '#be123c'; toast.textContent = d.detail || ('HTTP ' + res.status);
    }}
  }}

  async function campaignAction(campId, action, force) {{
    if (action === 'abort' && !confirm('Abort campaign ' + campId + '? No further waves will launch.')) return;
    showBannerToast('camp-toast', 'Running ' + action + ' on ' + campId + '...', false);
    const body = force ? {{ force: true }} : (action === 'abort' ? {{ reason: 'Aborted by operator via UI' }} : {{}});
    const res = await fetch('/api/v1/campaigns/' + encodeURIComponent(campId) + '/' + action, {{
      method: 'POST', headers: {{ 'Content-Type': 'application/json' }}, body: JSON.stringify(body),
    }});
    const d = await res.json();
    if (res.ok) {{
      if (action === 'advance') {{
        const launched = (d.launched_repos || []).length;
        const skipped = (d.skipped_rate_limited || []).length;
        if (!launched && skipped) {{
          showBannerToast(
            'camp-toast',
            'Rate-limited: ' + skipped + ' repo(s) in Wave ' + d.wave + ' already reached the open PR cap. Switch campaign to Shadow Preview or override: ',
            true,
            `<button class="btn-ghost" type="button" onclick="campaignAction('${{escHtml(campId)}}','advance',true)">Force Advance &rarr;</button>`
          );
          return;
        }}
        showBannerToast('camp-toast', 'Wave ' + d.wave + ' launched (' + launched + ' job(s) queued: ' + (d.job_ids || []).join(', ') + ').', false);
      }} else if (action === 'sync') {{
        showBannerToast('camp-toast', 'Synced ' + campId + ' (' + ((d.progress && d.progress.burndown_pct) || 0) + '% burn-down).', false);
      }} else {{
        showBannerToast('camp-toast', 'Campaign ' + campId + ' updated (' + action + ').', false);
      }}
      history.replaceState(null, '', '#campaigns');
      setTimeout(() => reloadKeepingTab(), 650);
    }} else {{
      const detail = d.detail || ('HTTP ' + res.status);
      const extra = action === 'advance' && !force
        ? ` <button class="btn-ghost" type="button" onclick="campaignAction('${{escHtml(campId)}}','advance',true)">Force Advance &rarr;</button>`
        : '';
      showBannerToast('camp-toast', 'Blocked: ' + detail, true, extra);
    }}
  }}

  async function updateCampaignMode(campId, mode) {{
    showBannerToast('camp-toast', 'Switching ' + campId + ' to ' + mode.toUpperCase() + '...', false);
    const res = await fetch('/api/v1/campaigns/' + encodeURIComponent(campId) + '/mode', {{
      method: 'PATCH', headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{ execution_mode: mode }}),
    }});
    if (res.ok) {{
      history.replaceState(null, '', '#campaigns');
      setTimeout(() => reloadKeepingTab(), 400);
    }} else {{
      const d = await res.json();
      showBannerToast('camp-toast', 'Failed to switch mode: ' + (d.detail || res.status), true);
    }}
  }}

  async function deleteCampaign(campId, force) {{
    if (!confirm('Permanently delete campaign ' + campId + '?')) return;
    const res = await fetch('/api/v1/campaigns/' + encodeURIComponent(campId) + (force ? '?force=true' : ''), {{ method: 'DELETE' }});
    if (res.ok) {{
      history.replaceState(null, '', '#campaigns');
      reloadKeepingTab();
    }} else {{
      const d = await res.json();
      showBannerToast('camp-toast', 'Delete blocked: ' + (d.detail || res.status), true);
    }}
  }}

  async function syncAllCampaigns() {{
    showBannerToast('camp-toast', 'Reconciling all campaigns against live PRs & jobs...', false);
    const res = await fetch('/api/v1/campaigns');
    if (!res.ok) return;
    const list = await res.json();
    for (const c of list) {{
      await fetch('/api/v1/campaigns/' + encodeURIComponent(c.id) + '/sync', {{ method: 'POST' }});
    }}
    history.replaceState(null, '', '#campaigns');
    reloadKeepingTab();
  }}

  async function runWorkerOnce(toastId) {{
    showBannerToast(toastId || 'camp-toast', 'Running worker across queued remediation jobs...', false);
    const res = await fetch('/api/v1/worker/run-once', {{ method: 'POST' }});
    const d = await res.json();
    if (res.ok) {{
      showBannerToast(toastId || 'camp-toast', 'Worker processed ' + (d.processed || 0) + ' job(s) and reconciled linked campaigns.', false);
      setTimeout(() => reloadKeepingTab(), 650);
    }} else {{
      showBannerToast(toastId || 'camp-toast', 'Worker error: ' + (d.detail || res.status), true);
    }}
  }}

  async function cancelJob(jobId) {{
    const res = await fetch('/api/v1/jobs/' + encodeURIComponent(jobId) + '/cancel', {{ method: 'POST' }});
    if (res.ok) {{
      history.replaceState(null, '', '#jobs');
      reloadKeepingTab();
    }} else {{
      const d = await res.json();
      showBannerToast('jobs-toast', 'Cancel failed: ' + (d.detail || res.status), true);
    }}
  }}

  function showRepoPRs(repoUrl) {{
    const slug = String(repoUrl || '').replace(/\\/+$/, '').split('/').pop() || repoUrl;
    showView('prs');
    document.getElementById('pr-domain-filter').value = '';
    document.getElementById('pr-risk-filter').value = '';
    document.getElementById('pr-search').value = slug;
    filterPRs();
  }}

  // Restore active tab from URL hash on page load & support browser hash navigation
  function syncFromHash() {{
    const h = (window.location.hash || '').replace(/^#/, '');
    showView(VIEW_META[h] ? h : 'exec', null, true);
  }}
  window.addEventListener('hashchange', syncFromHash);
  syncFromHash();
  loadConnectors();
  loadCrownJewels();
</script>
</body>
</html>
"""


def _render_full_pr_row(idx: int, p: dict[str, Any], esc: Any) -> str:
    risk = str(p.get("risk_level") or "low").lower()
    domain = str(p.get("domain") or "unknown").lower()
    outcome = str(p.get("outcome") or "open").lower()
    is_draft = bool(p.get("draft", False))
    pr_url = str(p.get("pr_url") or "")
    imp = p.get("impact") if isinstance(p.get("impact"), dict) else {}
    change = str(imp.get("change_type") or f"{domain.upper()} remediation")
    risk_pill = {"critical": "pill-rose", "high": "pill-amber", "medium": "pill-indigo", "low": "pill-emerald"}.get(risk, "pill-neutral")
    draft_html = " <span class='pill pill-amber'>DRAFT</span>" if is_draft else ""
    out_pill = "pill-emerald" if "merged" in outcome else ("pill-rose" if "reject" in outcome else "pill-neutral")

    if pr_url.startswith("shadow://"):
        url_cell = "<span class='pill pill-indigo'>SHADOW PREVIEW</span>"
    elif pr_url.startswith("dry-run://"):
        url_cell = "<span class='pill pill-neutral'>DRY-RUN</span>"
    elif pr_url.startswith(("http://", "https://")):
        url_cell = (
            f"<a class='btn-ghost nowrap' href='{esc(pr_url)}' target='_blank' rel='noopener noreferrer'>"
            f"{esc(_short_pr_label(pr_url))} &#8599;</a>"
        )
    else:
        url_cell = f"<span class='mono nowrap'>{esc(_short_pr_label(pr_url))}</span>"

    cve_list = list(p.get("cve_ids") or [])
    findings_blob = json.dumps(p.get("findings") or [])
    patch_diff = str(p.get("patch_diff") or "")
    search_blob = f"{p['fix_unit_id']} {p['repo_url']} {pr_url} {change} {domain} {risk} {' '.join(cve_list)} {findings_blob} {patch_diff}".lower()
    fix_id = str(p.get("fix_unit_id") or "")
    short_repo = str(p.get("repo_url", "")).rstrip("/").split("/")[-1]
    cve_hint = f" · {cve_list[0]}" if cve_list else ""
    return (
        f"<tr class='pr-row' data-domain='{esc(domain)}' data-risk='{esc(risk)}' data-search='{esc(search_blob)}'>"
        f"<td><div class='cell-primary' title='{esc(change)}'>{esc(change)}</div>"
        f"<div class='cell-secondary'><span class='mono code-chip'>{esc(fix_id)}</span> {esc(short_repo)}{esc(cve_hint)}</div></td>"
        f"<td class='nowrap'><span class='pill pill-neutral'>{esc(domain.upper())}</span></td>"
        f"<td class='nowrap'><span class='pill {risk_pill}'>{esc(risk.upper())}</span>{draft_html}</td>"
        f"<td class='nowrap'><span class='pill pill-neutral'>{esc(str(p.get('severity', 'medium')).upper())}</span></td>"
        f"<td class='nowrap'><span class='pill {out_pill}'>{esc(outcome.upper())}</span></td>"
        f"<td class='nowrap'>{url_cell}</td>"
        f"<td class='nowrap' style='text-align:right;'>"
        f"  <button class='btn' style='padding:4px 9px;font-size:12px;' type='button' onclick='openImpact({idx})'>Inspect Impact</button> "
        f"  <button class='btn-ghost' type='button' onclick=\"openFocusedPRGraph('{esc(fix_id)}')\">Graph &rarr;</button>"
        f"</td>"
        f"</tr>"
    )


def _render_job_row(j: dict[str, Any], esc: Any) -> str:
    st = str(j.get("status") or "queued").lower()
    st_pill = (
        "pill-emerald"
        if st == "completed"
        else ("pill-rose" if st == "failed" else ("pill-neutral" if st == "cancelled" else "pill-amber"))
    )
    payload = j.get("payload") if isinstance(j.get("payload"), dict) else {}
    mode = str(payload.get("execution_mode") or ("shadow" if payload.get("shadow_mode") else "draft_pr")).lower()
    mode_pill = "pill-indigo" if mode == "shadow" else ("pill-amber" if mode == "draft_pr" else "pill-emerald")
    mode_lbl = "SHADOW PREVIEW" if mode == "shadow" else ("DRAFT PR" if mode == "draft_pr" else "LIVE PR")
    result = j.get("result") if isinstance(j.get("result"), dict) else {}
    msg = str(result.get("message") or result.get("error") or "")
    jid = str(j.get("id", ""))
    action_html = (
        f"<button class='btn-ghost' type='button' style='color:var(--rose);' onclick=\"cancelJob('{esc(jid)}')\">Cancel</button>"
        if st == "queued"
        else (f"<span class='trunc' style='max-width:170px;font-size:11.5px;color:var(--muted);' title='{esc(msg)}'>{esc(msg or '—')}</span>")
    )
    return (
        f"<tr>"
        f"<td class='mono nowrap'>{esc(jid)}</td>"
        f"<td><span class='trunc' style='max-width:220px;' title='{esc(str(j.get('repo_url', '')))}'>{esc(str(j.get('repo_url', '')))}</span></td>"
        f"<td class='nowrap'><span class='pill {mode_pill}'>{mode_lbl}</span></td>"
        f"<td class='nowrap'><span class='pill pill-neutral'>{esc(str(j.get('source', '')))}</span></td>"
        f"<td class='nowrap'><span class='pill {st_pill}'>{esc(st.upper())}</span></td>"
        f"<td class='mono nowrap'>{int(j.get('findings_count', 0))} / {int(j.get('prs_opened', 0))}</td>"
        f"<td class='mono nowrap'>{esc(str(j.get('created_at', ''))[:19].replace('T', ' '))}</td>"
        f"<td class='nowrap' style='text-align:right;'>{action_html}</td>"
        f"</tr>"
    )


def _render_domain_overview_rows(dom_counts: dict[str, int], dom_hc: dict[str, int], esc: Any) -> str:
    catalog = [
        ("package", "Packages (SCA)", "Trivy, OSV-Scanner, Grype, Maven, Gradle, npm, NuGet, Go, pip"),
        ("container", "Containers", "Trivy, Copacetic, Multi-Stage Dockerfile Root-Cause"),
        ("code", "Code (SAST)", "CodeQL SARIF, Semgrep, Local Ollama / OpenAI-Compat LLM"),
        ("iac", "Infra-as-Code", "Checkov, Trivy Config, Terraform, Kubernetes, Helm"),
        ("cloud", "Cloud Posture", "Prowler OCSF, Wiz / Qualys / Tenable YAML Mappers"),
        ("api", "API Security", "Spectral OpenAPI 3.x, Traceable AI, Akamai API Security"),
        ("cicd", "CI/CD Supply Chain", "GitHub Actions least-privilege & pinned SHA hardening"),
        ("secrets", "Secrets", "Gitleaks with SecretRedactor zero-leak guardrails"),
    ]
    rows: list[str] = []
    for key, label, scanners in catalog:
        cnt = dom_counts.get(key, 0)
        hc = dom_hc.get(key, 0)
        rows.append(
            f"<tr>"
            f"<td class='cell-primary'>{esc(label)}</td>"
            f"<td style='color:var(--muted);'>{esc(scanners)}</td>"
            f"<td class='mono nowrap'>{cnt}</td>"
            f"<td class='mono nowrap'>{hc}</td>"
            f"<td class='nowrap'><span class='pill pill-emerald'>Active</span></td>"
            f"<td class='nowrap' style='text-align:right;'><button class='btn-ghost' type='button' onclick=\"showPRsFiltered('{key}','')\">View PRs &rarr;</button></td>"
            f"</tr>"
        )
    return "\n".join(rows)


def _render_campaign_cards(campaigns: list[dict[str, Any]], esc: Any) -> str:
    if not campaigns:
        return (
            "<div class='panel' style='padding:26px;text-align:center;color:var(--muted);'>"
            "No fleet remediation campaigns created yet. Click <strong>+ New Campaign</strong> above or launch one from the <strong>War Room</strong>."
            "</div>"
        )
    cards: list[str] = []
    for c in campaigns:
        cid = str(c["id"])
        status = str(c.get("status") or "draft").lower()
        p = c.get("progress") or {}
        rollout = c.get("rollout") if isinstance(c.get("rollout"), dict) else {}
        exec_mode = str(rollout.get("execution_mode") or "draft_pr").lower()
        mode_pill = "pill-indigo" if exec_mode == "shadow" else ("pill-amber" if exec_mode == "draft_pr" else "pill-emerald")
        mode_lbl = "SHADOW PREVIEW" if exec_mode == "shadow" else ("DRAFT PR" if exec_mode == "draft_pr" else "LIVE PR")
        burndown = float(p.get("burndown_pct") or 0.0)
        st_pill = (
            "pill-emerald"
            if status in {"active", "completed"}
            else ("pill-rose" if status == "aborted" else ("pill-amber" if status == "paused" else "pill-neutral"))
        )

        mode_switcher = ""
        if status in {"draft", "active", "paused"}:
            mode_switcher = (
                f"<select class='pr-select' style='height:30px;max-width:155px;' title='Switch campaign execution mode' "
                f"onchange=\"updateCampaignMode('{esc(cid)}', this.value)\">"
                f"<option value='shadow' {'selected' if exec_mode == 'shadow' else ''}>Mode: Shadow</option>"
                f"<option value='draft_pr' {'selected' if exec_mode == 'draft_pr' else ''}>Mode: Draft PR</option>"
                f"<option value='live_pr' {'selected' if exec_mode == 'live_pr' else ''}>Mode: Live PR</option>"
                f"</select>"
            )

        btns: list[str] = []
        if status in {"draft", "active"}:
            btns.append(f"<button class='btn btn-primary' type='button' onclick=\"campaignAction('{esc(cid)}','advance')\">Advance Wave &rarr;</button>")
        if status in {"draft", "active", "paused"}:
            btns.append(f"<button class='btn' type='button' onclick=\"campaignAction('{esc(cid)}','sync')\">Sync</button>")
        if status == "active":
            btns.append(f"<button class='btn' type='button' onclick=\"campaignAction('{esc(cid)}','pause')\">Pause</button>")
        if status == "paused":
            btns.append(f"<button class='btn btn-accent' type='button' onclick=\"campaignAction('{esc(cid)}','resume')\">Resume</button>")
        if status in {"draft", "active", "paused"}:
            btns.append(f"<button class='btn' type='button' style='color:var(--rose);border-color:var(--rose-border);' onclick=\"campaignAction('{esc(cid)}','abort')\">Abort</button>")
        if status in {"draft", "aborted", "completed", "paused"}:
            btns.append(f"<button class='btn-ghost' type='button' style='color:var(--rose);' onclick=\"deleteCampaign('{esc(cid)}', false)\">Delete</button>")

        pause_reason = str(c.get("pause_reason") or "").strip()
        pause_banner = (
            f"<div style='padding:9px 18px;background:var(--rose-bg);border-bottom:1px solid var(--rose-border);color:var(--rose);font-size:12px;font-weight:600;'>"
            f"Notice: {esc(pause_reason)}</div>"
            if pause_reason and status in {"paused", "aborted"}
            else ""
        )

        t_rows = []
        for t in c.get("targets") or []:
            w_lbl = "Wave 0 (Canary)" if int(t.get("wave") or 0) == 0 else f"Wave {int(t.get('wave') or 0)}"
            tst = str(t.get("status") or "pending").lower()
            t_pill = (
                "pill-emerald"
                if tst in {"merged", "pr_opened"}
                else ("pill-rose" if tst in {"failed", "rejected"} else ("pill-amber" if tst == "queued" else "pill-neutral"))
            )
            repo_u = str(t.get("repo_url", ""))
            jid = str(t.get("job_id") or "")
            link_parts: list[str] = []
            if jid:
                link_parts.append(f"<button class='btn-ghost mono' type='button' onclick=\"showView('jobs')\">{esc(jid)}</button>")
            link_parts.append(f"<button class='btn-ghost' type='button' onclick=\"showRepoPRs('{esc(repo_u)}')\">View PRs &rarr;</button>")
            t_rows.append(
                f"<tr><td class='mono nowrap'>{esc(w_lbl)}</td><td class='cell-primary'>{esc(repo_u)}</td>"
                f"<td class='nowrap'>{esc(str(t.get('owner') or '—'))}</td>"
                f"<td class='nowrap'><span class='pill {t_pill}'>{esc(tst.upper())}</span></td>"
                f"<td class='mono nowrap'>{int(t.get('findings_remediated') or 0)}/{int(t.get('findings_initial') or 0)}</td>"
                f"<td class='nowrap' style='text-align:right;'>{' '.join(link_parts)}</td></tr>"
            )
        cards.append(
            f"<div class='panel'>"
            f"  <div class='panel-head'>"
            f"    <div><h2 class='panel-title'>{esc(str(c['name']))} <span class='mono code-chip'>{esc(cid)}</span> "
            f"    <span class='pill {st_pill}'>{esc(status.upper())}</span> <span class='pill {mode_pill}'>{mode_lbl}</span></h2>"
            f"    <div class='panel-sub'>{esc(str(c.get('description') or ''))}</div></div>"
            f"    <div style='display:flex;gap:6px;align-items:center;flex-wrap:wrap;'>{mode_switcher}{''.join(btns)}</div>"
            f"  </div>"
            f"  {pause_banner}"
            f"  <div style='padding:13px 18px;border-bottom:1px solid var(--border);background:var(--surface-subtle);'>"
            f"    <div style='display:flex;justify-content:space-between;font-size:12.5px;flex-wrap:wrap;gap:8px;'>"
            f"      <span><strong>Org Burn-Down: {burndown:.1f}%</strong> ({int(p.get('findings_remediated') or 0)}/{int(p.get('findings_initial') or 0)} findings)</span>"
            f"      <span>Canary Gate: <strong>{'HEALTHY' if p.get('canary_healthy') else 'PENDING'}</strong> &middot; Failure Rate: <strong>{round(float(p.get('failure_rate') or 0.0)*100,1)}%</strong></span>"
            f"    </div>"
            f"    <div class='camp-bar'><div class='camp-fill' style='width:{min(100.0, burndown):.1f}%'></div></div>"
            f"  </div>"
            f"  <div class='tbl-wrap'><table><thead><tr><th>Wave</th><th>Repository</th><th>Owner</th><th>Status</th><th>Burn-Down</th><th style='text-align:right;'>Jobs &amp; PRs</th></tr></thead>"
            f"  <tbody>{''.join(t_rows) or '<tr><td colspan=6 class=empty-row>No target repos.</td></tr>'}</tbody></table></div>"
            f"</div>"
        )
    return "\n".join(cards)


def _render_sla_waivers_view(sla: dict[str, Any], waivers: list[dict[str, Any]], esc: Any) -> str:
    comp = float(sla.get("sla_compliance_pct", 100.0))
    breached = int(sla.get("breached", 0))
    active_w = int(sla.get("waivers_active", 0))
    exp_soon = int(sla.get("waivers_expiring_soon", 0))

    w_rows = []
    for w in waivers:
        wid = str(w.get("id") or "")
        st = str(w.get("effective_status") or w.get("status") or "active").lower()
        st_cls = "pill-emerald" if st == "active" else ("pill-rose" if st == "expired" else "pill-neutral")
        act = f"<button class='btn-ghost' type='button' onclick=\"revokeWaiver('{esc(wid)}')\">Revoke</button>" if st == "active" else "—"
        w_rows.append(
            f"<tr><td class='mono nowrap'>{esc(wid)}</td><td class='mono nowrap'>{esc(str(w.get('cve_or_rule_id') or ''))}</td>"
            f"<td><span class='trunc' style='max-width:170px;' title='{esc(str(w.get('repo_url') or '*'))}'>{esc(str(w.get('repo_url') or '*').split('/')[-1] or '*')}</span></td>"
            f"<td class='nowrap'>{esc(str(w.get('approved_by') or ''))}</td>"
            f"<td>{esc(str(w.get('reason') or ''))}</td><td class='nowrap'><span class='pill {st_cls}'>{esc(st.upper())}</span></td>"
            f"<td class='mono nowrap'>{esc(str(w.get('expires_at') or '')[:10])}</td><td class='nowrap' style='text-align:right;'>{act}</td></tr>"
        )
    w_tbody = "\n".join(w_rows) or "<tr><td colspan='8' class='empty-row'>No waivers registered. Click <strong>+ Add Waiver</strong> above.</td></tr>"
    return (
        f"<div class='kpi-grid'>"
        f"  <div class='kpi-card'><div class='kpi-lbl'>SLA Compliance</div><div class='kpi-val' style='color:{'var(--rose)' if breached else 'var(--emerald)'};'>{comp:.1f}%</div><div class='kpi-sub'>{breached} breached deadline(s)</div></div>"
        f"  <div class='kpi-card'><div class='kpi-lbl'>Active Waivers</div><div class='kpi-val'>{active_w}</div><div class='kpi-sub'>{exp_soon} expiring within 7d</div></div>"
        f"  <div class='kpi-card'><div class='kpi-lbl'>Tier-0 Crown Jewel SLA</div><div class='kpi-val' style='font-size:18px;'>24h KEV · 48h Crit</div><div class='kpi-sub'>Tighter automatic override</div></div>"
        f"  <div class='kpi-card'><div class='kpi-lbl'>Standard Policy SLA</div><div class='kpi-val' style='font-size:18px;'>3d KEV · 7d Crit</div><div class='kpi-sub'>Configured via openremedy.yaml</div></div>"
        f"</div>"
        f"<div class='panel'>"
        f"  <div class='panel-head'>"
        f"    <div><h2 class='panel-title'>Auditable Time-Bound Waivers</h2><div class='panel-sub'>Expired waivers automatically re-surface findings in remediation runs</div></div>"
        f"    <div style='display:flex;gap:8px;align-items:center;'>"
        f"      <span class='panel-meta'>{len(waivers)} TOTAL</span>"
        f"      <button class='btn btn-primary' type='button' onclick=\"document.getElementById('wv-slide').classList.toggle('open')\">+ Add Waiver</button>"
        f"    </div>"
        f"  </div>"
        f"  <div id='wv-slide' class='slide-panel'>"
        f"    <div class='form-grid'>"
        f"      <div><label class='field-lbl'>CVE or Rule ID</label><input id='wv-cve' class='field-in' placeholder='CVE-2024-35195' /></div>"
        f"      <div><label class='field-lbl'>Repository Scope (optional)</label><input id='wv-repo' class='field-in' placeholder='https://github.com/org/repo' /></div>"
        f"      <div><label class='field-lbl'>Approved By</label><input id='wv-approver' class='field-in' placeholder='@prodsec-lead' /></div>"
        f"      <div><label class='field-lbl'>Expiry Date (YYYY-MM-DD)</label><input id='wv-exp' class='field-in' type='date' /></div>"
        f"      <div><label class='field-lbl'>Business Justification</label><input id='wv-reason' class='field-in' placeholder='Mitigated by WAF pending upgrade' /></div>"
        f"      <div style='display:flex;gap:6px;'><button class='btn btn-accent' type='button' onclick='createWaiverFromUI()'>Save Waiver</button><button class='btn' type='button' onclick=\"document.getElementById('wv-slide').classList.remove('open')\">Cancel</button></div>"
        f"    </div>"
        f"  </div>"
        f"  <div class='tbl-wrap'><table><thead><tr><th>ID</th><th>CVE / Rule</th><th>Scope</th><th>Approver</th><th>Justification</th><th>Status</th><th>Expires</th><th style='text-align:right;'>Action</th></tr></thead>"
        f"  <tbody>{w_tbody}</tbody></table></div>"
        f"</div>"
    )


def _render_metrics_view_html(
    metrics: dict[str, Any],
    sla_comp_pct: float,
    merge_approval_pct: float,
    closure_pct: float,
    total_prs: int,
    mttr_lbl: str,
    inspected_pct: int,
    peer_conflicts_total: int,
    runtime_warnings_total: int,
) -> str:
    return f"""
    <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:14px;">
      <div style="font-size:13px;color:var(--muted);">Live control-plane telemetry exported natively in Prometheus format (<code>/metrics</code>) and JSON (<code>/api/v1/metrics</code>).</div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <a class="btn" href="/metrics" target="_blank" rel="noopener noreferrer">Raw Prometheus /metrics &#8599;</a>
        <a class="btn" href="/api/v1/metrics" target="_blank" rel="noopener noreferrer">JSON /api/v1/metrics &#8599;</a>
        <a class="btn btn-primary" href="https://qlucent.github.io/openremedy/enterprise-integrations/" target="_blank" rel="noopener noreferrer">SIEM &amp; Data Lake Docs &#8599;</a>
      </div>
    </div>

    <div class="kpi-grid">
      <div class="kpi-card"><div class="kpi-lbl">PR Closure &amp; Approval</div><div class="kpi-val">{int(metrics.get('merged_prs', 0))}/{total_prs} <span class="unit">merged ({closure_pct}%)</span></div><div class="kpi-sub">Closed approval: {merge_approval_pct}% &middot; Avg MTTR: {mttr_lbl}</div></div>
      <div class="kpi-card"><div class="kpi-lbl">Blast Radius Guard</div><div class="kpi-val" style="color:var(--emerald);">{inspected_pct}%</div><div class="kpi-sub">{peer_conflicts_total} peer conflict(s) &middot; {runtime_warnings_total} runtime warnings</div></div>
      <div class="kpi-card"><div class="kpi-lbl">Fleet Campaign Burn-Down</div><div class="kpi-val">{float(metrics.get('campaign_burndown_avg_pct', 0.0)):.1f}%</div><div class="kpi-sub">{int(metrics.get('campaigns_active', 0))} active campaign(s)</div></div>
      <div class="kpi-card"><div class="kpi-lbl">SLA &amp; OpenVEX</div><div class="kpi-val">{sla_comp_pct:.1f}% <span class="unit">SLA</span></div><div class="kpi-sub">{int(metrics.get('vex_suppressed_total', 0))} VEX suppressed &middot; {int(metrics.get('waivers_active', 0))} active waivers</div></div>
    </div>

    <div class="two-col">
      <div class="panel" style="margin-bottom:0;">
        <div class="panel-head"><div><h2 class="panel-title">Prometheus Scrape Configuration</h2><div class="panel-sub">Add to prometheus.yml or Kubernetes ServiceMonitor</div></div><span class="panel-meta">PROMETHEUS</span></div>
        <div style="padding:15px 18px;">
          <pre class="code-block">scrape_configs:
  - job_name: openremedy-control-plane
    metrics_path: /metrics
    scrape_interval: 30s
    static_configs:
      - targets: ['openremedy.security.svc:8080']</pre>
          <div style="font-size:12px;color:var(--muted);margin-top:10px;">
            Exported gauges: <code>openremedy_prs_open</code>, <code>openremedy_pr_merge_rate</code>, <code>openremedy_mttr_seconds_avg</code>, <code>openremedy_campaigns_active</code>, <code>openremedy_campaign_burndown_avg_pct</code>, <code>openremedy_sla_breached_total</code>, <code>openremedy_waivers_active</code>.
          </div>
        </div>
      </div>

      <div class="panel" style="margin-bottom:0;">
        <div class="panel-head"><div><h2 class="panel-title">External Telemetry Pipelines (SIEM &amp; Lakes)</h2><div class="panel-sub">Push CloudEvents v1.0 / OCSF directly to Splunk, Datadog, Elastic, or S3/Snowflake</div></div><span class="panel-meta">EVENT SINKS</span></div>
        <div style="padding:15px 18px;">
          <pre class="code-block">openremedy remediate --repo . --reports-dir ./reports \\
  --event-sink-url https://splunk.corp:8088/services/collector/event \\
  --event-sink-preset splunk_hec \\
  --ndjson-sink ./security-lake \\
  --event-format ocsf</pre>
          <div style="margin-top:12px;display:flex;gap:8px;flex-wrap:wrap;">
            <button class="btn" type="button" onclick="showView('connectors')">Configure Sinks in Connectors UI &rarr;</button>
            <a class="btn-ghost" href="https://qlucent.github.io/openremedy/enterprise-integrations/#2-pluggable-enterprise-event-sinks-siem-data-lakes-webhooks" target="_blank" rel="noopener noreferrer">Full Integration Guide &#8599;</a>
          </div>
        </div>
      </div>
    </div>
    """


def _render_operator_docs_html() -> str:
    return """
    <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:14px;">
      <div style="font-size:13px;color:var(--muted);">Built-in section-by-section operator handbook for OpenRemedy Control Plane &amp; CLI.</div>
      <div style="display:flex;gap:8px;">
        <a class="btn" href="/docs" target="_blank" rel="noopener noreferrer">OpenAPI Swagger (/docs) &#8599;</a>
        <a class="btn btn-primary" href="https://qlucent.github.io/openremedy/" target="_blank" rel="noopener noreferrer">Full Online Docs (GitHub Pages) &#8599;</a>
      </div>
    </div>

    <div class="doc-grid">
      <div class="doc-nav">
        <button class="doc-nav-btn active" type="button" data-doc="quickstart" onclick="showDocSec('quickstart')">1. Quick Start &amp; Plug-and-Play</button>
        <button class="doc-nav-btn" type="button" data-doc="exec" onclick="showDocSec('exec')">2. C-Level Exec &amp; Crown Jewels</button>
        <button class="doc-nav-btn" type="button" data-doc="warroom" onclick="showDocSec('warroom')">3. War Room &amp; Fleet Campaigns</button>
        <button class="doc-nav-btn" type="button" data-doc="graph" onclick="showDocSec('graph')">4. Dependency Graph &amp; Draft PRs</button>
        <button class="doc-nav-btn" type="button" data-doc="connectors" onclick="showDocSec('connectors')">5. Connectors, Proxy &amp; Shadow Mode</button>
        <button class="doc-nav-btn" type="button" data-doc="rbac" onclick="showDocSec('rbac')">6. OIDC RBAC, Audit &amp; SLA Waivers</button>
      </div>

      <div class="panel" style="padding:20px 22px;margin-bottom:0;">
        <div id="doc-quickstart" class="doc-sec active">
          <h2 style="margin-top:0;">1. Quick Start &amp; Plug-and-Play Setup</h2>
          <p style="color:var(--ink-2);">Onboard any repository in under 3 minutes without writing custom integration code:</p>
          <pre class="code-block"># 1. Auto-detect stack &amp; generate openremedy.yaml + CI workflow
openremedy init --repo .

# 2. Verify corporate proxy, Root CA, Git/SCM tokens, scanners &amp; LLM
openremedy doctor --repo .

# 3. Run in Audit-Only Shadow Mode first (0 PRs opened, executive Markdown report)
openremedy remediate --repo . --reports-dir ./openremedy-reports \\
  --shadow-mode --shadow-report shadow-readiness.md</pre>
          <p style="font-size:13px;color:var(--muted);">Drop Trivy, SARIF (CodeQL), Checkov, Semgrep, OSV-Scanner, Grype, Gitleaks, Prowler, Spectral, or OCSF reports into <code>--reports-dir</code> — formats are auto-detected.</p>
        </div>

        <div id="doc-exec" class="doc-sec">
          <h2 style="margin-top:0;">2. C-Level Exec View &amp; Crown Jewels</h2>
          <p style="color:var(--ink-2);">Tag business-critical apps, APIs, containers, and cloud accounts as <strong>Tier-0 Crown Jewels</strong> or <strong>Tier-1 Mission Critical</strong> in the <strong>Crown Jewels</strong> tab or CLI:</p>
          <pre class="code-block">openremedy crown-jewel add \\
  --asset https://github.com/org/payments-checkout \\
  --name "Payments Checkout API" --tier tier_0 \\
  --attr internet-facing --attr pci-dss --owner vp-payments@company.com</pre>
          <p style="font-size:13px;color:var(--muted);">Tagged Crown Jewels automatically enforce mandatory <strong>Auto-Draft PRs</strong>, tighter SLA deadlines (24h KEV / 48h Critical), Toxic Combination prioritization, and 1-click printable Board PDF briefs (<code>openremedy executive-brief</code>).</p>
        </div>

        <div id="doc-warroom" class="doc-sec">
          <h2 style="margin-top:0;">3. War Room &amp; Canary Fleet Campaigns</h2>
          <p style="color:var(--ink-2);">Use the dedicated <strong>War Room</strong> tab to search any CVE ID, package, app, API, cloud rule, or zero-day across your fleet and launch a Canary-first Fleet Campaign in 1 click:</p>
          <pre class="code-block"># Discover all active GitHub Org / GitLab Group repos into a Wave-0 Canary manifest
openremedy discover --github-org your-org --canary-count 2 --wave-size 10 --out fleet-campaign.yaml

# Query instant exposure &amp; generate emergency campaign YAML
openremedy zero-day --query CVE-2024 --db openremedy.db --campaign-out zeroday.yaml</pre>
        </div>

        <div id="doc-graph" class="doc-sec">
          <h2 style="margin-top:0;">4. Dependency Graph &amp; Suggested Draft PRs</h2>
          <p style="color:var(--ink-2);">Open <strong>Dependency Graph</strong> for two clean views (with a Light Isometric / Dark Factory toggle):</p>
          <ul style="color:var(--ink-2);font-size:13px;">
            <li><strong>Fleet Flow (Expand / Collapse):</strong> Starts collapsed cleanly (<code>01 INGEST</code> &rarr; <code>02 ORCHESTRATOR</code> &rarr; <code>03 ASSETS</code>); click any 3D asset cube to expand only its Draft PR tray and impacted dependency rings.</li>
            <li><strong>Focused Draft PR Flow:</strong> Isolates a single PR (<code>01 VULN / DRAFT PR</code> &rarr; <code>02 TARGET ASSET</code> &rarr; <code>03 AFFECTED DEPS</code> &rarr; <code>04 CO-FIX / MERGE</code>) with the live <strong>Draft PR Diff</strong>, <strong>Impact &amp; Co-Fixes</strong>, and copyable <strong>Mermaid Evidence</strong> tabs on the right.</li>
          </ul>
        </div>

        <div id="doc-connectors" class="doc-sec">
          <h2 style="margin-top:0;">5. Enterprise Connectors, Commercial Scanners &amp; Proxy/CA</h2>
          <p style="color:var(--ink-2);">Use the <strong>Connectors</strong> tab to add, edit, enable/disable, and test Wiz, Qualys, Tenable, Traceable AI, Akamai API, Splunk HEC, Datadog, Elastic, ServiceNow, Jira, Teams, Slack, PagerDuty, or local Ollama — secrets stay safely in environment variables.</p>
          <pre class="code-block"># Zero-code commercial scanner YAML mapper example
openremedy remediate --repo . \\
  --mapper examples/mappers/wiz.yaml --mapped-report wiz-issues.json --dry-run</pre>
        </div>

        <div id="doc-rbac" class="doc-sec">
          <h2 style="margin-top:0;">6. OIDC Reverse-Proxy RBAC, Audit Log &amp; Time-Bound Waivers</h2>
          <p style="color:var(--ink-2);">Deploy <code>openremedy serve</code> behind Okta / Entra ID / oauth2-proxy with <code>OPENREMEDY_OIDC_ENABLED=true</code> to enforce <code>viewer</code>, <code>operator</code>, and <code>admin</code> roles. Every mutation is visible live inside <strong>Policy &amp; Guardrails</strong> (<code>GET /api/v1/audit</code>).</p>
          <pre class="code-block">openremedy waiver create --cve CVE-2024-35195 --repo org/service \\
  --approved-by ciso@company.com --expires-days 14 --reason "WAF mitigated"</pre>
        </div>
      </div>
    </div>
    """
