"""Self-contained, XSS-safe, interactive HTML Control Plane UI for OpenRemedy."""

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
    if "/pull/" in pr_url:
        return f"PR #{pr_url.rsplit('/pull/', 1)[-1]}"
    if "/merge_requests/" in pr_url:
        return f"MR !{pr_url.rsplit('/merge_requests/', 1)[-1]}"
    return pr_url[:36] + ("…" if len(pr_url) > 36 else "")


def render_dashboard_html(
    metrics: dict[str, Any],
    jobs: list[dict[str, Any]],
    prs: list[dict[str, Any]],
    max_open_prs_per_repo: int = 3,
) -> str:
    esc = html.escape

    risk_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for p in prs:
        rk = str(p.get("risk_level") or "low").lower()
        if rk in risk_counts:
            risk_counts[rk] += 1
    total_prs = max(len(prs), 1)

    job_rows = "\n".join(
        f"<tr>"
        f"<td><code class='mono'>{esc(str(j['id']))}</code></td>"
        f"<td class='repo-cell'>{esc(str(j['repo_url']))}</td>"
        f"<td><span class='pill muted'>{esc(str(j['source']))}</span></td>"
        f"<td><span class='pill status-{esc(str(j['status']))}'>{esc(str(j['status']).upper())}</span></td>"
        f"<td class='num'>{int(j['findings_count'])}</td>"
        f"<td class='num'>{int(j['prs_opened'])}</td>"
        f"<td class='muted-txt'>{esc(str(j['created_at'])[:19].replace('T', ' '))} UTC</td>"
        f"</tr>"
        for j in jobs
    ) or "<tr><td colspan='7' class='empty-row'>No remediation jobs recorded yet. Click <strong>+ Trigger Remediation Job</strong> to enqueue one.</td></tr>"

    pr_rows_list: list[str] = []
    for idx, p in enumerate(prs):
        risk = str(p.get("risk_level") or "low").lower()
        domain = str(p.get("domain") or "unknown").lower()
        outcome = str(p.get("outcome") or "open").lower()
        is_draft = bool(p.get("draft", False))
        pr_url = str(p.get("pr_url") or "")
        imp = p.get("impact") if isinstance(p.get("impact"), dict) else {}
        change_type = str(imp.get("change_type") or f"{domain.upper()} remediation")
        n_conflicts = len(imp.get("peer_conflicts") or [])
        n_warnings = len(imp.get("runtime_warnings") or [])
        n_calls = len(imp.get("code_call_sites") or [])

        hint_parts: list[str] = []
        if n_conflicts:
            hint_parts.append(f"{n_conflicts} peer conflict{'s' if n_conflicts != 1 else ''}")
        if n_warnings:
            hint_parts.append(f"{n_warnings} runtime warning{'s' if n_warnings != 1 else ''}")
        if n_calls:
            hint_parts.append(f"{n_calls} call-site{'s' if n_calls != 1 else ''}")
        hint_html = (
            f"<div class='row-hint'>{esc(' · '.join(hint_parts))}</div>"
            if hint_parts
            else "<div class='row-hint muted-txt'>Verified cleanly · click to inspect details</div>"
        )

        draft_pill = " <span class='pill draft'>DRAFT</span>" if is_draft else ""
        outcome_label = {
            "open": "OPEN",
            "merged": "MERGED",
            "merged_as_is": "MERGED",
            "merged_with_edits": "MERGED (EDITED)",
            "closed_rejected": "REJECTED / VEX",
        }.get(outcome, outcome.upper())

        if pr_url.startswith(("http://", "https://")):
            url_cell = (
                f"<a class='pr-link' href='{esc(pr_url)}' target='_blank' rel='noopener noreferrer' "
                f"title='{esc(pr_url)}' onclick='event.stopPropagation()'>"
                f"{esc(_short_pr_label(pr_url))} &#8599;</a>"
            )
        else:
            url_cell = f"<code class='mono'>{esc(_short_pr_label(pr_url))}</code>"

        search_blob = f"{p['fix_unit_id']} {p['repo_url']} {pr_url} {change_type} {domain} {risk}".lower()
        pr_rows_list.append(
            f"<tr class='pr-row' data-idx='{idx}' data-risk='{esc(risk)}' data-domain='{esc(domain)}' "
            f"data-outcome='{esc(outcome)}' data-search='{esc(search_blob)}' onclick='openImpact({idx})'>"
            f"<td>"
            f"  <div class='fu-id'><code class='mono'>{esc(str(p['fix_unit_id']))}</code></div>"
            f"  <div class='fu-change'>{esc(change_type)}</div>"
            f"  <div class='fu-repo'>{esc(str(p['repo_url']))}</div>"
            f"</td>"
            f"<td><span class='pill dom-{esc(domain)}'>{esc(domain.upper())}</span></td>"
            f"<td>"
            f"  <div><span class='pill risk-{esc(risk)}'>{esc(risk.upper())}</span>{draft_pill}</div>"
            f"  {hint_html}"
            f"</td>"
            f"<td><span class='pill sev-{esc(str(p['severity']).lower())}'>{esc(str(p['severity']).upper())}</span></td>"
            f"<td><span class='pill status-{esc(outcome)}'>{esc(outcome_label)}</span></td>"
            f"<td>{url_cell}</td>"
            f"<td style='text-align:right;'><button class='btn-inspect' type='button' onclick='event.stopPropagation();openImpact({idx})'>Inspect Impact &rarr;</button></td>"
            f"</tr>"
        )

    pr_rows = "\n".join(pr_rows_list) or (
        "<tr><td colspan='7' class='empty-row'>No tracked pull requests yet. Run <code>openremedy remediate</code> or enqueue a job.</td></tr>"
    )
    prs_json = _safe_json_for_script(prs)
    merge_pct = round(float(metrics.get("pr_merge_rate", 0.0)) * 100.0, 1)

    pct_crit = round(risk_counts["critical"] * 100 / total_prs, 1)
    pct_high = round(risk_counts["high"] * 100 / total_prs, 1)
    pct_med = round(risk_counts["medium"] * 100 / total_prs, 1)
    pct_low = max(0.0, round(100.0 - pct_crit - pct_high - pct_med, 1)) if prs else 0.0

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>OpenRemedy Control Plane v{esc(__version__)}</title>
  <style>
    :root {{
      --bg: #070d19;
      --surface: #0f172a;
      --surface-2: #162038;
      --border: #22304d;
      --border-strong: #33476e;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --accent-2: #818cf8;
      --green: #4ade80;
      --amber: #fbbf24;
      --orange: #fb923c;
      --red: #f87171;
      --purple: #c084fc;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
      margin: 0;
      background: radial-gradient(1200px 600px at 15% -10%, rgba(56,189,248,0.12), transparent 60%),
                  radial-gradient(900px 500px at 90% -15%, rgba(129,140,248,0.12), transparent 55%),
                  var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    header {{
      position: sticky; top: 0; z-index: 30;
      background: rgba(11, 18, 34, 0.88);
      backdrop-filter: blur(12px);
      border-bottom: 1px solid var(--border);
      padding: 0.85rem 2rem;
      display: flex; justify-content: space-between; align-items: center; gap: 1rem;
    }}
    .brand {{ display: flex; align-items: center; gap: 0.75rem; }}
    .brand-logo {{
      width: 34px; height: 34px; border-radius: 9px;
      background: linear-gradient(135deg, #0284c7, #6366f1);
      display: grid; place-items: center;
      box-shadow: 0 4px 16px rgba(56,189,248,0.28);
    }}
    .brand-title {{ font-size: 1.05rem; font-weight: 700; letter-spacing: -0.01em; }}
    .brand-sub {{ font-size: 0.75rem; color: var(--muted); }}
    .ver-pill {{
      background: rgba(56,189,248,0.14); color: var(--accent);
      border: 1px solid rgba(56,189,248,0.3);
      padding: 0.12rem 0.5rem; border-radius: 999px; font-size: 0.72rem; font-weight: 600;
      margin-left: 0.4rem;
    }}
    .live-dot {{
      display: inline-flex; align-items: center; gap: 0.4rem;
      font-size: 0.76rem; color: #86efac;
      background: rgba(20,83,45,0.45); border: 1px solid rgba(74,222,128,0.3);
      padding: 0.25rem 0.65rem; border-radius: 999px;
    }}
    .live-dot::before {{
      content: ""; width: 7px; height: 7px; border-radius: 50%; background: var(--green);
      box-shadow: 0 0 8px var(--green);
    }}
    .header-actions {{ display: flex; align-items: center; gap: 0.65rem; flex-wrap: wrap; }}
    .btn-primary {{
      background: linear-gradient(135deg, #0284c7, #4f46e5);
      color: #fff; border: none; border-radius: 8px;
      padding: 0.45rem 0.9rem; font-size: 0.82rem; font-weight: 600; cursor: pointer;
      box-shadow: 0 4px 14px rgba(79,70,229,0.3);
    }}
    .btn-primary:hover {{ filter: brightness(1.1); }}
    .btn-outline {{
      background: rgba(15,23,42,0.8); color: var(--text);
      border: 1px solid var(--border-strong); border-radius: 8px;
      padding: 0.4rem 0.75rem; font-size: 0.8rem; text-decoration: none; cursor: pointer;
    }}
    .btn-outline:hover {{ border-color: var(--accent); color: var(--accent); }}
    main {{ max-width: 1380px; margin: 1.4rem auto; padding: 0 1.75rem 3.5rem; }}

    /* Pipeline Banner */
    .pipeline-card {{
      background: linear-gradient(180deg, rgba(22,32,56,0.85), rgba(15,23,42,0.92));
      border: 1px solid var(--border); border-radius: 14px;
      padding: 1.15rem 1.35rem; margin-bottom: 1.35rem;
    }}
    .pipeline-top {{ display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 0.5rem; margin-bottom: 0.85rem; }}
    .pipeline-top h1 {{ margin: 0; font-size: 1.08rem; font-weight: 700; color: #f8fafc; }}
    .pipeline-top p {{ margin: 0.15rem 0 0; font-size: 0.82rem; color: var(--muted); }}
    .steps {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 0.65rem; }}
    .step {{
      background: rgba(7,13,25,0.6); border: 1px solid var(--border);
      border-radius: 10px; padding: 0.65rem 0.8rem;
    }}
    .step-num {{
      display: inline-block; width: 20px; height: 20px; line-height: 20px; text-align: center;
      border-radius: 6px; font-size: 0.72rem; font-weight: 700;
      background: rgba(56,189,248,0.18); color: var(--accent); margin-right: 0.4rem;
    }}
    .step-title {{ font-size: 0.82rem; font-weight: 600; color: #f1f5f9; }}
    .step-desc {{ font-size: 0.75rem; color: var(--muted); margin-top: 0.25rem; }}

    /* KPI Grid */
    .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(185px, 1fr)); gap: 0.9rem; margin-bottom: 1.15rem; }}
    .kpi {{
      background: var(--surface); border: 1px solid var(--border);
      border-radius: 12px; padding: 1rem 1.1rem; position: relative; overflow: hidden;
    }}
    .kpi::before {{ content: ""; position: absolute; top: 0; left: 0; right: 0; height: 3px; background: var(--accent); }}
    .kpi.warn::before {{ background: linear-gradient(90deg, var(--red), var(--orange)); }}
    .kpi.purple::before {{ background: var(--purple); }}
    .kpi.good::before {{ background: var(--green); }}
    .kpi-label {{ font-size: 0.72rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; font-weight: 600; }}
    .kpi-val {{ font-size: 1.8rem; font-weight: 800; margin: 0.2rem 0 0.15rem; color: #f8fafc; }}
    .kpi.warn .kpi-val {{ color: var(--orange); }}
    .kpi.purple .kpi-val {{ color: var(--purple); }}
    .kpi.good .kpi-val {{ color: var(--green); }}
    .kpi-sub {{ font-size: 0.74rem; color: var(--muted); }}

    /* Risk Distribution Bar */
    .dist-card {{
      background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
      padding: 0.85rem 1.1rem; margin-bottom: 1.35rem;
      display: flex; align-items: center; gap: 1.25rem; flex-wrap: wrap;
    }}
    .dist-title {{ font-size: 0.78rem; font-weight: 600; color: #cbd5e1; white-space: nowrap; }}
    .dist-bar {{
      flex: 1; min-width: 200px; height: 10px; border-radius: 999px;
      background: #1e293b; overflow: hidden; display: flex;
    }}
    .seg-crit {{ background: #ef4444; }}
    .seg-high {{ background: #f97316; }}
    .seg-med {{ background: #eab308; }}
    .seg-low {{ background: #22c55e; }}
    .dist-legend {{ display: flex; gap: 0.9rem; flex-wrap: wrap; font-size: 0.76rem; color: var(--muted); }}
    .dot {{ display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 0.3rem; }}

    /* Tabs */
    .tabs {{ display: flex; gap: 0.4rem; border-bottom: 1px solid var(--border); margin-bottom: 1.15rem; flex-wrap: wrap; }}
    .tab-btn {{
      background: transparent; border: none; border-bottom: 2px solid transparent;
      color: var(--muted); padding: 0.65rem 1rem; font-size: 0.86rem; font-weight: 600;
      cursor: pointer; transition: color 0.15s, border-color 0.15s;
    }}
    .tab-btn:hover {{ color: #f8fafc; }}
    .tab-btn.active {{ color: var(--accent); border-bottom-color: var(--accent); }}
    .tab-panel {{ display: none; }}
    .tab-panel.active {{ display: block; }}

    /* Section Headers & Filters */
    .panel-head {{ margin-bottom: 0.9rem; }}
    .panel-head h2 {{ margin: 0; font-size: 1.05rem; color: #f8fafc; }}
    .panel-head p {{ margin: 0.2rem 0 0; font-size: 0.82rem; color: var(--muted); }}
    .chips {{ display: flex; gap: 0.45rem; flex-wrap: wrap; margin-bottom: 0.75rem; }}
    .chip {{
      background: var(--surface); color: var(--muted); border: 1px solid var(--border);
      border-radius: 999px; padding: 0.3rem 0.75rem; font-size: 0.76rem; font-weight: 600; cursor: pointer;
    }}
    .chip:hover {{ border-color: var(--border-strong); color: #f8fafc; }}
    .chip.active {{ background: rgba(56,189,248,0.16); color: var(--accent); border-color: var(--accent); }}
    .toolbar {{ display: flex; flex-wrap: wrap; gap: 0.6rem; margin-bottom: 0.9rem; }}
    input, select {{
      background: var(--surface); color: var(--text);
      border: 1px solid var(--border-strong); border-radius: 8px;
      padding: 0.5rem 0.75rem; font-size: 0.84rem;
    }}
    input:focus, select:focus {{ outline: none; border-color: var(--accent); }}
    input[type="search"] {{ min-width: 260px; flex: 1; }}

    /* Table */
    .table-wrap {{
      background: var(--surface); border: 1px solid var(--border);
      border-radius: 12px; overflow-x: auto;
    }}
    table {{ width: 100%; border-collapse: collapse; }}
    th, td {{ padding: 0.75rem 0.95rem; text-align: left; border-bottom: 1px solid rgba(34,48,77,0.7); font-size: 0.84rem; vertical-align: middle; }}
    th {{ background: rgba(7,13,25,0.65); color: var(--muted); font-size: 0.74rem; text-transform: uppercase; letter-spacing: 0.05em; font-weight: 600; }}
    tr.pr-row {{ cursor: pointer; transition: background 0.12s; }}
    tr.pr-row:hover {{ background: var(--surface-2); }}
    tr:last-child td {{ border-bottom: none; }}
    .fu-id {{ font-weight: 700; color: #f8fafc; }}
    .fu-change {{ font-size: 0.82rem; color: #cbd5e1; margin-top: 0.1rem; }}
    .fu-repo {{ font-size: 0.73rem; color: var(--muted); margin-top: 0.08rem; }}
    .row-hint {{ font-size: 0.74rem; color: #cbd5e1; margin-top: 0.25rem; }}
    .muted-txt {{ color: var(--muted); }}
    .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.8rem; }}
    .num {{ font-variant-numeric: tabular-nums; font-weight: 600; }}
    .empty-row {{ text-align: center; padding: 2rem; color: var(--muted); }}

    /* Pills & Badges */
    .pill {{
      display: inline-block; padding: 0.16rem 0.55rem; border-radius: 999px;
      font-size: 0.71rem; font-weight: 700; letter-spacing: 0.03em;
      background: #1e293b; color: #cbd5e1;
    }}
    .pill.risk-critical, .pill.sev-critical {{ background: rgba(127,29,29,0.75); color: #fecaca; border: 1px solid rgba(248,113,113,0.45); }}
    .pill.risk-high, .pill.sev-high {{ background: rgba(124,45,18,0.75); color: #fed7aa; border: 1px solid rgba(251,146,60,0.45); }}
    .pill.risk-medium, .pill.sev-medium {{ background: rgba(113,63,18,0.75); color: #fef08a; border: 1px solid rgba(250,204,21,0.4); }}
    .pill.risk-low, .pill.sev-low {{ background: rgba(20,83,45,0.75); color: #bbf7d0; border: 1px solid rgba(74,222,128,0.4); }}
    .pill.draft {{ background: rgba(88,28,135,0.7); color: #e9d5ff; border: 1px solid rgba(192,132,252,0.45); margin-left: 0.25rem; }}
    .pill.dom-package {{ background: rgba(14,116,144,0.35); color: #67e8f9; }}
    .pill.dom-iac {{ background: rgba(67,56,202,0.35); color: #a5b4fc; }}
    .pill.dom-container {{ background: rgba(3,105,161,0.35); color: #7dd3fc; }}
    .pill.dom-code {{ background: rgba(109,40,217,0.35); color: #d8b4fe; }}
    .pill.status-open, .pill.status-queued, .pill.status-running {{ background: rgba(30,58,138,0.65); color: #bfdbfe; }}
    .pill.status-completed, .pill.status-merged, .pill.status-merged_as_is, .pill.status-merged_with_edits {{ background: rgba(20,83,45,0.7); color: #86efac; }}
    .pill.status-failed, .pill.status-closed_rejected {{ background: rgba(127,29,29,0.7); color: #fca5a5; }}
    .pr-link {{ color: var(--accent); font-weight: 600; text-decoration: none; white-space: nowrap; }}
    .pr-link:hover {{ text-decoration: underline; }}
    .btn-inspect {{
      background: rgba(56,189,248,0.14); color: var(--accent);
      border: 1px solid rgba(56,189,248,0.38); border-radius: 7px;
      padding: 0.35rem 0.7rem; font-size: 0.78rem; font-weight: 600; cursor: pointer; white-space: nowrap;
    }}
    .btn-inspect:hover {{ background: var(--accent); color: #070d19; }}

    /* Guardrails Grid */
    .guard-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 1rem; }}
    .guard-card {{
      background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 1.15rem;
    }}
    .guard-card h3 {{ margin: 0 0 0.35rem; font-size: 0.94rem; color: #f8fafc; }}
    .guard-card p {{ margin: 0; font-size: 0.82rem; color: var(--muted); }}

    /* Enqueue Panel */
    .enqueue-box {{
      display: none; background: var(--surface); border: 1px solid var(--accent);
      border-radius: 12px; padding: 1.1rem 1.25rem; margin-bottom: 1.25rem;
      box-shadow: 0 8px 30px rgba(2,132,199,0.16);
    }}
    .enqueue-box.open {{ display: block; }}
    .enqueue-help {{ font-size: 0.78rem; color: var(--muted); margin: 0 0 0.75rem; }}

    /* Impact Drawer */
    .drawer-backdrop {{
      display: none; position: fixed; inset: 0; background: rgba(2,6,23,0.78);
      backdrop-filter: blur(4px); z-index: 60; justify-content: flex-end;
    }}
    .drawer-backdrop.open {{ display: flex; }}
    .drawer {{
      width: min(760px, 96vw); height: 100%; overflow-y: auto;
      background: #0b1324; border-left: 1px solid var(--border-strong);
      padding: 1.5rem 1.75rem 2.5rem;
      box-shadow: -12px 0 40px rgba(0,0,0,0.55);
    }}
    .drawer-head {{
      display: flex; justify-content: space-between; align-items: flex-start; gap: 1rem;
      border-bottom: 1px solid var(--border); padding-bottom: 1rem; margin-bottom: 1rem;
    }}
    .drawer-title {{ font-size: 1.18rem; font-weight: 800; color: #f8fafc; }}
    .drawer-sub {{ font-size: 0.83rem; color: var(--muted); margin-top: 0.25rem; }}
    .stat-strip {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 0.6rem; margin-bottom: 1rem; }}
    .stat-mini {{
      background: var(--surface); border: 1px solid var(--border);
      border-radius: 9px; padding: 0.55rem 0.7rem;
    }}
    .stat-mini .lbl {{ font-size: 0.68rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }}
    .stat-mini .val {{ font-size: 1.15rem; font-weight: 800; color: #f8fafc; margin-top: 0.1rem; }}
    .d-card {{
      background: var(--surface); border: 1px solid var(--border);
      border-radius: 10px; padding: 0.9rem 1.05rem; margin-bottom: 0.85rem;
    }}
    .d-card.alert {{ background: rgba(69,10,10,0.65); border-color: rgba(248,113,113,0.5); }}
    .d-card.warn {{ background: rgba(69,26,3,0.45); border-color: rgba(251,146,60,0.42); }}
    .d-card.good {{ background: rgba(5,46,22,0.45); border-color: rgba(74,222,128,0.35); }}
    .d-card h3 {{ margin: 0 0 0.25rem; font-size: 0.82rem; text-transform: uppercase; letter-spacing: 0.05em; color: #cbd5e1; }}
    .d-card.alert h3 {{ color: #fca5a5; }}
    .d-card.warn h3 {{ color: #fdba74; }}
    .d-card.good h3 {{ color: #86efac; }}
    .d-card .desc {{ font-size: 0.75rem; color: var(--muted); margin: 0 0 0.55rem; }}
    .d-card ul {{ margin: 0; padding-left: 1.15rem; }}
    .d-card li {{ margin: 0.35rem 0; font-size: 0.84rem; color: #e2e8f0; }}
    .two-col {{ display: grid; grid-template-columns: 1fr 1fr; gap: 0.8rem; }}
    @media (max-width: 640px) {{ .two-col {{ grid-template-columns: 1fr; }} }}
    .check-row {{ display: flex; align-items: flex-start; gap: 0.55rem; margin: 0.45rem 0; font-size: 0.84rem; cursor: pointer; }}
    .check-row input[type="checkbox"] {{ width: 16px; height: 16px; margin-top: 2px; min-width: 16px; accent-color: var(--accent); }}
    .check-done {{ text-decoration: line-through; color: var(--muted); }}
    .progress-bar {{ height: 6px; border-radius: 999px; background: #1e293b; overflow: hidden; margin: 0.45rem 0 0.7rem; }}
    .progress-fill {{ height: 100%; background: linear-gradient(90deg, #38bdf8, #4ade80); width: 0%; transition: width 0.2s; }}
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <div class="brand-logo" aria-hidden="true">
        <svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="#ffffff" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
          <path d="m9 12 2 2 4-4"/>
        </svg>
      </div>
      <div>
        <div class="brand-title">OpenRemedy Control Plane <span class="ver-pill">v{esc(__version__)}</span></div>
        <div class="brand-sub">Verification-Gated Vulnerability Remediation &amp; Pre-PR Blast Radius Analysis</div>
      </div>
    </div>
    <div class="header-actions">
      <span class="live-dot">Control Plane Online</span>
      <button class="btn-primary" type="button" onclick="toggleEnqueue()">+ Trigger Remediation Job</button>
      <a class="btn-outline" href="/docs">API /docs</a>
      <a class="btn-outline" href="/metrics">Prometheus</a>
    </div>
  </header>

  <main>
    <div id="enqueue-box" class="enqueue-box">
      <div style="font-weight:700;margin-bottom:0.2rem;">Enqueue Asynchronous Remediation Job</div>
      <p class="enqueue-help">
        Submits a repository job to <code>POST /api/v1/jobs</code> for background <code>openremedy worker</code> execution.
        Rate-limited automatically to at most <strong>{int(max_open_prs_per_repo)} open PR(s)</strong> per repository.
      </p>
      <div style="display:flex;gap:0.6rem;flex-wrap:wrap;align-items:center;">
        <input id="eq-repo" placeholder="https://github.com/org/service-repo" style="flex:1;min-width:260px;" />
        <input id="eq-source" value="ui:manual" style="max-width:150px;" />
        <button class="btn-primary" type="button" onclick="submitJob()">Queue Job</button>
        <button class="btn-outline" type="button" onclick="toggleEnqueue()">Cancel</button>
        <span id="eq-status" style="font-size:0.82rem;color:var(--accent);"></span>
      </div>
    </div>

    <section class="pipeline-card">
      <div class="pipeline-top">
        <div>
          <h1>How OpenRemedy Protects Production Systems</h1>
          <p>Every candidate fix passes offline dependency &amp; runtime impact analysis before opening a PR—so developers see exactly what could break before merging.</p>
        </div>
      </div>
      <div class="steps">
        <div class="step">
          <div><span class="step-num">1</span><span class="step-title">Multi-Scanner Ingest</span></div>
          <div class="step-desc">Normalizes Trivy, Checkov, Semgrep, Grype &amp; CodeQL SARIF into deduplicated FixUnits.</div>
        </div>
        <div class="step">
          <div><span class="step-num">2</span><span class="step-title">Reachability &amp; VEX</span></div>
          <div class="step-desc">Filters suppressed CVEs (OpenVEX/CycloneDX) and prioritizes reachable call-paths.</div>
        </div>
        <div class="step">
          <div><span class="step-num">3</span><span class="step-title">Sandbox Verification</span></div>
          <div class="step-desc">Enforces anti-cheat guards, runs builds/tests, and verifies post-patch vulnerability clearance.</div>
        </div>
        <div class="step">
          <div><span class="step-num">4</span><span class="step-title">Blast Radius Analysis</span></div>
          <div class="step-desc">Detects peer conflicts, AST call-sites, Dockerfile/K8s/Terraform side-effects &amp; catalog consumers.</div>
        </div>
        <div class="step">
          <div><span class="step-num">5</span><span class="step-title">Auto-Draft &amp; Review</span></div>
          <div class="step-desc">Opens CRITICAL/HIGH/MEDIUM PRs as Drafts with a tailored Pre-Merge Review Checklist.</div>
        </div>
      </div>
    </section>

    <div class="kpi-grid">
      <div class="kpi">
        <div class="kpi-label">Open Remediation PRs</div>
        <div class="kpi-val">{int(metrics['open_prs'])}</div>
        <div class="kpi-sub">Active PRs awaiting human review</div>
      </div>
      <div class="kpi warn">
        <div class="kpi-label">High / Critical Blast Risk</div>
        <div class="kpi-val">{int(metrics.get('high_risk_prs', 0))}</div>
        <div class="kpi-sub">Peer conflicts or runtime side-effects</div>
      </div>
      <div class="kpi purple">
        <div class="kpi-label">Auto-Drafted PRs</div>
        <div class="kpi-val">{int(metrics.get('draft_prs', 0))}</div>
        <div class="kpi-sub">Protected by <code>auto_draft_min_risk: medium</code></div>
      </div>
      <div class="kpi good">
        <div class="kpi-label">Merged PRs &amp; Rate</div>
        <div class="kpi-val">{int(metrics['merged_prs'])} <span style="font-size:1rem;font-weight:600;">({merge_pct}%)</span></div>
        <div class="kpi-sub">Promoted into Fix-Memory RAG</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">VEX Suppressed</div>
        <div class="kpi-val">{int(metrics['vex_suppressed_total'])}</div>
        <div class="kpi-sub">Noise eliminated via OpenVEX</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Pipeline Jobs Run</div>
        <div class="kpi-val">{int(metrics['jobs_total'])}</div>
        <div class="kpi-sub">Webhook, CI &amp; manual dispatches</div>
      </div>
    </div>

    <div class="dist-card">
      <div class="dist-title">Blast Radius Risk Distribution ({len(prs)} PRs)</div>
      <div class="dist-bar" aria-label="Blast radius distribution">
        <div class="seg-crit" style="width:{pct_crit}%" title="CRITICAL: {risk_counts['critical']}"></div>
        <div class="seg-high" style="width:{pct_high}%" title="HIGH: {risk_counts['high']}"></div>
        <div class="seg-med" style="width:{pct_med}%" title="MEDIUM: {risk_counts['medium']}"></div>
        <div class="seg-low" style="width:{pct_low}%" title="LOW: {risk_counts['low']}"></div>
      </div>
      <div class="dist-legend">
        <span><i class="dot" style="background:#ef4444;"></i>CRITICAL: <strong>{risk_counts['critical']}</strong></span>
        <span><i class="dot" style="background:#f97316;"></i>HIGH: <strong>{risk_counts['high']}</strong></span>
        <span><i class="dot" style="background:#eab308;"></i>MEDIUM: <strong>{risk_counts['medium']}</strong></span>
        <span><i class="dot" style="background:#22c55e;"></i>LOW: <strong>{risk_counts['low']}</strong></span>
      </div>
    </div>

    <div class="tabs" role="tablist">
      <button class="tab-btn active" type="button" data-tab="prs" onclick="switchTab('prs')">Pull Requests &amp; Blast Radius ({len(prs)})</button>
      <button class="tab-btn" type="button" data-tab="jobs" onclick="switchTab('jobs')">Remediation Jobs ({len(jobs)})</button>
      <button class="tab-btn" type="button" data-tab="policy" onclick="switchTab('policy')">Safety Guardrails &amp; Policy</button>
    </div>

    <section id="tab-prs" class="tab-panel active">
      <div class="panel-head">
        <h2>Tracked Pull Requests &amp; Pre-Merge Blast Radius Explorer</h2>
        <p>Click any row or <strong>Inspect Impact &rarr;</strong> to review affected dependencies, peer version conflicts, code call-sites, runtime side-effects, blind spots, and the interactive merge checklist.</p>
      </div>
      <div class="chips">
        <button class="chip active" type="button" data-chip-risk="" onclick="setRiskChip('')">All ({len(prs)})</button>
        <button class="chip" type="button" data-chip-risk="critical" onclick="setRiskChip('critical')">CRITICAL ({risk_counts['critical']})</button>
        <button class="chip" type="button" data-chip-risk="high" onclick="setRiskChip('high')">HIGH ({risk_counts['high']})</button>
        <button class="chip" type="button" data-chip-risk="medium" onclick="setRiskChip('medium')">MEDIUM ({risk_counts['medium']})</button>
        <button class="chip" type="button" data-chip-risk="low" onclick="setRiskChip('low')">LOW ({risk_counts['low']})</button>
      </div>
      <div class="toolbar">
        <input id="f-search" type="search" placeholder="Search by FixUnit, package, file, repository, or PR #..." oninput="filterPRs()" />
        <select id="f-domain" onchange="filterPRs()">
          <option value="">All Security Domains</option>
          <option value="package">Package (SCA)</option>
          <option value="container">Container (Dockerfile)</option>
          <option value="code">Code (SAST)</option>
          <option value="iac">IaC (Terraform / K8s)</option>
        </select>
        <select id="f-outcome" onchange="filterPRs()">
          <option value="">All PR Outcomes</option>
          <option value="open">Open</option>
          <option value="merged">Merged</option>
          <option value="closed_rejected">Closed / VEX</option>
        </select>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>FixUnit &amp; Change Summary</th>
              <th>Domain</th>
              <th>Blast Radius &amp; Risks</th>
              <th>CVE Sev</th>
              <th>Outcome</th>
              <th>PR Link</th>
              <th style="text-align:right;">Review</th>
            </tr>
          </thead>
          <tbody id="pr-tbody">{pr_rows}</tbody>
        </table>
      </div>
    </section>

    <section id="tab-jobs" class="tab-panel">
      <div class="panel-head">
        <h2>Recent Remediation Pipeline Jobs</h2>
        <p>Jobs triggered by GitHub/GitLab webhooks, CI workflows, or the Control Plane API and executed asynchronously by <code>openremedy worker</code>.</p>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>Job ID</th><th>Repository</th><th>Trigger Source</th><th>Status</th><th>Findings</th><th>PRs Opened</th><th>Created</th></tr>
          </thead>
          <tbody>{job_rows}</tbody>
        </table>
      </div>
    </section>

    <section id="tab-policy" class="tab-panel">
      <div class="panel-head">
        <h2>Active Production Safety Guardrails</h2>
        <p>OpenRemedy enforces defense-in-depth guardrails so automated remediation speeds up patching without destabilizing production services.</p>
      </div>
      <div class="guard-grid">
        <div class="guard-card">
          <h3>1. Auto-Draft High-Impact Gate</h3>
          <p>By default (<code>auto_draft_min_risk: medium</code>), every <strong>CRITICAL</strong>, <strong>HIGH</strong>, and <strong>MEDIUM</strong> blast-radius PR opens as a <strong>Draft PR</strong> so breaking upgrades or runtime hardening cannot be merged accidentally.</p>
        </div>
        <div class="guard-card">
          <h3>2. Offline-First Dependency &amp; Runtime Impact</h3>
          <p>Analyzes local lockfiles, sibling peer constraints (e.g., <code>requests &lt; 2.31</code> vs <code>urllib3 2.x</code>), Python/JS/Java/Go call-sites, Dockerfile/K8s/Terraform side-effects, and Backstage service consumers with zero external network calls.</p>
        </div>
        <div class="guard-card">
          <h3>3. Transparent Verified vs. Blind Spots</h3>
          <p>Every PR explicitly separates what OpenRemedy verified locally (policy guard, build, unit tests, rescan) from what it did <em>not</em> execute (live staging traffic, external consumers, cloud <code>terraform plan</code>).</p>
        </div>
        <div class="guard-card">
          <h3>4. Anti-Cheat &amp; Secret Redaction</h3>
          <p><code>PatchPolicyGuard</code> rejects inline scanner suppressions (<code># nosec</code>, <code>nosemgrep</code>), deleted test assertions, CI edits, and hardcoded secrets. All LLM prompts and logs are scrubbed prior to dispatch.</p>
        </div>
        <div class="guard-card">
          <h3>5. Per-Repo PR Rate Limiting</h3>
          <p>Caps concurrent open remediation PRs per repository (default <strong>{int(max_open_prs_per_repo)}</strong> via control plane or <code>max_prs_per_run</code> in <code>openremedy.yaml</code>) to eliminate alert fatigue and PR floods.</p>
        </div>
        <div class="guard-card">
          <h3>6. Closed-Loop Fix-Memory &amp; OpenVEX</h3>
          <p>Human-merged PRs are promoted into <code>FixMemoryStore</code> to improve future fixes. Closed PRs with dismissal reasons automatically emit signed-ready <strong>OpenVEX v0.2.0</strong> <code>not_affected</code> statements.</p>
        </div>
      </div>
    </section>
  </main>

  <div id="impact-drawer" class="drawer-backdrop" onclick="if(event.target===this)closeImpact()">
    <div class="drawer" role="dialog" aria-modal="true" aria-labelledby="d-title">
      <div class="drawer-head">
        <div>
          <div id="d-badges" style="margin-bottom:0.4rem;"></div>
          <div id="d-title" class="drawer-title"></div>
          <div id="d-sub" class="drawer-sub"></div>
        </div>
        <div style="display:flex;gap:0.5rem;align-items:center;flex-shrink:0;">
          <a id="d-pr-link" class="btn-primary" href="#" target="_blank" rel="noopener noreferrer" style="display:none;text-decoration:none;white-space:nowrap;">Open PR &#8599;</a>
          <button class="btn-outline" type="button" onclick="closeImpact()" style="white-space:nowrap;">Close</button>
        </div>
      </div>
      <div id="d-body"></div>
    </div>
  </div>

  <script id="pr-data" type="application/json">{prs_json}</script>
  <script>
    const PRS = JSON.parse(document.getElementById('pr-data').textContent || '[]');
    let activeRiskFilter = '';

    function switchTab(name) {{
      document.querySelectorAll('.tab-btn').forEach((b) => b.classList.toggle('active', b.dataset.tab === name));
      document.querySelectorAll('.tab-panel').forEach((p) => p.classList.toggle('active', p.id === 'tab-' + name));
    }}

    function setRiskChip(risk) {{
      activeRiskFilter = risk;
      document.querySelectorAll('.chip').forEach((c) => c.classList.toggle('active', c.dataset.chipRisk === risk));
      filterPRs();
    }}

    function filterPRs() {{
      const q = (document.getElementById('f-search').value || '').toLowerCase();
      const dom = document.getElementById('f-domain').value;
      const out = document.getElementById('f-outcome').value;
      document.querySelectorAll('#pr-tbody tr.pr-row').forEach((tr) => {{
        const ok = (!q || tr.dataset.search.includes(q))
          && (!activeRiskFilter || tr.dataset.risk === activeRiskFilter)
          && (!dom || tr.dataset.domain === dom)
          && (!out || tr.dataset.outcome === out);
        tr.style.display = ok ? '' : 'none';
      }});
    }}

    function makePill(text, cls) {{
      const s = document.createElement('span');
      s.className = 'pill ' + cls;
      s.textContent = text;
      return s;
    }}

    function appendInlineCodeText(el, raw) {{
      const parts = String(raw).split('`');
      parts.forEach((seg, i) => {{
        if (!seg) return;
        if (i % 2 === 1) {{
          const code = document.createElement('code');
          code.className = 'mono';
          code.style.background = 'rgba(148,163,184,0.14)';
          code.style.padding = '0.08rem 0.32rem';
          code.style.borderRadius = '4px';
          code.style.color = '#e0f2fe';
          code.textContent = seg;
          el.appendChild(code);
        }} else {{
          el.appendChild(document.createTextNode(seg));
        }}
      }});
    }}

    function addCard(parent, title, desc, items, variant) {{
      if (!items || !items.length) return;
      const box = document.createElement('div');
      box.className = 'd-card' + (variant ? ' ' + variant : '');
      const h = document.createElement('h3');
      h.textContent = title;
      box.appendChild(h);
      if (desc) {{
        const p = document.createElement('p');
        p.className = 'desc';
        p.textContent = desc;
        box.appendChild(p);
      }}
      const ul = document.createElement('ul');
      items.forEach((txt) => {{
        const li = document.createElement('li');
        appendInlineCodeText(li, txt);
        ul.appendChild(li);
      }});
      box.appendChild(ul);
      parent.appendChild(box);
    }}

    function openImpact(idx) {{
      const pr = PRS[idx];
      if (!pr) return;
      const imp = pr.impact || {{}};
      const risk = String(pr.risk_level || imp.risk_level || 'low').toLowerCase();

      const badges = document.getElementById('d-badges');
      badges.textContent = '';
      badges.appendChild(makePill('BLAST RISK: ' + risk.toUpperCase(), 'risk-' + risk));
      badges.appendChild(document.createTextNode(' '));
      badges.appendChild(makePill(String(pr.domain || 'unknown').toUpperCase(), 'dom-' + String(pr.domain || 'unknown').toLowerCase()));
      if (pr.draft) {{
        badges.appendChild(makePill('AUTO-DRAFT PR', 'draft'));
      }}

      document.getElementById('d-title').textContent = pr.fix_unit_id + ' — ' + (imp.change_type || 'Security Remediation');
      document.getElementById('d-sub').textContent = (imp.summary ? imp.summary + ' · ' : '') + pr.repo_url;

      const linkEl = document.getElementById('d-pr-link');
      if (pr.pr_url && (pr.pr_url.startsWith('http://') || pr.pr_url.startsWith('https://'))) {{
        linkEl.href = pr.pr_url;
        linkEl.style.display = 'inline-block';
      }} else {{
        linkEl.style.display = 'none';
      }}

      const body = document.getElementById('d-body');
      body.textContent = '';

      // 5 Impact Summary Counters
      const strip = document.createElement('div');
      strip.className = 'stat-strip';
      const stats = [
        ['Peer Conflicts', (imp.peer_conflicts || []).length],
        ['Runtime Warnings', (imp.runtime_warnings || []).length],
        ['Code Call-Sites', (imp.code_call_sites || []).length],
        ['Linked Infra', (imp.related_infra_refs || []).length],
        ['Catalog Services', (imp.downstream_services || []).length],
      ];
      stats.forEach(([label, count]) => {{
        const c = document.createElement('div');
        c.className = 'stat-mini';
        const l = document.createElement('div');
        l.className = 'lbl';
        l.textContent = label;
        const v = document.createElement('div');
        v.className = 'val';
        v.textContent = String(count);
        if (label === 'Peer Conflicts' && count > 0) v.style.color = '#f87171';
        if (label === 'Runtime Warnings' && count > 0) v.style.color = '#fb923c';
        c.appendChild(l);
        c.appendChild(v);
        strip.appendChild(c);
      }});
      body.appendChild(strip);

      addCard(
        body,
        'Peer & Sibling Compatibility Conflicts',
        'Action required: merging this upgrade alone may violate sibling package version constraints in the same manifest.',
        imp.peer_conflicts,
        'alert'
      );
      addCard(
        body,
        'Potential Runtime & Breaking Effects',
        'Behavioral, container, or infrastructure side-effects inferred from the exact patch diff.',
        imp.runtime_warnings,
        'warn'
      );
      addCard(body, 'Parent & Dependent Packages', 'Packages in your lockfile/manifest that depend on or constrain this library.', imp.parent_dependencies, '');
      addCard(body, 'Impacted Code Call-Sites', 'Source files and line numbers directly importing or invoking the changed component.', imp.code_call_sites, '');
      addCard(body, 'Downstream Internal Modules (2-Hop)', 'Internal modules importing files that depend on the changed package.', imp.downstream_modules, '');
      addCard(body, 'Monorepo Sibling Manifests', 'Other manifests in this repository referencing the same dependency.', imp.sibling_manifests, '');
      addCard(body, 'Linked Infrastructure & Deployments', 'Related Compose, Kubernetes Services/Ingress, or Terraform modules referencing this target.', imp.related_infra_refs, '');
      addCard(body, 'Cross-Service Consumers (Catalog)', 'Services from Backstage catalog-info.yaml or asset-map.yaml linked to this component.', imp.downstream_services, '');

      // Side-by-side Verified vs Blind Spots
      const verified = imp.verified_checks || [];
      const blind = imp.blind_spots || [];
      if (verified.length || blind.length) {{
        const grid = document.createElement('div');
        grid.className = 'two-col';
        addCard(grid, 'Verified E2E by OpenRemedy', 'Executed automatically prior to PR creation.', verified, 'good');
        addCard(grid, 'Not Verified (Blind Spots)', 'Requires staging validation or human review before merge.', blind, 'warn');
        body.appendChild(grid);
      }}

      // Interactive Pre-Merge Review Checklist
      const checks = imp.review_checklist || [];
      if (checks.length) {{
        const box = document.createElement('div');
        box.className = 'd-card';
        const h = document.createElement('h3');
        h.textContent = 'Interactive Pre-Merge Developer Checklist';
        box.appendChild(h);
        const statusTxt = document.createElement('p');
        statusTxt.className = 'desc';
        statusTxt.textContent = '0 of ' + checks.length + ' review items confirmed';
        box.appendChild(statusTxt);
        const bar = document.createElement('div');
        bar.className = 'progress-bar';
        const fill = document.createElement('div');
        fill.className = 'progress-fill';
        bar.appendChild(fill);
        box.appendChild(bar);

        const updateProgress = () => {{
          const all = box.querySelectorAll('input[type="checkbox"]');
          let done = 0;
          all.forEach((cb) => {{
            if (cb.checked) done += 1;
            cb.nextSibling.className = cb.checked ? 'check-done' : '';
          }});
          statusTxt.textContent = done + ' of ' + all.length + ' review items confirmed';
          fill.style.width = Math.round((done / Math.max(all.length, 1)) * 100) + '%';
        }};

        checks.forEach((item) => {{
          const lbl = document.createElement('label');
          lbl.className = 'check-row';
          const cb = document.createElement('input');
          cb.type = 'checkbox';
          cb.addEventListener('change', updateProgress);
          const span = document.createElement('span');
          appendInlineCodeText(span, item);
          lbl.appendChild(cb);
          lbl.appendChild(span);
          box.appendChild(lbl);
        }});
        body.appendChild(box);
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

    // Allow deep-linking to a specific PR impact drawer via #inspect=<idx>
    if (window.location.hash.startsWith('#inspect=')) {{
      const idx = parseInt(window.location.hash.slice(9), 10);
      if (!Number.isNaN(idx) && idx >= 0 && idx < PRS.length) {{
        openImpact(idx);
      }}
    }}
  </script>
</body>
</html>"""
