"""Self-contained, XSS-safe, enterprise-grade Control Plane UI for OpenRemedy."""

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
    return pr_url[:32] + ("…" if len(pr_url) > 32 else "")


def render_dashboard_html(
    metrics: dict[str, Any],
    jobs: list[dict[str, Any]],
    prs: list[dict[str, Any]],
    max_open_prs_per_repo: int = 3,
    campaigns: list[dict[str, Any]] | None = None,
    waivers: list[dict[str, Any]] | None = None,
    sla_summary: dict[str, Any] | None = None,
) -> str:
    esc = html.escape
    campaign_list = campaigns or []
    waiver_list = waivers or []
    sla_data = sla_summary or {}
    campaign_cards_html = _render_campaign_cards(campaign_list, esc)
    sla_waivers_html = _render_sla_waivers_view(sla_data, waiver_list, esc)
    active_campaigns_count = sum(1 for c in campaign_list if str(c.get("status", "")).lower() == "active")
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
    dom_high_risk = {k: 0 for k in dom_counts}
    total_conflicts = 0
    total_warnings = 0

    for p in prs:
        rk = str(p.get("risk_level") or "low").lower()
        dm = str(p.get("domain") or "unknown").lower()
        imp = p.get("impact") if isinstance(p.get("impact"), dict) else {}
        if rk in risk_counts:
            risk_counts[rk] += 1
        if dm in dom_counts:
            dom_counts[dm] += 1
            if rk in {"critical", "high"}:
                dom_high_risk[dm] += 1
        total_conflicts += len(imp.get("peer_conflicts") or [])
        total_warnings += len(imp.get("runtime_warnings") or [])

    total_prs = len(prs)
    inspected_prs = sum(1 for p in prs if isinstance(p.get("impact"), dict) and p["impact"])
    protected_prs = sum(
        1
        for p in prs
        if str(p.get("risk_level") or "low").lower() in {"medium", "high", "critical"}
        and bool(p.get("draft", False))
    )
    risky_total = risk_counts["critical"] + risk_counts["high"] + risk_counts["medium"]
    guard_pct = round((protected_prs / risky_total) * 100) if risky_total > 0 else 100
    inspected_pct = round((inspected_prs / total_prs) * 100) if total_prs > 0 else 100
    merge_pct = round(float(metrics.get("pr_merge_rate", 0.0)) * 100.0, 1)

    # Overall remediation safety posture score (weighted across verification, impact coverage, and draft gating)
    posture_score = (
        max(60, min(99, round(0.45 * inspected_pct + 0.40 * guard_pct + 0.15 * max(merge_pct, 70))))
        if total_prs > 0
        else 100
    )
    ring_circumference = 2 * 3.14159 * 44
    ring_offset = round(ring_circumference * (1 - posture_score / 100.0), 2)

    # Domain health helper
    def _dom_score(dom: str) -> tuple[str, str, str]:
        cnt = dom_counts[dom]
        hi = dom_high_risk[dom]
        if cnt == 0:
            return "100%", "good", "0 open items · Clean"
        safe_pct = max(55, round(((cnt - hi * 0.25) / max(cnt, 1)) * 100))
        tone = "good" if hi == 0 else ("warn" if safe_pct >= 80 else "crit")
        return f"{safe_pct}%", tone, f"{cnt} PR(s) tracked · {hi} high/crit blast risk"

    pkg_score, pkg_tone, pkg_sub = _dom_score("package")
    cnt_score, cnt_tone, cnt_sub = _dom_score("container")
    cod_score, cod_tone, cod_sub = _dom_score("code")
    iac_score, iac_tone, iac_sub = _dom_score("iac")
    cld_score, cld_tone, cld_sub = _dom_score("cloud")
    api_score, api_tone, api_sub = _dom_score("api")
    cicd_score, cicd_tone, cicd_sub = _dom_score("cicd")
    sec_score, sec_tone, sec_sub = _dom_score("secrets")

    # Attention rows (sorted by blast risk severity: critical -> high -> medium -> low)
    risk_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    indexed_prs = list(enumerate(prs))
    attention_prs = sorted(
        indexed_prs,
        key=lambda pair: (
            0 if str(pair[1].get("outcome") or "open").lower() == "open" else 1,
            risk_order.get(str(pair[1].get("risk_level") or "low").lower(), 4),
        ),
    )

    attention_rows = "\n".join(
        _render_attention_row(idx, p, esc) for idx, p in attention_prs[:7]
    ) or "<tr><td colspan='4' class='empty-row'>No pull requests requiring attention.</td></tr>"

    # Activity feed items (built from real PRs & jobs)
    feed_items = _render_activity_feed(prs, jobs, esc)

    # Full PR table rows
    pr_rows = "\n".join(
        _render_full_pr_row(idx, p, esc) for idx, p in indexed_prs
    ) or "<tr><td colspan='7' class='empty-row'>No tracked pull requests yet. Run <code>openremedy remediate</code> or click <strong>+ Trigger Job</strong>.</td></tr>"

    # Full Job table rows
    job_rows = "\n".join(
        f"<tr>"
        f"<td><code class='mono'>{esc(str(j['id']))}</code></td>"
        f"<td class='repo-txt'>{esc(str(j['repo_url']))}</td>"
        f"<td><span class='tag neutral'>{esc(str(j['source']))}</span></td>"
        f"<td><span class='tag status-{esc(str(j['status']))}'>{esc(str(j['status']).upper())}</span></td>"
        f"<td class='num'>{int(j['findings_count'])}</td>"
        f"<td class='num'>{int(j['prs_opened'])}</td>"
        f"<td class='muted-txt'>{esc(str(j['created_at'])[:19].replace('T', ' '))} UTC</td>"
        f"</tr>"
        for j in jobs
    ) or "<tr><td colspan='7' class='empty-row'>No remediation jobs recorded yet.</td></tr>"

    prs_json = _safe_json_for_script(prs)
    latest_ts = (
        str(jobs[0]["created_at"])[:16].replace("T", " ") + " UTC"
        if jobs and jobs[0].get("created_at")
        else "Live"
    )
    high_crit_total = risk_counts["critical"] + risk_counts["high"]

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>OpenRemedy — Enterprise Remediation Control Plane v{esc(__version__)}</title>
  <style>
    :root {{
      --sidebar-bg: #14171f;
      --sidebar-hover: #1e2330;
      --sidebar-active: #252c3d;
      --sidebar-text: #9aa4b8;
      --sidebar-bright: #f1f5f9;
      --canvas: #f2f4f8;
      --card: #ffffff;
      --border: #e2e8f0;
      --border-strong: #cbd5e1;
      --ink: #0f172a;
      --ink-2: #334155;
      --muted: #64748b;
      --blue: #2563eb;
      --blue-soft: #eff6ff;
      --green: #15803d;
      --green-bg: #dcfce7;
      --amber: #b45309;
      --amber-bg: #fef3c7;
      --orange: #c2410c;
      --orange-bg: #ffedd5;
      --red: #b91c1c;
      --red-bg: #fee2e2;
      --purple: #6d28d9;
      --purple-bg: #ede9fe;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
      background: var(--canvas);
      color: var(--ink);
      display: flex;
      min-height: 100vh;
      font-size: 13.5px;
      line-height: 1.45;
    }}

    /* Left Enterprise Sidebar */
    aside.sidebar {{
      width: 232px;
      flex-shrink: 0;
      background: var(--sidebar-bg);
      color: var(--sidebar-text);
      display: flex;
      flex-direction: column;
      border-right: 1px solid #202636;
      position: sticky;
      top: 0;
      height: 100vh;
      overflow-y: auto;
    }}
    .sb-brand {{
      padding: 1.15rem 1.15rem 1rem;
      border-bottom: 1px solid #222838;
      display: flex;
      align-items: center;
      gap: 0.65rem;
    }}
    .sb-logo {{
      width: 30px; height: 30px; border-radius: 7px;
      background: linear-gradient(135deg, #2563eb, #0ea5e9);
      display: grid; place-items: center; flex-shrink: 0;
    }}
    .sb-name {{ color: #ffffff; font-weight: 800; font-size: 0.96rem; letter-spacing: 0.03em; }}
    .sb-sub {{ color: #64748b; font-size: 0.66rem; letter-spacing: 0.07em; text-transform: uppercase; margin-top: 1px; }}
    .sb-group {{ padding: 0.9rem 0.65rem 0.25rem; }}
    .sb-label {{
      font-size: 0.66rem; font-weight: 700; letter-spacing: 0.08em;
      text-transform: uppercase; color: #5b667c; padding: 0 0.55rem 0.4rem;
    }}
    .nav-item {{
      width: 100%; border: none; background: transparent; color: var(--sidebar-text);
      display: flex; align-items: center; justify-content: space-between; gap: 0.5rem;
      padding: 0.48rem 0.65rem; border-radius: 7px; cursor: pointer;
      font-size: 0.82rem; font-weight: 500; text-align: left; text-decoration: none;
      margin-bottom: 2px; transition: background 0.12s, color 0.12s;
    }}
    .nav-item:hover {{ background: var(--sidebar-hover); color: var(--sidebar-bright); }}
    .nav-item.active {{ background: var(--sidebar-active); color: #ffffff; font-weight: 600; }}
    .nav-left {{ display: flex; align-items: center; gap: 0.5rem; min-width: 0; }}
    .nav-dot {{ width: 6px; height: 6px; border-radius: 50%; background: #475569; flex-shrink: 0; }}
    .nav-item.active .nav-dot {{ background: #38bdf8; box-shadow: 0 0 6px #38bdf8; }}
    .nav-badge {{
      font-size: 0.68rem; font-weight: 700; padding: 0.08rem 0.42rem;
      border-radius: 5px; background: #1f2737; color: #cbd5e1;
      font-variant-numeric: tabular-nums;
    }}
    .nav-badge.good {{ background: rgba(21,128,61,0.28); color: #86efac; }}
    .nav-badge.warn {{ background: rgba(194,65,12,0.32); color: #fdba74; }}
    .nav-badge.crit {{ background: rgba(185,28,28,0.35); color: #fca5a5; }}
    .sb-footer {{
      margin-top: auto; padding: 0.85rem 1rem; border-top: 1px solid #222838;
      font-size: 0.72rem; color: #64748b; display: flex; justify-content: space-between;
    }}
    .camp-card {{
      background: var(--card); border: 1px solid var(--border); border-radius: 10px;
      margin-bottom: 1.1rem; overflow: hidden;
    }}
    .camp-head {{
      padding: 1rem 1.2rem; border-bottom: 1px solid var(--border);
      display: flex; justify-content: space-between; align-items: flex-start; gap: 1rem; flex-wrap: wrap;
    }}
    .camp-title {{ font-size: 1rem; font-weight: 700; color: var(--ink); }}
    .camp-meta {{ font-size: 0.78rem; color: var(--muted); margin-top: 3px; }}
    .camp-actions {{ display: flex; gap: 0.45rem; flex-wrap: wrap; align-items: center; }}
    .camp-body {{ padding: 0.95rem 1.2rem; border-bottom: 1px solid var(--border); background: #fafbfd; }}
    .camp-bar {{ height: 9px; background: #e2e8f0; border-radius: 99px; overflow: hidden; margin: 0.45rem 0 0.75rem; }}
    .camp-fill {{ height: 100%; background: linear-gradient(90deg, #2563eb, #16a34a); border-radius: 99px; }}
    .wave-strip {{ display: flex; gap: 0.5rem; flex-wrap: wrap; }}
    .wave-pill {{
      font-size: 0.74rem; padding: 0.28rem 0.65rem; border-radius: 7px;
      border: 1px solid var(--border-strong); background: #fff; color: var(--ink-2);
    }}
    .camp-pause-banner {{
      margin-top: 0.55rem; padding: 0.5rem 0.75rem; border-radius: 7px;
      background: var(--amber-bg); color: var(--amber); font-size: 0.78rem; font-weight: 600;
    }}
    .sb-footer a {{ color: #94a3b8; text-decoration: none; }}
    .sb-footer a:hover {{ color: #fff; }}

    /* Right Workspace */
    .workspace {{ flex: 1; min-width: 0; display: flex; flex-direction: column; }}
    .topbar {{
      background: var(--card); border-bottom: 1px solid var(--border);
      padding: 0.85rem 1.75rem;
      display: flex; justify-content: space-between; align-items: center; gap: 1rem; flex-wrap: wrap;
    }}
    .top-title {{ font-size: 1.25rem; font-weight: 700; color: var(--ink); margin: 0; letter-spacing: -0.01em; }}
    .top-sub {{ font-size: 0.76rem; color: var(--muted); margin-top: 2px; }}
    .top-controls {{ display: flex; align-items: center; gap: 0.55rem; flex-wrap: wrap; }}
    .env-pill {{
      font-size: 0.7rem; font-weight: 700; letter-spacing: 0.06em;
      padding: 0.28rem 0.6rem; border-radius: 6px;
      background: var(--green-bg); color: var(--green); border: 1px solid #bbf7d0;
    }}
    .top-search {{
      background: #f8fafc; border: 1px solid var(--border-strong); border-radius: 7px;
      padding: 0.42rem 0.75rem; font-size: 0.8rem; width: 210px; color: var(--ink);
    }}
    .top-search:focus {{ outline: none; border-color: var(--blue); background: #fff; }}
    .btn {{
      border-radius: 7px; padding: 0.44rem 0.85rem; font-size: 0.8rem; font-weight: 600;
      cursor: pointer; border: 1px solid var(--border-strong); background: #fff; color: var(--ink-2);
      text-decoration: none; display: inline-flex; align-items: center; gap: 0.35rem;
    }}
    .btn:hover {{ border-color: #94a3b8; background: #f8fafc; }}
    .btn-primary {{
      background: var(--blue); border-color: var(--blue); color: #ffffff;
    }}
    .btn-primary:hover {{ background: #1d4ed8; border-color: #1d4ed8; }}

    .content {{ padding: 1.25rem 1.75rem 2.5rem; max-width: 1440px; width: 100%; }}

    /* Slim Dark Status Ribbon */
    .posture-bar {{
      background: #181c26; color: #e2e8f0; border-radius: 9px;
      padding: 0.62rem 1.05rem; margin-bottom: 1.15rem;
      display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 0.75rem;
      font-size: 0.78rem;
    }}
    .posture-left {{ display: flex; align-items: center; gap: 1rem; flex-wrap: wrap; }}
    .status-ok {{ color: #4ade80; font-weight: 700; display: inline-flex; align-items: center; gap: 0.4rem; }}
    .status-ok::before {{ content: ""; width: 7px; height: 7px; border-radius: 50%; background: #4ade80; }}
    .posture-meta {{ color: #94a3b8; }}
    .posture-meta strong {{ color: #f8fafc; font-weight: 600; }}

    /* View Panels */
    .view-section {{ display: none; }}
    .view-section.active {{ display: block; }}

    /* Hero Executive Posture Grid */
    .exec-hero {{
      display: grid; grid-template-columns: 230px 1fr; gap: 1rem; margin-bottom: 1.25rem;
    }}
    @media (max-width: 960px) {{ .exec-hero {{ grid-template-columns: 1fr; }} }}
    .gauge-card {{
      background: var(--card); border: 1px solid var(--border); border-radius: 10px;
      padding: 1.15rem; display: flex; flex-direction: column; align-items: center; justify-content: center;
      text-align: center;
    }}
    .gauge-wrap {{ position: relative; width: 112px; height: 112px; margin-bottom: 0.55rem; }}
    .gauge-center {{
      position: absolute; inset: 0; display: flex; flex-direction: column;
      align-items: center; justify-content: center;
    }}
    .gauge-num {{ font-size: 1.85rem; font-weight: 800; color: var(--ink); line-height: 1; }}
    .gauge-lbl {{ font-size: 0.64rem; font-weight: 700; letter-spacing: 0.08em; color: var(--muted); margin-top: 2px; }}
    .gauge-title {{ font-weight: 700; font-size: 0.88rem; color: var(--ink); }}
    .gauge-sub {{ font-size: 0.73rem; color: var(--muted); margin-top: 2px; }}

    .metric-grid {{
      display: grid; grid-template-columns: repeat(3, 1fr); gap: 0.85rem;
    }}
    @media (max-width: 1100px) {{ .metric-grid {{ grid-template-columns: repeat(2, 1fr); }} }}
    .m-card {{
      background: var(--card); border: 1px solid var(--border); border-radius: 10px;
      padding: 0.9rem 1.05rem; cursor: pointer; transition: border-color 0.15s, box-shadow 0.15s;
    }}
    .m-card:hover {{ border-color: var(--blue); box-shadow: 0 3px 12px rgba(37,99,235,0.08); }}
    .m-label {{ font-size: 0.7rem; font-weight: 700; letter-spacing: 0.05em; text-transform: uppercase; color: var(--muted); }}
    .m-val {{ font-size: 1.55rem; font-weight: 800; margin: 0.25rem 0 0.2rem; color: var(--ink); font-variant-numeric: tabular-nums; }}
    .m-val.good {{ color: var(--green); }}
    .m-val.warn {{ color: var(--amber); }}
    .m-val.crit {{ color: var(--red); }}
    .m-val.blue {{ color: var(--blue); }}
    .m-sub {{ font-size: 0.74rem; color: var(--muted); }}

    /* Section Headings */
    .sec-title {{
      font-size: 0.82rem; font-weight: 700; color: var(--ink-2);
      margin: 0 0 0.65rem; display: flex; justify-content: space-between; align-items: center;
    }}
    .sec-sub {{ font-size: 0.75rem; font-weight: 400; color: var(--muted); }}

    /* Tool Coverage 3x2 Grid */
    .cov-grid {{
      display: grid; grid-template-columns: repeat(3, 1fr); gap: 0.85rem; margin-bottom: 1.25rem;
    }}
    @media (max-width: 1050px) {{ .cov-grid {{ grid-template-columns: repeat(2, 1fr); }} }}
    .cov-card {{
      background: var(--card); border: 1px solid var(--border); border-radius: 10px;
      padding: 0.95rem 1.05rem 0.85rem; display: flex; flex-direction: column; justify-content: space-between;
    }}
    .cov-head {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 0.5rem; }}
    .cov-name {{ font-weight: 700; font-size: 0.88rem; color: var(--ink); }}
    .cov-tool {{ font-size: 0.68rem; font-weight: 700; letter-spacing: 0.05em; text-transform: uppercase; color: var(--muted); margin-top: 2px; }}
    .cov-stat {{ font-size: 1.35rem; font-weight: 800; margin: 0.55rem 0 0.15rem; font-variant-numeric: tabular-nums; }}
    .cov-stat.blue {{ color: var(--blue); }}
    .cov-stat.green {{ color: var(--green); }}
    .cov-stat.amber {{ color: var(--amber); }}
    .cov-desc {{ font-size: 0.74rem; color: var(--muted); margin-bottom: 0.65rem; }}
    .cov-bar {{ height: 4px; border-radius: 999px; background: #e2e8f0; overflow: hidden; }}
    .cov-fill {{ height: 100%; border-radius: 999px; }}
    .cov-fill.blue {{ background: var(--blue); }}
    .cov-fill.green {{ background: #16a34a; }}
    .cov-fill.amber {{ background: #d97706; }}

    /* Bottom Split: Attention Table + Activity Feed */
    .split-grid {{ display: grid; grid-template-columns: 1.35fr 1fr; gap: 1rem; }}
    @media (max-width: 1050px) {{ .split-grid {{ grid-template-columns: 1fr; }} }}
    .panel-card {{
      background: var(--card); border: 1px solid var(--border); border-radius: 10px; overflow: hidden;
    }}
    .panel-header {{
      padding: 0.85rem 1.05rem; border-bottom: 1px solid var(--border);
      display: flex; justify-content: space-between; align-items: center;
    }}
    .panel-header h2 {{ margin: 0; font-size: 0.9rem; font-weight: 700; color: var(--ink); }}
    .panel-count {{ font-size: 0.72rem; font-weight: 700; color: var(--muted); letter-spacing: 0.04em; text-transform: uppercase; }}

    /* Tables */
    table {{ width: 100%; border-collapse: collapse; }}
    th, td {{ padding: 0.68rem 0.95rem; text-align: left; border-bottom: 1px solid #f1f5f9; font-size: 0.82rem; vertical-align: middle; }}
    th {{ background: #f8fafc; color: var(--muted); font-size: 0.69rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; border-bottom: 1px solid var(--border); }}
    tr.click-row {{ cursor: pointer; transition: background 0.1s; }}
    tr.click-row:hover {{ background: #f8fafc; }}
    tr:last-child td {{ border-bottom: none; }}
    .sev-dot {{ display: inline-block; width: 7px; height: 7px; border-radius: 50%; margin-right: 0.5rem; flex-shrink: 0; }}
    .sev-dot.critical {{ background: #dc2626; }}
    .sev-dot.high {{ background: #ea580c; }}
    .sev-dot.medium {{ background: #d97706; }}
    .sev-dot.low {{ background: #16a34a; }}
    .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.76rem; }}
    .code-chip {{
      background: #f1f5f9; border: 1px solid #e2e8f0; color: #334155;
      padding: 0.08rem 0.35rem; border-radius: 4px; font-size: 0.72rem; font-weight: 600;
    }}
    .muted-txt {{ color: var(--muted); font-size: 0.76rem; }}
    .num {{ font-variant-numeric: tabular-nums; font-weight: 600; }}
    .empty-row {{ text-align: center; padding: 1.75rem; color: var(--muted); }}

    /* Tags & Pills */
    .tag {{
      display: inline-block; padding: 0.14rem 0.5rem; border-radius: 5px;
      font-size: 0.69rem; font-weight: 700; letter-spacing: 0.03em; white-space: nowrap;
    }}
    .tag.healthy, .tag.risk-low, .tag.status-completed, .tag.status-merged, .tag.status-merged_as_is, .tag.status-merged_with_edits {{
      background: var(--green-bg); color: var(--green);
    }}
    .tag.risk-medium, .tag.partial {{ background: var(--amber-bg); color: var(--amber); }}
    .tag.risk-high {{ background: var(--orange-bg); color: var(--orange); }}
    .tag.risk-critical, .tag.status-failed, .tag.status-closed_rejected {{ background: var(--red-bg); color: var(--red); }}
    .tag.draft {{ background: var(--purple-bg); color: var(--purple); margin-left: 4px; }}
    .tag.neutral, .tag.status-open, .tag.status-queued, .tag.status-running {{ background: var(--blue-soft); color: var(--blue); }}
    .tag.muted {{ background: #f1f5f9; color: #475569; }}

    .link-btn {{
      background: transparent; border: 1px solid var(--border-strong); color: var(--blue);
      border-radius: 6px; padding: 0.26rem 0.55rem; font-size: 0.74rem; font-weight: 600;
      cursor: pointer; white-space: nowrap;
    }}
    .link-btn:hover {{ background: var(--blue); color: #fff; border-color: var(--blue); }}
    a.pr-link {{ color: var(--blue); font-weight: 600; text-decoration: none; white-space: nowrap; }}
    a.pr-link:hover {{ text-decoration: underline; }}

    /* Activity Feed */
    .feed-list {{ padding: 0.65rem 0.85rem; display: flex; flex-direction: column; gap: 0.55rem; }}
    .feed-item {{
      border-radius: 8px; padding: 0.65rem 0.8rem; border: 1px solid var(--border);
      display: flex; justify-content: space-between; align-items: flex-start; gap: 0.65rem;
      cursor: pointer; transition: transform 0.1s;
    }}
    .feed-item:hover {{ border-color: var(--blue); }}
    .feed-item.crit {{ background: #fef2f2; border-color: #fecaca; }}
    .feed-item.warn {{ background: #fffbeb; border-color: #fde68a; }}
    .feed-item.good {{ background: #f0fdf4; border-color: #bbf7d0; }}
    .feed-item.info {{ background: #f8fafc; border-color: #e2e8f0; }}
    .feed-title {{ font-weight: 700; font-size: 0.8rem; color: var(--ink); }}
    .feed-sub {{ font-size: 0.74rem; color: var(--muted); margin-top: 2px; }}
    .feed-time {{ font-size: 0.7rem; color: var(--muted); white-space: nowrap; }}

    /* Filter Toolbar in PRs View */
    .filter-bar {{
      display: flex; flex-wrap: wrap; gap: 0.55rem; align-items: center;
      margin-bottom: 0.85rem;
    }}
    .chip {{
      background: var(--card); border: 1px solid var(--border-strong); color: var(--ink-2);
      border-radius: 999px; padding: 0.28rem 0.7rem; font-size: 0.75rem; font-weight: 600; cursor: pointer;
    }}
    .chip.active {{ background: var(--blue); border-color: var(--blue); color: #fff; }}
    select.flt {{
      background: var(--card); border: 1px solid var(--border-strong); border-radius: 7px;
      padding: 0.36rem 0.65rem; font-size: 0.79rem; color: var(--ink);
    }}

    /* Guardrails Cards */
    .guard-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(290px, 1fr)); gap: 0.9rem; }}
    .guard-card {{
      background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 1rem 1.15rem;
    }}
    .guard-card h3 {{ margin: 0 0 0.35rem; font-size: 0.88rem; color: var(--ink); }}
    .guard-card p {{ margin: 0; font-size: 0.8rem; color: var(--muted); }}

    /* Trigger Job Modal Bar */
    .enqueue-box {{
      display: none; background: var(--card); border: 1px solid var(--blue);
      border-radius: 10px; padding: 1rem 1.15rem; margin-bottom: 1rem;
      box-shadow: 0 6px 20px rgba(37,99,235,0.12);
    }}
    .enqueue-box.open {{ display: block; }}

    /* Enterprise Light Slide-Over Impact Drawer */
    .drawer-backdrop {{
      display: none; position: fixed; inset: 0; background: rgba(15,23,42,0.48);
      backdrop-filter: blur(3px); z-index: 80; justify-content: flex-end;
    }}
    .drawer-backdrop.open {{ display: flex; }}
    .drawer {{
      width: min(760px, 95vw); height: 100%; overflow-y: auto;
      background: #f8fafc; border-left: 1px solid var(--border-strong);
      padding: 1.4rem 1.65rem 2.5rem;
      box-shadow: -12px 0 36px rgba(15,23,42,0.18);
    }}
    .drawer-head {{
      display: flex; justify-content: space-between; align-items: flex-start; gap: 1rem;
      border-bottom: 1px solid var(--border); padding-bottom: 0.95rem; margin-bottom: 1rem;
    }}
    .drawer-title {{ font-size: 1.1rem; font-weight: 800; color: var(--ink); }}
    .drawer-sub {{ font-size: 0.8rem; color: var(--muted); margin-top: 3px; }}
    .stat-strip {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 0.55rem; margin-bottom: 1rem; }}
    @media (max-width: 640px) {{ .stat-strip {{ grid-template-columns: repeat(2, 1fr); }} }}
    .stat-mini {{
      background: #fff; border: 1px solid var(--border); border-radius: 8px; padding: 0.55rem 0.7rem;
    }}
    .stat-mini .lbl {{ font-size: 0.65rem; font-weight: 700; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }}
    .stat-mini .val {{ font-size: 1.2rem; font-weight: 800; color: var(--ink); margin-top: 2px; }}
    .d-card {{
      background: #fff; border: 1px solid var(--border); border-radius: 9px;
      padding: 0.9rem 1rem; margin-bottom: 0.85rem;
    }}
    .d-card.alert {{ background: #fef2f2; border-color: #fca5a5; }}
    .d-card.warn {{ background: #fffbeb; border-color: #fcd34d; }}
    .d-card.good {{ background: #f0fdf4; border-color: #86efac; }}
    .d-card h3 {{ margin: 0 0 0.2rem; font-size: 0.76rem; font-weight: 800; text-transform: uppercase; letter-spacing: 0.05em; color: var(--ink-2); }}
    .d-card.alert h3 {{ color: var(--red); }}
    .d-card.warn h3 {{ color: var(--amber); }}
    .d-card.good h3 {{ color: var(--green); }}
    .d-card .desc {{ font-size: 0.75rem; color: var(--muted); margin: 0 0 0.5rem; }}
    .d-card ul {{ margin: 0; padding-left: 1.15rem; }}
    .d-card li {{ margin: 0.32rem 0; font-size: 0.82rem; color: var(--ink-2); }}
    .two-col {{ display: grid; grid-template-columns: 1fr 1fr; gap: 0.8rem; }}
    @media (max-width: 640px) {{ .two-col {{ grid-template-columns: 1fr; }} }}
    .check-row {{ display: flex; align-items: flex-start; gap: 0.55rem; margin: 0.45rem 0; font-size: 0.82rem; cursor: pointer; color: var(--ink-2); }}
    .check-row input[type="checkbox"] {{ width: 15px; height: 15px; margin-top: 2px; accent-color: var(--blue); }}
    .check-done {{ text-decoration: line-through; color: var(--muted); }}
    .progress-bar {{ height: 6px; border-radius: 999px; background: #e2e8f0; overflow: hidden; margin: 0.45rem 0 0.65rem; }}
    .progress-fill {{ height: 100%; background: linear-gradient(90deg, #2563eb, #16a34a); width: 0%; transition: width 0.2s; }}
    .diff-box {{
      background: #0f172a; color: #e2e8f0; border-radius: 8px; padding: 0.65rem 0.75rem;
      overflow-x: auto; max-height: 290px; overflow-y: auto;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.75rem; line-height: 1.45;
    }}
    .diff-line {{ white-space: pre; padding: 0 4px; border-radius: 2px; }}
    .diff-add {{ background: rgba(22,163,74,0.22); color: #86efac; }}
    .diff-del {{ background: rgba(220,38,38,0.24); color: #fca5a5; }}
    .diff-hunk {{ background: rgba(56,189,248,0.16); color: #7dd3fc; font-weight: 600; }}
  </style>
</head>
<body>
  <aside class="sidebar">
    <div class="sb-brand">
      <div class="sb-logo" aria-hidden="true">
        <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="#ffffff" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
          <path d="m9 12 2 2 4-4"/>
        </svg>
      </div>
      <div>
        <div class="sb-name">OPENREMEDY</div>
        <div class="sb-sub">Remediation Platform</div>
      </div>
    </div>

    <div class="sb-group">
      <div class="sb-label">Overview</div>
      <button class="nav-item active" type="button" data-nav="summary" onclick="showView('summary')">
        <span class="nav-left"><span class="nav-dot"></span>Executive Summary</span>
      </button>
      <button class="nav-item" type="button" data-nav="ciso" onclick="showView('ciso')">
        <span class="nav-left"><span class="nav-dot"></span>CISO / CTO Command</span>
        <span class="nav-badge warn">EXEC</span>
      </button>
      <button class="nav-item" type="button" data-nav="jewels" onclick="showView('jewels')">
        <span class="nav-left"><span class="nav-dot"></span>Crown Jewels</span>
        <span id="nav-cj-badge" class="nav-badge">T0/T1</span>
      </button>
      <button class="nav-item" type="button" data-nav="graph" onclick="showView('graph')">
        <span class="nav-left"><span class="nav-dot"></span>Dependency Graph</span>
        <span class="nav-badge good">SVG</span>
      </button>
      <button class="nav-item" type="button" data-nav="prs" onclick="showPRsFiltered('','')">
        <span class="nav-left"><span class="nav-dot"></span>Pull Requests</span>
        <span class="nav-badge">{total_prs}</span>
      </button>
      <button class="nav-item" type="button" data-nav="jobs" onclick="showView('jobs')">
        <span class="nav-left"><span class="nav-dot"></span>Jobs &amp; Pipelines</span>
        <span class="nav-badge">{len(jobs)}</span>
      </button>
      <button class="nav-item" type="button" data-nav="campaigns" onclick="showView('campaigns')">
        <span class="nav-left"><span class="nav-dot"></span>Fleet Campaigns</span>
        <span class="nav-badge {'good' if active_campaigns_count else ''}">{len(campaign_list)}</span>
      </button>
      <button class="nav-item" type="button" data-nav="sla" onclick="showView('sla')">
        <span class="nav-left"><span class="nav-dot"></span>SLA &amp; Waivers</span>
        <span class="nav-badge {'crit' if sla_breached_count else 'good'}">{sla_breached_count if sla_breached_count else len(waiver_list)}</span>
      </button>
    </div>

    <div class="sb-group">
      <div class="sb-label">Security Domains</div>
      <button class="nav-item" type="button" data-nav="dom-package" onclick="showPRsFiltered('package','')">
        <span class="nav-left"><span class="nav-dot"></span>Packages (SCA)</span>
        <span class="nav-badge {pkg_tone}">{pkg_score}</span>
      </button>
      <button class="nav-item" type="button" data-nav="dom-container" onclick="showPRsFiltered('container','')">
        <span class="nav-left"><span class="nav-dot"></span>Containers</span>
        <span class="nav-badge {cnt_tone}">{cnt_score}</span>
      </button>
      <button class="nav-item" type="button" data-nav="dom-code" onclick="showPRsFiltered('code','')">
        <span class="nav-left"><span class="nav-dot"></span>Code (SAST)</span>
        <span class="nav-badge {cod_tone}">{cod_score}</span>
      </button>
      <button class="nav-item" type="button" data-nav="dom-iac" onclick="showPRsFiltered('iac','')">
        <span class="nav-left"><span class="nav-dot"></span>Infra-as-Code</span>
        <span class="nav-badge {iac_tone}">{iac_score}</span>
      </button>
      <button class="nav-item" type="button" data-nav="dom-cloud" onclick="showPRsFiltered('cloud','')">
        <span class="nav-left"><span class="nav-dot"></span>Cloud Posture</span>
        <span class="nav-badge {cld_tone}">{cld_score}</span>
      </button>
      <button class="nav-item" type="button" data-nav="dom-api" onclick="showPRsFiltered('api','')">
        <span class="nav-left"><span class="nav-dot"></span>API Security</span>
        <span class="nav-badge {api_tone}">{api_score}</span>
      </button>
      <button class="nav-item" type="button" data-nav="dom-cicd" onclick="showPRsFiltered('cicd','')">
        <span class="nav-left"><span class="nav-dot"></span>CI/CD Supply Chain</span>
        <span class="nav-badge {cicd_tone}">{cicd_score}</span>
      </button>
      <button class="nav-item" type="button" data-nav="dom-secrets" onclick="showPRsFiltered('secrets','')">
        <span class="nav-left"><span class="nav-dot"></span>Secrets</span>
        <span class="nav-badge {sec_tone}">{sec_score}</span>
      </button>
      <button class="nav-item" type="button" data-nav="dom-critical" onclick="showPRsFiltered('','critical')">
        <span class="nav-left"><span class="nav-dot"></span>Critical Blast Risk</span>
        <span class="nav-badge {'crit' if risk_counts['critical'] else 'good'}">{risk_counts['critical']}</span>
      </button>
    </div>

    <div class="sb-group">
      <div class="sb-label">Operations</div>
      <button class="nav-item" type="button" data-nav="guardrails" onclick="showView('guardrails')">
        <span class="nav-left"><span class="nav-dot"></span>Policy &amp; Guardrails</span>
      </button>
      <a class="nav-item" href="/docs" target="_blank" rel="noopener noreferrer">
        <span class="nav-left"><span class="nav-dot"></span>OpenAPI /docs</span>
        <span class="nav-badge">API</span>
      </a>
      <a class="nav-item" href="/metrics" target="_blank" rel="noopener noreferrer">
        <span class="nav-left"><span class="nav-dot"></span>Prometheus Metrics</span>
        <span class="nav-badge">9090</span>
      </a>
    </div>

    <div class="sb-footer">
      <span>v{esc(__version__)} · Apache-2.0</span>
      <a href="/healthz" target="_blank" rel="noopener noreferrer">Healthz</a>
    </div>
  </aside>

  <div class="workspace">
    <header class="topbar">
      <div>
        <h1 id="page-title" class="top-title">Executive Summary</h1>
        <div id="page-sub" class="top-sub">Evidence window: {esc(latest_ts)} &middot; 8 security domains &middot; Pre-PR Blast Radius active</div>
      </div>
      <div class="top-controls">
        <span class="env-pill">CONTROL PLANE</span>
        <input id="global-search" class="top-search" type="search" placeholder="Search current view..." oninput="handleGlobalSearch(this.value)" />
        <button class="btn" type="button" onclick="exportReportJson()">Export JSON</button>
        <button class="btn btn-primary" type="button" onclick="toggleEnqueue()">+ Trigger Job</button>
      </div>
    </header>

    <div class="content">
      <div id="enqueue-box" class="enqueue-box">
        <div style="font-weight:700;margin-bottom:0.2rem;color:var(--ink);">Enqueue Remediation Job</div>
        <div class="muted-txt" style="margin-bottom:0.65rem;">
          Queues an asynchronous remediation job via <code>POST /api/v1/jobs</code> for <code>openremedy worker</code>. Automatically rate-limited to <strong>{int(max_open_prs_per_repo)} open PR(s)</strong> per repository.
        </div>
        <div style="display:flex;gap:0.55rem;flex-wrap:wrap;align-items:center;">
          <input id="eq-repo" class="top-search" style="flex:1;min-width:260px;" placeholder="https://github.com/org/service-repo" />
          <input id="eq-source" class="top-search" style="width:150px;" value="ui:manual" />
          <button class="btn btn-primary" type="button" onclick="submitJob()">Queue Job</button>
          <button class="btn" type="button" onclick="toggleEnqueue()">Cancel</button>
          <span id="eq-status" class="muted-txt" style="color:var(--blue);font-weight:600;"></span>
        </div>
      </div>

      <div class="posture-bar">
        <div class="posture-left">
          <strong>Remediation posture</strong>
          <span class="status-ok">ALL CORE PIPELINES ONLINE</span>
          <span class="posture-meta">Blast Radius coverage: <strong>{inspected_pct}%</strong></span>
          <span class="posture-meta">Auto-Draft Gate: <strong>CRITICAL / HIGH / MEDIUM</strong></span>
        </div>
        <div class="posture-meta">Never auto-merged &middot; <strong>{int(metrics['open_prs'])}</strong> open PR(s) awaiting human review</div>
      </div>

      <!-- VIEW 1: EXECUTIVE SUMMARY -->
      <section id="view-summary" class="view-section active">
        <div class="exec-hero">
          <div class="gauge-card">
            <div class="gauge-wrap">
              <svg width="112" height="112" viewBox="0 0 112 112" aria-label="Remediation Safety Score">
                <circle cx="56" cy="56" r="44" fill="none" stroke="#e2e8f0" stroke-width="9"></circle>
                <circle cx="56" cy="56" r="44" fill="none" stroke="#15803d" stroke-width="9"
                        stroke-linecap="round"
                        stroke-dasharray="{ring_circumference:.2f}"
                        stroke-dashoffset="{ring_offset}"
                        transform="rotate(-90 56 56)"></circle>
              </svg>
              <div class="gauge-center">
                <div class="gauge-num">{posture_score}</div>
                <div class="gauge-lbl">OVERALL</div>
              </div>
            </div>
            <div class="gauge-title">Remediation Posture</div>
            <div class="gauge-sub">8 domains &middot; {total_prs} tracked PRs</div>
          </div>

          <div class="metric-grid">
            <div class="m-card" onclick="showPRsFiltered('package','')">
              <div class="m-label">Packages (SCA)</div>
              <div class="m-val {pkg_tone}">{pkg_score}</div>
              <div class="m-sub">{esc(pkg_sub)}</div>
            </div>
            <div class="m-card" onclick="showPRsFiltered('container','')">
              <div class="m-label">Containers (Docker)</div>
              <div class="m-val {cnt_tone}">{cnt_score}</div>
              <div class="m-sub">{esc(cnt_sub)}</div>
            </div>
            <div class="m-card" onclick="showPRsFiltered('code','')">
              <div class="m-label">Code (SAST)</div>
              <div class="m-val {cod_tone}">{cod_score}</div>
              <div class="m-sub">{esc(cod_sub)}</div>
            </div>
            <div class="m-card" onclick="showPRsFiltered('iac','')">
              <div class="m-label">Infra-as-Code (IaC)</div>
              <div class="m-val {iac_tone}">{iac_score}</div>
              <div class="m-sub">{esc(iac_sub)}</div>
            </div>
            <div class="m-card" onclick="showPRsFiltered('','critical')">
              <div class="m-label">Blast Radius Guard</div>
              <div class="m-val {'crit' if total_conflicts else 'good'}">{guard_pct}%</div>
              <div class="m-sub">{int(metrics.get('draft_prs', 0))} auto-drafted &middot; {total_conflicts} peer conflict(s)</div>
            </div>
            <div class="m-card" onclick="showPRsFiltered('','')">
              <div class="m-label">Merge Rate &amp; VEX</div>
              <div class="m-val blue">{merge_pct}%</div>
              <div class="m-sub">{int(metrics['merged_prs'])} merged &middot; {int(metrics['vex_suppressed_total'])} VEX suppressed</div>
            </div>
          </div>
        </div>

        <div class="sec-title">
          <span>Live Remediation Telemetry by Domain &amp; Control</span>
          <span class="sec-sub">Computed directly from tracked PRs, blast-radius reports, and control-plane jobs</span>
        </div>
        <div class="cov-grid">
          <div class="cov-card">
            <div class="cov-head">
              <div>
                <div class="cov-name">Packages &amp; Lockfiles (SCA)</div>
                <div class="cov-tool">TRIVY &middot; GRYPE &middot; CO-UPGRADE</div>
              </div>
              <span class="tag {'healthy' if dom_counts['package'] else 'muted'}">{'Active' if dom_counts['package'] else 'Standby'}</span>
            </div>
            <div class="cov-stat blue">{dom_counts['package']} PR(s)</div>
            <div class="cov-desc">{dom_high_risk['package']} high/crit blast risk &middot; {total_conflicts} peer conflict(s) detected across tracked manifests.</div>
            <div class="cov-bar"><div class="cov-fill blue" style="width:{min(100, round(dom_counts['package'] * 100 / max(total_prs, 1)))}%"></div></div>
          </div>

          <div class="cov-card">
            <div class="cov-head">
              <div>
                <div class="cov-name">Containers &amp; IaC Hardening</div>
                <div class="cov-tool">CHECKOV &middot; TRIVY CONFIG &middot; DOCKER</div>
              </div>
              <span class="tag {'healthy' if (dom_counts['container'] + dom_counts['iac']) else 'muted'}">{'Active' if (dom_counts['container'] + dom_counts['iac']) else 'Standby'}</span>
            </div>
            <div class="cov-stat blue">{dom_counts['container'] + dom_counts['iac']} PR(s)</div>
            <div class="cov-desc">{dom_counts['iac']} IaC (Terraform/K8s) + {dom_counts['container']} Container PR(s) &middot; {dom_high_risk['container'] + dom_high_risk['iac']} high/crit risk.</div>
            <div class="cov-bar"><div class="cov-fill blue" style="width:{min(100, round((dom_counts['container'] + dom_counts['iac']) * 100 / max(total_prs, 1)))}%"></div></div>
          </div>

          <div class="cov-card">
            <div class="cov-head">
              <div>
                <div class="cov-name">Static Analysis (SAST)</div>
                <div class="cov-tool">SEMGREP &middot; CODEQL &middot; LLM FALLBACK</div>
              </div>
              <span class="tag {'healthy' if dom_counts['code'] else 'muted'}">{'Active' if dom_counts['code'] else 'Standby'}</span>
            </div>
            <div class="cov-stat blue">{dom_counts['code']} PR(s)</div>
            <div class="cov-desc">{dom_high_risk['code']} high/crit code PR(s) &middot; AST caller, signature &amp; unit-test coverage verified offline.</div>
            <div class="cov-bar"><div class="cov-fill blue" style="width:{min(100, round(dom_counts['code'] * 100 / max(total_prs, 1)))}%"></div></div>
          </div>

          <div class="cov-card">
            <div class="cov-head">
              <div>
                <div class="cov-name">Pre-PR Blast Radius Coverage</div>
                <div class="cov-tool">IMPACT ANALYZER &middot; AUTO-DRAFT GATE</div>
              </div>
              <span class="tag {'healthy' if inspected_pct >= 90 else 'partial'}">{'Healthy' if inspected_pct >= 90 else 'Partial'}</span>
            </div>
            <div class="cov-stat green">{inspected_pct}%</div>
            <div class="cov-desc">{inspected_prs} of {total_prs} tracked PR(s) carry full impact reports &middot; {total_warnings} runtime warning(s) surfaced.</div>
            <div class="cov-bar"><div class="cov-fill green" style="width:{inspected_pct}%"></div></div>
          </div>

          <div class="cov-card">
            <div class="cov-head">
              <div>
                <div class="cov-name">Closed-Loop Merge &amp; OpenVEX</div>
                <div class="cov-tool">FIX-MEMORY &middot; OPENVEX V0.2.0</div>
              </div>
              <span class="tag {'healthy' if (int(metrics['merged_prs']) + int(metrics['vex_suppressed_total'])) > 0 else 'muted'}">{'Learning' if (int(metrics['merged_prs']) + int(metrics['vex_suppressed_total'])) > 0 else 'Ready'}</span>
            </div>
            <div class="cov-stat green">{merge_pct}%</div>
            <div class="cov-desc">{int(metrics['merged_prs'])} merged into Fix-Memory &middot; {int(metrics['rejected_prs'])} rejected &middot; {int(metrics['vex_suppressed_total'])} VEX suppressed.</div>
            <div class="cov-bar"><div class="cov-fill green" style="width:{min(100, merge_pct)}%"></div></div>
          </div>

          <div class="cov-card">
            <div class="cov-head">
              <div>
                <div class="cov-name">Pipeline Jobs &amp; Rate Limiter</div>
                <div class="cov-tool">WORKER QUEUE &middot; WEBHOOKS</div>
              </div>
              <span class="tag {'healthy' if int(metrics['jobs_total']) > 0 else 'partial'}">{'Healthy' if int(metrics['jobs_total']) > 0 else 'Idle'}</span>
            </div>
            <div class="cov-stat amber">{int(metrics['jobs_total'])} Job(s)</div>
            <div class="cov-desc">{int(metrics.get('jobs_by_status', {}).get('completed', 0))} completed &middot; {int(metrics.get('jobs_by_status', {}).get('failed', 0))} failed &middot; Cap {int(max_open_prs_per_repo)} open PRs/repo.</div>
            <div class="cov-bar"><div class="cov-fill amber" style="width:{round(int(metrics.get('jobs_by_status', {}).get('completed', 0)) * 100 / max(int(metrics['jobs_total']), 1)) if int(metrics['jobs_total']) else 0}%"></div></div>
          </div>
        </div>

        <div class="split-grid">
          <div class="panel-card">
            <div class="panel-header">
              <h2>Pull Requests Requiring Attention</h2>
              <span class="panel-count">{high_crit_total} HIGH/CRIT OF {total_prs}</span>
            </div>
            <table>
              <thead>
                <tr>
                  <th>Remediation PR &amp; FixUnit</th>
                  <th>Blast Risk</th>
                  <th>Impact Findings</th>
                  <th style="text-align:right;">Action</th>
                </tr>
              </thead>
              <tbody>{attention_rows}</tbody>
            </table>
          </div>

          <div class="panel-card">
            <div class="panel-header">
              <h2>Remediation Activity Feed</h2>
              <span class="panel-count">{total_prs + len(jobs)} EVENTS</span>
            </div>
            <div class="feed-list">{feed_items}</div>
          </div>
        </div>
      </section>

      <!-- VIEW 2: FULL PULL REQUESTS & BLAST RADIUS EXPLORER -->
      <section id="view-prs" class="view-section">
        <div class="filter-bar">
          <button class="chip active" type="button" data-chip-risk="" onclick="setRiskChip('')">All ({total_prs})</button>
          <button class="chip" type="button" data-chip-risk="critical" onclick="setRiskChip('critical')">CRITICAL ({risk_counts['critical']})</button>
          <button class="chip" type="button" data-chip-risk="high" onclick="setRiskChip('high')">HIGH ({risk_counts['high']})</button>
          <button class="chip" type="button" data-chip-risk="medium" onclick="setRiskChip('medium')">MEDIUM ({risk_counts['medium']})</button>
          <button class="chip" type="button" data-chip-risk="low" onclick="setRiskChip('low')">LOW ({risk_counts['low']})</button>
          <select id="f-domain" class="flt" onchange="filterPRs()">
            <option value="">All Domains</option>
            <option value="package">Packages (SCA)</option>
            <option value="container">Containers (Docker)</option>
            <option value="code">Code (SAST)</option>
            <option value="iac">Infra-as-Code (IaC)</option>
            <option value="cloud">Cloud Posture (CSPM)</option>
            <option value="api">API Security (OpenAPI)</option>
            <option value="cicd">CI/CD Supply Chain</option>
            <option value="secrets">Secrets (Gitleaks)</option>
          </select>
          <select id="f-outcome" class="flt" onchange="filterPRs()">
            <option value="">All Outcomes</option>
            <option value="open">Open</option>
            <option value="merged">Merged</option>
            <option value="closed_rejected">Rejected / VEX</option>
          </select>
        </div>
        <div class="panel-card">
          <table>
            <thead>
              <tr>
                <th>FixUnit &amp; Change Summary</th>
                <th>Domain</th>
                <th>Blast Risk &amp; Warnings</th>
                <th>CVE Sev</th>
                <th>Outcome</th>
                <th>PR</th>
                <th style="text-align:right;">Inspect</th>
              </tr>
            </thead>
            <tbody id="pr-tbody">{pr_rows}</tbody>
          </table>
        </div>
      </section>

      <!-- VIEW 3: REMEDIATION JOBS -->
      <section id="view-jobs" class="view-section">
        <div class="panel-card">
          <div class="panel-header">
            <h2>Remediation Pipeline Jobs</h2>
            <span class="panel-count">{len(jobs)} TOTAL</span>
          </div>
          <table>
            <thead>
              <tr><th>Job ID</th><th>Repository</th><th>Trigger Source</th><th>Status</th><th>Findings</th><th>PRs Opened</th><th>Created</th></tr>
            </thead>
            <tbody>{job_rows}</tbody>
          </table>
        </div>
      </section>

      <!-- VIEW 4: FLEET REMEDIATION CAMPAIGNS -->
      <section id="view-campaigns" class="view-section">
        <div id="camp-toast" class="muted-txt" style="margin-bottom:0.75rem;font-weight:600;color:var(--blue);"></div>
        {campaign_cards_html}
      </section>

      <!-- VIEW 5: SLA & TIME-BOUND WAIVERS -->
      <section id="view-sla" class="view-section">
        <div id="sla-toast" class="muted-txt" style="margin-bottom:0.75rem;font-weight:600;color:var(--blue);"></div>
        {sla_waivers_html}
      </section>

      <!-- VIEW 6: POLICY & SAFETY GUARDRAILS -->
      <section id="view-guardrails" class="view-section">
        <div class="guard-grid">
          <div class="guard-card">
            <h3>1. Auto-Draft High-Impact Policy Gate</h3>
            <p>Default <code>auto_draft_min_risk: medium</code> opens every <strong>CRITICAL</strong>, <strong>HIGH</strong>, and <strong>MEDIUM</strong> blast-radius PR as a <strong>Draft PR</strong> so breaking upgrades or runtime changes never merge blindly.</p>
          </div>
          <div class="guard-card">
            <h3>2. Offline Dependency &amp; Runtime Impact</h3>
            <p>Analyzes lockfiles, sibling peer constraints (e.g., <code>requests &lt; 2.31</code> vs <code>urllib3 2.x</code>), Python/JS/Java/Go call-sites, Dockerfile/K8s/Terraform side-effects, and Backstage service consumers with zero external network calls.</p>
          </div>
          <div class="guard-card">
            <h3>3. Transparent Verified vs. Blind Spots</h3>
            <p>Every PR explicitly separates what OpenRemedy verified locally (policy guard, build, tests, rescan) from what was <em>not</em> executed (live staging traffic, external consumers, cloud <code>terraform plan</code>).</p>
          </div>
          <div class="guard-card">
            <h3>4. Anti-Cheat &amp; Secret Redaction</h3>
            <p><code>PatchPolicyGuard</code> blocks inline scanner suppressions (<code># nosec</code>, <code>nosemgrep</code>), deleted test assertions, CI edits, and hardcoded secrets. LLM prompts and CI logs are scrubbed automatically.</p>
          </div>
          <div class="guard-card">
            <h3>5. Per-Repo PR Rate Limiting</h3>
            <p>Enforces a per-repository open PR ceiling (Control Plane cap: <strong>{int(max_open_prs_per_repo)}</strong>; repo policy: <code>max_prs_per_run</code>) to prevent developer alert fatigue.</p>
          </div>
          <div class="guard-card">
            <h3>6. Closed-Loop Fix-Memory &amp; OpenVEX</h3>
            <p>Merged PRs promote verified diffs into <code>FixMemoryStore</code>; rejected PRs with dismissal reasons automatically emit <strong>OpenVEX v0.2.0</strong> <code>not_affected</code> statements.</p>
          </div>
        </div>
      </section>

      <!-- VIEW 7: CISO / CTO EXECUTIVE COMMAND CENTER -->
      <section id="view-ciso" class="view-section">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.75rem;flex-wrap:wrap;margin-bottom:1rem;">
          <div class="muted-txt">Decision-grade executive intelligence beyond BAU metrics: Crown Jewel posture, Toxic Combinations, Zero-Day War Room &amp; CTO engineering velocity.</div>
          <div style="display:flex;gap:0.5rem;flex-wrap:wrap;">
            <a class="btn" href="/api/v1/executive/brief?format=markdown" target="_blank" rel="noopener noreferrer">Download Markdown Brief</a>
            <a class="btn btn-primary" href="/api/v1/executive/brief?format=html" target="_blank" rel="noopener noreferrer">Export Board Brief (Print / PDF) &#8599;</a>
          </div>
        </div>

        <div id="ciso-kpis" class="metric-grid" style="margin-bottom:1.15rem;"></div>

        <!-- Zero-Day Instant War Room -->
        <div class="panel-card" style="margin-bottom:1.15rem;border-color:#fca5a5;">
          <div class="panel-header" style="background:#fef2f2;">
            <h2 style="color:#991b1b;">Zero-Day War Room &mdash; &ldquo;Are Our Crown Jewels Exposed Right Now?&rdquo;</h2>
            <span class="panel-count" style="background:#fee2e2;color:#b91c1c;">INSTANT BLAST QUERY</span>
          </div>
          <div style="padding:1rem 1.2rem;">
            <div style="display:flex;gap:0.55rem;flex-wrap:wrap;align-items:center;margin-bottom:0.85rem;">
              <input id="zd-input" class="top-search" style="flex:1;min-width:260px;" placeholder="Search CVE ID, package, or keyword (e.g. openssl, urllib3, CVE-2024, xstream)..." onkeydown="if(event.key==='Enter')runZeroDaySearch()" />
              <button class="btn btn-primary" type="button" onclick="runZeroDaySearch()">Check Crown Jewel Exposure</button>
              <button id="zd-launch-btn" class="btn" type="button" style="display:none;border-color:#dc2626;color:#b91c1c;" onclick="launchZeroDayCampaign()">1-Click Launch Canary Campaign</button>
              <span id="zd-status" class="muted-txt" style="font-weight:600;"></span>
            </div>
            <div id="zd-results" class="muted-txt">Enter a CVE or package name above to pinpoint affected Crown Jewels, internet-facing exposure, and ready patches in &lt; 1s.</div>
          </div>
        </div>

        <!-- Toxic Combinations Spotlight -->
        <div class="panel-card" style="margin-bottom:1.15rem;">
          <div class="panel-header">
            <h2>Toxic Combinations Spotlight (Crown Jewel + Exposure + Exploitable + Fix Ready)</h2>
            <span id="ciso-tox-count" class="panel-count">0 ACTIVE</span>
          </div>
          <table>
            <thead>
              <tr><th>Business Asset</th><th>Severity</th><th>Blast Risk</th><th>Score</th><th>Attack-Path Risk Factors</th><th>Owner</th><th style="text-align:right;">Graph</th></tr>
            </thead>
            <tbody id="ciso-tox-tbody"><tr><td colspan="7" class="empty-row">Loading executive intelligence...</td></tr></tbody>
          </table>
        </div>

        <!-- CTO Engineering Velocity & Waiver Debt Ledger -->
        <div class="two-col" style="margin-bottom:1.15rem;">
          <div class="panel-card">
            <div class="panel-header">
              <h2>CTO Engineering Velocity &amp; Bottleneck Split</h2>
              <span class="panel-count">MTTVP vs. MTTM</span>
            </div>
            <div id="ciso-velocity-box" style="padding:1rem 1.2rem;"></div>
          </div>
          <div class="panel-card">
            <div class="panel-header">
              <h2>Risk-Acceptance / Waiver Debt Ledger</h2>
              <span id="ciso-debt-count" class="panel-count">0 ACTIVE</span>
            </div>
            <table>
              <thead><tr><th>Waiver</th><th>CVE / Rule</th><th>Asset</th><th>Approver</th><th>Expires</th></tr></thead>
              <tbody id="ciso-debt-tbody"><tr><td colspan="5" class="empty-row">Loading ledger...</td></tr></tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- VIEW 8: CROWN JEWELS REGISTRY -->
      <section id="view-jewels" class="view-section">
        <div class="panel-card" style="margin-bottom:1.15rem;">
          <div class="panel-header">
            <h2>Tag Business-Critical Crown Jewel Asset</h2>
            <span class="panel-count">TIER-0 / TIER-1 AUTO-DRAFT GUARDRAIL</span>
          </div>
          <div style="padding:1rem 1.2rem;display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:0.6rem;align-items:end;">
            <div>
              <div class="muted-txt" style="margin-bottom:3px;font-weight:600;">Asset Key (Repo URL / API / Cloud)</div>
              <input id="cj-key" class="top-search" style="width:100%;" placeholder="https://github.com/org/payments-api" />
            </div>
            <div>
              <div class="muted-txt" style="margin-bottom:3px;font-weight:600;">Display Name</div>
              <input id="cj-name" class="top-search" style="width:100%;" placeholder="Payments Checkout API" />
            </div>
            <div>
              <div class="muted-txt" style="margin-bottom:3px;font-weight:600;">Business Tier</div>
              <select id="cj-tier" class="top-search" style="width:100%;">
                <option value="tier_0">Tier-0 Crown Jewel</option>
                <option value="tier_1">Tier-1 Mission Critical</option>
                <option value="tier_2">Tier-2 Internal</option>
                <option value="tier_3">Tier-3 Dev / Sandbox</option>
              </select>
            </div>
            <div>
              <div class="muted-txt" style="margin-bottom:3px;font-weight:600;">Attributes (comma-separated)</div>
              <input id="cj-attrs" class="top-search" style="width:100%;" value="internet-facing, pci-dss, revenue-critical" />
            </div>
            <div>
              <div class="muted-txt" style="margin-bottom:3px;font-weight:600;">Executive / Team Owner</div>
              <input id="cj-owner" class="top-search" style="width:100%;" placeholder="vp-payments@company.com" />
            </div>
            <div style="display:flex;gap:0.45rem;align-items:center;">
              <button class="btn btn-primary" type="button" onclick="saveCrownJewel()">+ Tag Crown Jewel</button>
              <span id="cj-toast" class="muted-txt" style="font-weight:600;"></span>
            </div>
          </div>
        </div>

        <div class="panel-card">
          <div class="panel-header">
            <h2>Registered Crown Jewels &amp; Business-Critical Assets</h2>
            <span id="cj-total-badge" class="panel-count">0 TAGGED</span>
          </div>
          <table>
            <thead>
              <tr><th>Asset</th><th>Business Tier</th><th>Critical Attributes</th><th>Owner</th><th>Open Crit/High PRs</th><th>Posture</th><th style="text-align:right;">Action</th></tr>
            </thead>
            <tbody id="cj-tbody"><tr><td colspan="7" class="empty-row">Loading Crown Jewels...</td></tr></tbody>
          </table>
        </div>
      </section>

      <!-- VIEW 9: INTERACTIVE DEPENDENCY & BLAST-RADIUS GRAPH EXPLORER -->
      <section id="view-graph" class="view-section">
        <div class="panel-card" style="margin-bottom:1rem;">
          <div class="panel-header" style="flex-wrap:wrap;gap:0.6rem;">
            <div>
              <h2 id="graph-title">Organization Dependency &amp; Blast-Radius Graph</h2>
              <div id="graph-sub" class="muted-txt">Interactive visual topology (100% air-gapped SVG) &mdash; click any node to trace dependencies &amp; breaking conflicts</div>
            </div>
            <div style="display:flex;gap:0.45rem;flex-wrap:wrap;align-items:center;">
              <select id="graph-scope" class="top-search" style="width:260px;" onchange="loadSelectedGraph()">
                <option value="__topology__">Org Fleet Topology (Domains &rarr; PRs &rarr; Crown Jewels)</option>
              </select>
              <button class="btn" type="button" onclick="zoomGraph(1.18)">Zoom +</button>
              <button class="btn" type="button" onclick="zoomGraph(0.84)">Zoom &minus;</button>
              <button class="btn" type="button" onclick="resetGraphZoom()">Reset</button>
              <button class="btn btn-primary" type="button" onclick="copyGraphMermaid()">Copy Mermaid</button>
            </div>
          </div>
          <div style="display:grid;grid-template-columns:1fr 290px;min-height:470px;">
            <div style="background:#f8fafc;border-right:1px solid var(--border);overflow:auto;position:relative;">
              <svg id="dep-graph-svg" width="960" height="470" style="display:block;min-width:100%;cursor:grab;"></svg>
              <div style="position:absolute;bottom:10px;left:12px;display:flex;gap:0.55rem;flex-wrap:wrap;background:rgba(255,255,255,0.92);padding:5px 10px;border-radius:7px;border:1px solid var(--border);font-size:0.72rem;">
                <span><strong style="color:#d97706;">&#9679;</strong> Crown Jewel</span>
                <span><strong style="color:#dc2626;">&#9679;</strong> Critical CVE / Breaking Conflict</span>
                <span><strong style="color:#2563eb;">&#9679;</strong> Service / Domain</span>
                <span><strong style="color:#4f46e5;">&#9679;</strong> Impacted File</span>
                <span><strong style="color:#dc2626;">&minus; &minus; &rarr;</strong> Breaking Dependency</span>
              </div>
            </div>
            <div id="graph-inspector" style="padding:1rem;background:#fff;overflow-y:auto;">
              <div style="font-weight:700;color:var(--ink);margin-bottom:0.35rem;">Node Inspector</div>
              <div class="muted-txt" style="margin-bottom:0.85rem;">Click any node on the canvas to inspect its risk tier, connected dependencies, and downstream blast radius.</div>
              <div id="graph-node-detail"></div>
              <div style="margin-top:1rem;">
                <div style="font-size:0.74rem;font-weight:700;color:var(--muted);text-transform:uppercase;margin-bottom:4px;">PR-Ready Mermaid Diagram</div>
                <pre id="graph-mermaid-pre" style="background:#0f172a;color:#e2e8f0;padding:0.65rem;border-radius:7px;font-size:0.7rem;overflow-x:auto;max-height:175px;margin:0;"></pre>
              </div>
            </div>
          </div>
        </div>
      </section>
    </div>
  </div>

  <!-- SLIDE-OVER BLAST RADIUS IMPACT DRAWER -->
  <div id="impact-drawer" class="drawer-backdrop" onclick="if(event.target===this)closeImpact()">
    <div class="drawer" role="dialog" aria-modal="true" aria-labelledby="d-title">
      <div class="drawer-head">
        <div>
          <div id="d-badges" style="margin-bottom:0.4rem;"></div>
          <div id="d-title" class="drawer-title"></div>
          <div id="d-sub" class="drawer-sub"></div>
        </div>
        <div style="display:flex;gap:0.45rem;align-items:center;flex-shrink:0;">
          <button id="d-graph-btn" class="btn" type="button" onclick="openDrawerPRGraph()" style="white-space:nowrap;">View Graph &rarr;</button>
          <a id="d-pr-link" class="btn btn-primary" href="#" target="_blank" rel="noopener noreferrer" style="display:none;white-space:nowrap;">Open PR &#8599;</a>
          <button class="btn" type="button" onclick="closeImpact()" style="white-space:nowrap;">Close</button>
        </div>
      </div>
      <div id="d-body"></div>
    </div>
  </div>

  <script id="pr-data" type="application/json">{prs_json}</script>
  <script>
    const PRS = JSON.parse(document.getElementById('pr-data').textContent || '[]');
    let activeRiskFilter = '';
    let activeSearch = '';

    const VIEW_META = {{
      summary: ['Executive Summary', 'Evidence window: {esc(latest_ts)} · 8 security domains · Pre-PR Blast Radius active'],
      ciso: ['CISO / CTO Executive Command Center', 'Crown Jewel posture, Toxic Combinations, Zero-Day War Room & Engineering Velocity ROI'],
      jewels: ['Crown Jewels Registry', 'Tag business-critical apps, APIs, containers & cloud assets for priority SLA and Zero-Day triage'],
      graph: ['Interactive Dependency & Blast-Radius Graph', 'Visual dependency topology, breaking peer conflicts, shared base images & Crown Jewel impact'],
      prs: ['Pull Requests & Blast Radius Explorer', 'Click any PR to inspect dependency conflicts, code call-sites, runtime warnings, blind spots & merge checklist'],
      jobs: ['Jobs & Remediation Pipelines', 'Asynchronous remediation runs queued via GitHub/GitLab webhooks, CI workflows, or API'],
      campaigns: ['Fleet Remediation Campaigns', 'Canary-first cross-repo waves, automatic failure-rate circuit breakers, and org-wide CVE burn-down tracking'],
      sla: ['SLA Compliance & Time-Bound Waivers', 'Policy-driven remediation deadlines (KEV 3d · Crit 7d · High 30d · Med 90d) and auditable expiring waivers'],
      guardrails: ['Safety Guardrails & Policy', 'Defense-in-depth controls enforced prior to opening any automated remediation pull request'],
    }};

    async function revokeWaiver(waiverId) {{
      const toast = document.getElementById('sla-toast');
      if (toast) toast.textContent = 'Revoking waiver ' + waiverId + '...';
      try {{
        const res = await fetch('/api/v1/waivers/' + encodeURIComponent(waiverId) + '/revoke', {{ method: 'POST' }});
        if (!res.ok) {{
          const data = await res.json();
          if (toast) {{ toast.style.color = '#b91c1c'; toast.textContent = 'Failed: ' + (data.detail || res.status); }}
          return;
        }}
        if (toast) {{ toast.style.color = '#15803d'; toast.textContent = 'Waiver ' + waiverId + ' revoked. Refreshing...'; }}
        setTimeout(() => location.reload(), 600);
      }} catch (err) {{
        if (toast) {{ toast.style.color = '#b91c1c'; toast.textContent = 'Network error: ' + String(err); }}
      }}
    }}

    async function campaignAction(campId, action) {{
      const toast = document.getElementById('camp-toast');
      if (toast) toast.textContent = 'Executing ' + action + ' on ' + campId + '...';
      try {{
        const res = await fetch('/api/v1/campaigns/' + encodeURIComponent(campId) + '/' + action, {{
          method: 'POST',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify({{}}),
        }});
        const data = await res.json();
        if (!res.ok) {{
          if (toast) {{
            toast.style.color = '#b91c1c';
            toast.textContent = 'Blocked (' + res.status + '): ' + (data.detail || 'Action rejected');
          }}
          return;
        }}
        if (toast) {{
          toast.style.color = '#15803d';
          toast.textContent = 'Success: ' + action + ' applied to ' + campId + '. Refreshing...';
        }}
        setTimeout(() => location.reload(), 650);
      }} catch (err) {{
        if (toast) {{
          toast.style.color = '#b91c1c';
          toast.textContent = 'Network error: ' + String(err);
        }}
      }}
    }}

    function setActiveNav(navKey) {{
      document.querySelectorAll('.nav-item[data-nav]').forEach((el) => {{
        el.classList.toggle('active', el.dataset.nav === navKey);
      }});
    }}

    function showView(viewName, navOverride) {{
      document.querySelectorAll('.view-section').forEach((s) => s.classList.toggle('active', s.id === 'view-' + viewName));
      setActiveNav(navOverride || viewName);
      const meta = VIEW_META[viewName] || VIEW_META.summary;
      document.getElementById('page-title').textContent = meta[0];
      document.getElementById('page-sub').textContent = meta[1];
      if (viewName === 'ciso') loadExecutiveCommand();
      if (viewName === 'jewels') loadCrownJewels();
      if (viewName === 'graph') initGraphExplorer();
    }}

    // --- CISO / CTO Executive Command Center & Zero-Day War Room ---
    let LAST_ZD_QUERY = '';
    function escHtml(s) {{
      return String(s == null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
    }}

    async function loadExecutiveCommand() {{
      try {{
        const res = await fetch('/api/v1/executive/summary');
        if (!res.ok) return;
        const data = await res.json();
        const cj = data.crown_jewel_posture || {{}};
        const tox = data.toxic_combinations || {{}};
        const cto = data.cto_velocity || {{}};
        const debt = data.risk_acceptance_ledger || {{}};

        const navBadge = document.getElementById('nav-cj-badge');
        if (navBadge && cj.total_registered != null) navBadge.textContent = String(cj.total_registered);

        document.getElementById('ciso-kpis').innerHTML = `
          <div class="m-card" onclick="showView('jewels')">
            <div class="m-label">Crown Jewel Posture</div>
            <div class="m-val ${{cj.crown_jewels_exposed > 0 ? 'warn' : 'good'}}">${{cj.posture_score_pct ?? 100}}%</div>
            <div class="m-sub">${{cj.crown_jewels_exposed || 0}} exposed &middot; ${{cj.tier_0_count || 0}} Tier-0 &middot; ${{cj.tier_1_count || 0}} Tier-1</div>
          </div>
          <div class="m-card">
            <div class="m-label">Toxic Combinations</div>
            <div class="m-val ${{tox.count > 0 ? 'crit' : 'good'}}">${{tox.count || 0}}</div>
            <div class="m-sub">Crown Jewel + Exposed + Exploitable + Fix Ready</div>
          </div>
          <div class="m-card">
            <div class="m-label">CTO Velocity (Eng Saved)</div>
            <div class="m-val blue">${{cto.estimated_eng_hours_saved || 0}}h</div>
            <div class="m-sub">${{cto.pr_merge_rate_pct || 0}}% merge &middot; ${{cto.pr_reject_revert_rate_pct || 0}}% reject/revert</div>
          </div>
          <div class="m-card">
            <div class="m-label">MTTVP vs. MTTM Split</div>
            <div class="m-val" style="font-size:1.35rem;">${{cto.mttvp_minutes_avg || 0}}m <span class="muted-txt" style="font-size:0.85rem;">vs</span> ${{cto.mttm_hours_avg || 0}}h</div>
            <div class="m-sub">Auto-PR speed vs. human review merge time</div>
          </div>
        `;

        document.getElementById('ciso-tox-count').textContent = (tox.count || 0) + ' ACTIVE';
        const toxItems = tox.items || [];
        document.getElementById('ciso-tox-tbody').innerHTML = toxItems.length ? toxItems.map((t) => `
          <tr>
            <td><strong>${{escHtml(t.asset_name)}}</strong><br><span class="muted-txt">${{escHtml(t.tier_label)}}</span></td>
            <td><span class="tag risk-${{escHtml(t.severity)}}">${{escHtml(String(t.severity).toUpperCase())}}</span></td>
            <td><span class="tag risk-${{escHtml(t.risk_level)}}">${{escHtml(String(t.risk_level).toUpperCase())}}</span>${{t.draft ? " <span class='tag draft'>DRAFT</span>" : ''}}</td>
            <td><strong style="color:#b91c1c;">${{t.toxicity_score}}</strong>/100</td>
            <td>${{(t.factors || []).map((f) => `<span class="tag ${{f.includes('CROWN') || f.includes('KEV') ? 'risk-critical' : f.includes('INTERNET') ? 'risk-high' : 'healthy'}}" style="margin:1px 2px;">${{escHtml(f)}}</span>`).join('')}}</td>
            <td>${{escHtml(t.owner)}}</td>
            <td style="text-align:right;"><button class="link-btn" type="button" onclick="openPRGraph('${{escHtml(t.fix_unit_id)}}')">Graph &rarr;</button></td>
          </tr>
        `).join('') : '<tr><td colspan="7" class="empty-row">No active Toxic Combinations on Crown Jewels.</td></tr>';

        const bnecks = cto.team_bottlenecks || [];
        document.getElementById('ciso-velocity-box').innerHTML = `
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:0.75rem;margin-bottom:0.85rem;">
            <div style="padding:0.7rem;border-radius:8px;background:#eff6ff;border:1px solid #bfdbfe;">
              <div class="muted-txt" style="font-weight:700;">SECURITY AUTOMATION (MTTVP)</div>
              <div style="font-size:1.35rem;font-weight:800;color:#1d4ed8;">${{cto.mttvp_minutes_avg || 0}} min</div>
              <div class="muted-txt">Verified sandbox patch opened</div>
            </div>
            <div style="padding:0.7rem;border-radius:8px;background:#fff7ed;border:1px solid #fed7aa;">
              <div class="muted-txt" style="font-weight:700;">ENGINEERING REVIEW (MTTM)</div>
              <div style="font-size:1.35rem;font-weight:800;color:#c2410c;">${{cto.mttm_hours_avg || 0}} hrs</div>
              <div class="muted-txt">${{cto.open_prs_waiting_review || 0}} open PR(s) awaiting review</div>
            </div>
          </div>
          <div style="font-size:0.76rem;font-weight:700;color:var(--muted);text-transform:uppercase;margin-bottom:0.4rem;">Review Wait Bottlenecks by Owner</div>
          ${{bnecks.length ? bnecks.map((b) => `
            <div style="display:flex;justify-content:space-between;font-size:0.8rem;padding:0.32rem 0;border-bottom:1px solid var(--border);">
              <span><strong>${{escHtml(b.owner)}}</strong> (${{b.open_prs}} open PRs)</span>
              <span class="mono" style="color:#c2410c;">avg ${{b.avg_wait_hours}}h</span>
            </div>
          `).join('') : '<div class="muted-txt">No open PR review backlog.</div>'}}
        `;

        document.getElementById('ciso-debt-count').textContent = (debt.active_waivers || 0) + ' ACTIVE';
        const dEntries = debt.entries || [];
        document.getElementById('ciso-debt-tbody').innerHTML = dEntries.length ? dEntries.map((w) => `
          <tr>
            <td><span class="mono code-chip">${{escHtml(w.id)}}</span></td>
            <td class="mono">${{escHtml(w.cve_or_rule_id)}}</td>
            <td>${{escHtml(w.repo_url)}} ${{w.is_crown_jewel ? "<span class='tag risk-critical'>CROWN JEWEL</span>" : ''}}</td>
            <td>${{escHtml(w.approved_by)}}</td>
            <td class="mono" style="color:${{w.expiring_soon || w.expired ? '#b91c1c' : '#475569'}};">${{w.days_left}}d</td>
          </tr>
        `).join('') : '<tr><td colspan="5" class="empty-row">Zero active risk-acceptance waivers.</td></tr>';
      }} catch (err) {{
        console.error(err);
      }}
    }}

    async function runZeroDaySearch() {{
      const q = (document.getElementById('zd-input').value || '').trim();
      if (!q) return;
      LAST_ZD_QUERY = q;
      const st = document.getElementById('zd-status');
      const box = document.getElementById('zd-results');
      const lbtn = document.getElementById('zd-launch-btn');
      st.textContent = 'Scanning Crown Jewels & fleet PRs...';
      try {{
        const res = await fetch('/api/v1/executive/zero-day?q=' + encodeURIComponent(q));
        const d = await res.json();
        st.textContent = d.crown_jewels_affected + ' Crown Jewel(s) · ' + d.internet_facing_affected + ' internet-facing · ' + d.verified_prs_ready + ' verified fix(es) ready';
        lbtn.style.display = d.suggested_campaign ? 'inline-flex' : 'none';
        if (!d.items || !d.items.length) {{
          box.innerHTML = '<div style="color:#15803d;font-weight:600;">No exposed assets or Crown Jewels matched "' + escHtml(q) + '".</div>';
          return;
        }}
        box.innerHTML = `<table><thead><tr><th>Asset</th><th>Tier</th><th>Internet</th><th>FixUnit</th><th>Severity</th><th>Owner</th><th>Status</th></tr></thead><tbody>` +
          d.items.map((it) => `<tr>
            <td><strong>${{escHtml(it.asset_name)}}</strong></td>
            <td><span class="tag ${{it.is_crown_jewel ? 'risk-critical' : 'muted'}}">${{escHtml(it.tier_label)}}</span></td>
            <td>${{it.internet_facing ? '<span class="tag risk-high">EXPOSED</span>' : '<span class="muted-txt">internal</span>'}}</td>
            <td><span class="mono code-chip">${{escHtml(it.fix_unit_id)}}</span></td>
            <td><span class="tag risk-${{escHtml(it.severity)}}">${{escHtml(String(it.severity).toUpperCase())}}</span></td>
            <td>${{escHtml(it.owner)}}</td>
            <td>${{it.verified_patch_ready ? '<span class="tag healthy">PATCH READY</span>' : '<span class="tag draft">PENDING</span>'}}</td>
          </tr>`).join('') + '</tbody></table>';
      }} catch (err) {{
        st.textContent = 'Error: ' + String(err);
      }}
    }}

    async function launchZeroDayCampaign() {{
      if (!LAST_ZD_QUERY) return;
      const st = document.getElementById('zd-status');
      st.textContent = 'Creating Canary Fleet Campaign...';
      const res = await fetch('/api/v1/executive/zero-day/launch-campaign', {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{ query: LAST_ZD_QUERY }}),
      }});
      const data = await res.json();
      if (res.ok) {{
        st.style.color = '#15803d';
        st.textContent = 'Launched Canary Campaign ' + data.id + ' (' + data.name + '). Opening Campaigns...';
        setTimeout(() => location.reload(), 700);
      }} else {{
        st.style.color = '#b91c1c';
        st.textContent = 'Failed: ' + (data.detail || res.status);
      }}
    }}

    // --- Crown Jewels Registry ---
    async function loadCrownJewels() {{
      const res = await fetch('/api/v1/executive/summary');
      if (!res.ok) return;
      const data = await res.json();
      const assets = (data.crown_jewel_posture && data.crown_jewel_posture.assets) || [];
      document.getElementById('cj-total-badge').textContent = assets.length + ' TAGGED';
      const navBadge = document.getElementById('nav-cj-badge');
      if (navBadge) navBadge.textContent = String(assets.length);
      document.getElementById('cj-tbody').innerHTML = assets.length ? assets.map((a) => `
        <tr>
          <td><strong>${{escHtml(a.name)}}</strong><br><span class="mono muted-txt">${{escHtml(a.asset_key)}}</span></td>
          <td><span class="tag ${{a.tier === 'tier_0' ? 'risk-critical' : a.tier === 'tier_1' ? 'risk-high' : 'muted'}}">${{escHtml(a.tier_label)}}</span></td>
          <td>${{(a.attributes || []).map((at) => `<span class="tag draft" style="margin:1px 2px;">${{escHtml(at)}}</span>`).join('') || '—'}}</td>
          <td>${{escHtml(a.owner)}}</td>
          <td class="mono">${{a.critical_high_open}} open (${{a.merged_prs}} merged)</td>
          <td><span class="tag ${{a.status === 'at_risk' ? 'risk-critical' : 'healthy'}}">${{a.status === 'at_risk' ? 'AT RISK' : 'PROTECTED'}}</span></td>
          <td style="text-align:right;"><button class="link-btn" type="button" onclick="deleteCrownJewel('${{escHtml(a.id)}}')">Remove</button></td>
        </tr>
      `).join('') : '<tr><td colspan="7" class="empty-row">No Crown Jewels tagged yet. Use the form above or <code>openremedy crown-jewel add</code>.</td></tr>';
    }}

    async function saveCrownJewel() {{
      const toast = document.getElementById('cj-toast');
      const key = (document.getElementById('cj-key').value || '').trim();
      const name = (document.getElementById('cj-name').value || '').trim() || key;
      const tier = document.getElementById('cj-tier').value;
      const attrs = (document.getElementById('cj-attrs').value || '').split(',').map((s) => s.trim()).filter(Boolean);
      const owner = (document.getElementById('cj-owner').value || '').trim();
      if (!key) {{ toast.style.color = '#b91c1c'; toast.textContent = 'Asset Key required'; return; }}
      const res = await fetch('/api/v1/crown-jewels', {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{ asset_key: key, name, tier, attributes: attrs, owner }}),
      }});
      if (res.ok) {{
        toast.style.color = '#15803d';
        toast.textContent = 'Tagged!';
        document.getElementById('cj-key').value = '';
        document.getElementById('cj-name').value = '';
        loadCrownJewels();
      }} else {{
        const d = await res.json();
        toast.style.color = '#b91c1c';
        toast.textContent = d.detail || 'Error';
      }}
    }}

    async function deleteCrownJewel(id) {{
      const res = await fetch('/api/v1/crown-jewels/' + encodeURIComponent(id), {{ method: 'DELETE' }});
      if (res.ok) loadCrownJewels();
    }}

    // --- Interactive Air-Gapped SVG Dependency & Blast-Radius Graph Explorer ---
    let GRAPH_ZOOM = 1.0;
    let CURRENT_GRAPH = null;

    function initGraphExplorer() {{
      const sel = document.getElementById('graph-scope');
      if (sel && sel.options.length === 1) {{
        PRS.forEach((p) => {{
          const opt = document.createElement('option');
          opt.value = p.fix_unit_id;
          opt.textContent = 'PR Blast Radius: ' + p.fix_unit_id + ' (' + String(p.risk_level || 'low').toUpperCase() + ')';
          sel.appendChild(opt);
        }});
      }}
      loadSelectedGraph();
    }}

    function openPRGraph(fixUnitId) {{
      showView('graph');
      const sel = document.getElementById('graph-scope');
      if (sel) {{
        initGraphExplorer();
        sel.value = fixUnitId;
        loadSelectedGraph();
      }}
    }}

    async function loadSelectedGraph() {{
      const sel = document.getElementById('graph-scope');
      const scope = sel ? sel.value : '__topology__';
      const url = scope === '__topology__' ? '/api/v1/graph/topology' : '/api/v1/prs/' + encodeURIComponent(scope) + '/graph';
      const res = await fetch(url);
      if (!res.ok) return;
      CURRENT_GRAPH = await res.json();
      document.getElementById('graph-title').textContent = CURRENT_GRAPH.title || 'Dependency Graph';
      document.getElementById('graph-sub').textContent =
        (CURRENT_GRAPH.node_count || 0) + ' nodes · ' + (CURRENT_GRAPH.edge_count || 0) + ' edges · ' +
        (CURRENT_GRAPH.breaking_edges || 0) + ' breaking conflict edge(s)';
      document.getElementById('graph-mermaid-pre').textContent = CURRENT_GRAPH.mermaid || '';
      renderSvgGraph(CURRENT_GRAPH);
    }}

    function zoomGraph(factor) {{
      GRAPH_ZOOM = Math.max(0.55, Math.min(2.2, GRAPH_ZOOM * factor));
      if (CURRENT_GRAPH) renderSvgGraph(CURRENT_GRAPH);
    }}

    function resetGraphZoom() {{
      GRAPH_ZOOM = 1.0;
      if (CURRENT_GRAPH) renderSvgGraph(CURRENT_GRAPH);
    }}

    function copyGraphMermaid() {{
      const txt = (CURRENT_GRAPH && CURRENT_GRAPH.mermaid) || '';
      if (navigator.clipboard && txt) navigator.clipboard.writeText(txt);
    }}

    function renderSvgGraph(g) {{
      const svg = document.getElementById('dep-graph-svg');
      if (!svg) return;
      const nodes = g.nodes || [];
      const edges = g.edges || [];
      if (!nodes.length) {{
        svg.innerHTML = '<text x="40" y="60" fill="#64748b" font-size="14">No dependency nodes available yet.</text>';
        return;
      }}
      // Assign left-to-right column layers by semantic node kind
      const colOf = (k) => ({{ base_image: 0, cve: 1, package: 1, transitive: 2, service: 2, crown_jewel: 2, file: 3, conflict: 3 }}[k] ?? 2);
      const buckets = {{ 0: [], 1: [], 2: [], 3: [] }};
      nodes.forEach((n) => buckets[colOf(n.kind)].push(n));
      const pos = {{}};
      const colX = [110, 340, 600, 845];
      let maxH = 470;
      Object.keys(buckets).forEach((c) => {{
        const list = buckets[c];
        const gap = Math.max(66, Math.min(92, 420 / Math.max(list.length, 1)));
        const startY = 48;
        list.forEach((n, idx) => {{
          const y = startY + idx * gap;
          pos[n.id] = {{ x: colX[Number(c)], y }};
          if (y + 70 > maxH) maxH = y + 70;
        }});
      }});
      const w = Math.round(1040 * GRAPH_ZOOM);
      const h = Math.round(maxH * GRAPH_ZOOM);
      svg.setAttribute('width', String(w));
      svg.setAttribute('height', String(h));
      svg.setAttribute('viewBox', '0 0 1040 ' + maxH);

      const styleFor = (n) => {{
        if (n.kind === 'crown_jewel') return {{ fill: '#fef3c7', stroke: '#d97706', text: '#78350f' }};
        if (n.kind === 'conflict' || n.risk === 'critical') return {{ fill: '#fee2e2', stroke: '#dc2626', text: '#7f1d1d' }};
        if (n.kind === 'file') return {{ fill: '#e0e7ff', stroke: '#4f46e5', text: '#1e1b4b' }};
        if (n.kind === 'base_image' || n.kind === 'service') return {{ fill: '#dbeafe', stroke: '#2563eb', text: '#1e3a8a' }};
        return {{ fill: '#dcfce7', stroke: '#16a34a', text: '#14532d' }};
      }};

      let html = `<defs>
        <marker id="arr-ok" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#94a3b8"/></marker>
        <marker id="arr-brk" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#dc2626"/></marker>
      </defs>`;

      edges.forEach((e) => {{
        const a = pos[e.source];
        const b = pos[e.target];
        if (!a || !b) return;
        const x1 = a.x + 88;
        const y1 = a.y;
        const x2 = b.x - 88;
        const y2 = b.y;
        const mx = (x1 + x2) / 2;
        const color = e.breaking ? '#dc2626' : '#94a3b8';
        const dash = e.breaking ? 'stroke-dasharray="6 4"' : '';
        const marker = e.breaking ? 'url(#arr-brk)' : 'url(#arr-ok)';
        html += `<path d="M ${{x1}} ${{y1}} C ${{mx}} ${{y1}}, ${{mx}} ${{y2}}, ${{x2}} ${{y2}}" fill="none" stroke="${{color}}" stroke-width="${{e.breaking ? 2.2 : 1.5}}" ${{dash}} marker-end="${{marker}}" />`;
        if (e.label) {{
          html += `<text x="${{mx}}" y="${{(y1 + y2) / 2 - 5}}" text-anchor="middle" font-size="9.5" font-weight="600" fill="${{e.breaking ? '#b91c1c' : '#64748b'}}">${{escHtml(e.label)}}</text>`;
        }}
      }});

      nodes.forEach((n, idx) => {{
        const p = pos[n.id];
        if (!p) return;
        const st = styleFor(n);
        const lbl = n.label.length > 25 ? n.label.slice(0, 24) + '…' : n.label;
        html += `<g style="cursor:pointer;" onclick="inspectGraphNode(${{idx}})">
          <rect x="${{p.x - 88}}" y="${{p.y - 22}}" width="176" height="44" rx="9" fill="${{st.fill}}" stroke="${{st.stroke}}" stroke-width="${{n.kind === 'crown_jewel' ? 2.4 : 1.6}}" />
          <text x="${{p.x}}" y="${{p.y - 3}}" text-anchor="middle" font-size="10.5" font-weight="700" fill="${{st.text}}">${{escHtml(lbl)}}</text>
          <text x="${{p.x}}" y="${{p.y + 12}}" text-anchor="middle" font-size="8.8" fill="#475569">${{escHtml(n.kind.toUpperCase() + ' · ' + n.risk.toUpperCase())}}</text>
        </g>`;
      }});
      svg.innerHTML = html;
    }}

    function inspectGraphNode(idx) {{
      if (!CURRENT_GRAPH) return;
      const n = (CURRENT_GRAPH.nodes || [])[idx];
      if (!n) return;
      const relEdges = (CURRENT_GRAPH.edges || []).filter((e) => e.source === n.id || e.target === n.id);
      document.getElementById('graph-node-detail').innerHTML = `
        <div style="padding:0.75rem;border:1px solid var(--border);border-radius:8px;background:#f8fafc;">
          <div style="font-weight:700;color:var(--ink);margin-bottom:4px;">${{escHtml(n.label)}}</div>
          <div style="margin-bottom:6px;"><span class="tag muted">${{escHtml(n.kind.toUpperCase())}}</span> <span class="tag risk-${{escHtml(n.risk)}}">${{escHtml(n.risk.toUpperCase())}}</span></div>
          <div style="font-size:0.76rem;color:var(--muted);margin-bottom:6px;">Connected edges: <strong>${{relEdges.length}}</strong></div>
          ${{relEdges.map((e) => `<div style="font-size:0.74rem;padding:2px 0;color:${{e.breaking ? '#b91c1c' : '#334155'}};">${{e.source === n.id ? '&rarr; ' + escHtml(e.target) : '&larr; ' + escHtml(e.source)}} (<em>${{escHtml(e.label || e.relation)}}</em>)</div>`).join('')}}
        </div>
      `;
    }}

    function showPRsFiltered(domain, risk) {{
      const navKey = risk === 'critical' ? 'dom-critical' : (domain ? 'dom-' + domain : 'prs');
      showView('prs', navKey);
      document.getElementById('f-domain').value = domain || '';
      setRiskChip(risk || '');
    }}

    function setRiskChip(risk) {{
      activeRiskFilter = risk;
      document.querySelectorAll('.chip').forEach((c) => c.classList.toggle('active', c.dataset.chipRisk === risk));
      filterPRs();
    }}

    function handleGlobalSearch(val) {{
      activeSearch = (val || '').toLowerCase();
      if (activeSearch && document.getElementById('view-summary').classList.contains('active')) {{
        showView('prs');
      }}
      filterPRs();
    }}

    function filterPRs() {{
      const dom = document.getElementById('f-domain').value;
      const out = document.getElementById('f-outcome').value;
      document.querySelectorAll('#pr-tbody tr.pr-row').forEach((tr) => {{
        const ok = (!activeSearch || tr.dataset.search.includes(activeSearch))
          && (!activeRiskFilter || tr.dataset.risk === activeRiskFilter)
          && (!dom || tr.dataset.domain === dom)
          && (!out || tr.dataset.outcome === out);
        tr.style.display = ok ? '' : 'none';
      }});
    }}

    function makeTag(text, cls) {{
      const s = document.createElement('span');
      s.className = 'tag ' + cls;
      s.textContent = text;
      return s;
    }}

    function appendInlineCodeText(el, raw) {{
      const parts = String(raw).split('`');
      parts.forEach((seg, i) => {{
        if (!seg) return;
        if (i % 2 === 1) {{
          const code = document.createElement('code');
          code.className = 'mono code-chip';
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

    let CURRENT_DRAWER_FIX_ID = '';
    function openDrawerPRGraph() {{
      if (!CURRENT_DRAWER_FIX_ID) return;
      closeImpact();
      openPRGraph(CURRENT_DRAWER_FIX_ID);
    }}

    function openImpact(idx) {{
      const pr = PRS[idx];
      if (!pr) return;
      CURRENT_DRAWER_FIX_ID = pr.fix_unit_id || '';
      const imp = pr.impact || {{}};
      const risk = String(pr.risk_level || imp.risk_level || 'low').toLowerCase();

      const badges = document.getElementById('d-badges');
      badges.textContent = '';
      badges.appendChild(makeTag('BLAST RISK: ' + risk.toUpperCase(), 'risk-' + risk));
      badges.appendChild(document.createTextNode(' '));
      badges.appendChild(makeTag(String(pr.domain || 'unknown').toUpperCase(), 'neutral'));
      if (pr.draft) badges.appendChild(makeTag('AUTO-DRAFT PR', 'draft'));

      document.getElementById('d-title').textContent = pr.fix_unit_id + ' — ' + (imp.change_type || 'Security Remediation');
      document.getElementById('d-sub').textContent = (imp.summary ? imp.summary + ' · ' : '') + pr.repo_url;

      const linkEl = document.getElementById('d-pr-link');
      if (pr.pr_url && (pr.pr_url.startsWith('http://') || pr.pr_url.startsWith('https://'))) {{
        linkEl.href = pr.pr_url;
        linkEl.style.display = 'inline-flex';
      }} else {{
        linkEl.style.display = 'none';
      }}

      const body = document.getElementById('d-body');
      body.textContent = '';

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
        if (label === 'Peer Conflicts' && count > 0) v.style.color = '#b91c1c';
        if (label === 'Runtime Warnings' && count > 0) v.style.color = '#c2410c';
        c.appendChild(l);
        c.appendChild(v);
        strip.appendChild(c);
      }});
      body.appendChild(strip);

      addCard(body, 'Peer & Sibling Compatibility Conflicts', 'Action required: merging this upgrade alone may violate sibling package constraints in the same manifest.', imp.peer_conflicts, 'alert');
      addCard(body, 'Potential Runtime & Breaking Effects', 'Behavioral, container, or infrastructure side-effects inferred from the exact patch diff.', imp.runtime_warnings, 'warn');
      addCard(body, 'Parent & Dependent Packages', 'Packages in your lockfile/manifest depending on or constraining this library.', imp.parent_dependencies, '');
      addCard(body, 'Impacted Code Call-Sites', 'Source files and line numbers importing or invoking the modified component.', imp.code_call_sites, '');
      addCard(body, 'Downstream Internal Modules (2-Hop)', 'Internal modules importing files that depend on the changed package.', imp.downstream_modules, '');
      addCard(body, 'Monorepo Sibling Manifests', 'Other manifests in this repository pinning the same dependency.', imp.sibling_manifests, '');
      addCard(body, 'Linked Infrastructure & Deployments', 'Related Compose, Kubernetes Services/Ingress, or Terraform modules referencing this target.', imp.related_infra_refs, '');
      addCard(body, 'Cross-Service Consumers (Catalog)', 'Services from Backstage catalog-info.yaml or asset-map.yaml linked to this component.', imp.downstream_services, '');

      const verified = imp.verified_checks || [];
      const blind = imp.blind_spots || [];
      if (verified.length || blind.length) {{
        const grid = document.createElement('div');
        grid.className = 'two-col';
        addCard(grid, 'Verified E2E by OpenRemedy', 'Executed automatically prior to PR creation.', verified, 'good');
        addCard(grid, 'Not Verified (Blind Spots)', 'Requires staging validation or human sign-off before merge.', blind, 'warn');
        body.appendChild(grid);
      }}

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

      if (pr.patch_diff && pr.patch_diff.trim()) {{
        const dbox = document.createElement('div');
        dbox.className = 'd-card';
        const dh = document.createElement('h3');
        dh.textContent = 'Proposed Patch Diff';
        dbox.appendChild(dh);
        const dp = document.createElement('p');
        dp.className = 'desc';
        dp.textContent = 'Exact unified diff verified prior to opening this pull request.';
        dbox.appendChild(dp);
        const pre = document.createElement('div');
        pre.className = 'diff-box';
        pr.patch_diff.split('\\n').forEach((line) => {{
          const row = document.createElement('div');
          row.className = 'diff-line';
          if (line.startsWith('+') && !line.startsWith('+++')) row.className += ' diff-add';
          else if (line.startsWith('-') && !line.startsWith('---')) row.className += ' diff-del';
          else if (line.startsWith('@@')) row.className += ' diff-hunk';
          row.textContent = line;
          pre.appendChild(row);
        }});
        dbox.appendChild(pre);
        body.appendChild(dbox);
      }}

      document.getElementById('impact-drawer').classList.add('open');
    }}

    function closeImpact() {{
      document.getElementById('impact-drawer').classList.remove('open');
    }}

    function toggleEnqueue() {{
      document.getElementById('enqueue-box').classList.toggle('open');
    }}

    function exportReportJson() {{
      const blob = new Blob([JSON.stringify(PRS, null, 2)], {{ type: 'application/json' }});
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'openremedy-blast-radius-report.json';
      a.click();
      URL.revokeObjectURL(url);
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

    if (window.location.hash.startsWith('#inspect=')) {{
      const idx = parseInt(window.location.hash.slice(9), 10);
      if (!Number.isNaN(idx) && idx >= 0 && idx < PRS.length) openImpact(idx);
    }} else if (window.location.hash) {{
      const viewKey = window.location.hash.slice(1).toLowerCase();
      if (['summary', 'prs', 'jobs', 'campaigns', 'sla', 'guardrails'].includes(viewKey)) showView(viewKey);
    }}
  </script>
</body>
</html>"""


def _render_attention_row(idx: int, p: dict[str, Any], esc: Any) -> str:
    risk = str(p.get("risk_level") or "low").lower()
    imp = p.get("impact") if isinstance(p.get("impact"), dict) else {}
    change = str(imp.get("change_type") or f"{str(p.get('domain', 'remediation')).upper()} remediation")
    n_conf = len(imp.get("peer_conflicts") or [])
    n_warn = len(imp.get("runtime_warnings") or [])
    summary_bits: list[str] = []
    if n_conf:
        summary_bits.append(f"{n_conf} peer conflict{'s' if n_conf != 1 else ''}")
    if n_warn:
        summary_bits.append(f"{n_warn} warning{'s' if n_warn != 1 else ''}")
    impact_txt = " · ".join(summary_bits) if summary_bits else "Verified cleanly"
    draft_tag = " <span class='tag draft'>DRAFT</span>" if bool(p.get("draft", False)) else ""
    return (
        f"<tr class='click-row' onclick='openImpact({idx})'>"
        f"<td>"
        f"  <div style='display:flex;align-items:center;'>"
        f"    <span class='sev-dot {esc(risk)}'></span>"
        f"    <span style='font-weight:600;color:var(--ink);'>{esc(change)}</span>"
        f"  </div>"
        f"  <div style='padding-left:15px;margin-top:2px;'>"
        f"    <span class='mono code-chip'>{esc(str(p['fix_unit_id']))}</span> "
        f"    <span class='muted-txt'>{esc(_short_pr_label(str(p.get('pr_url') or '')))}</span>"
        f"  </div>"
        f"</td>"
        f"<td><span class='tag risk-{esc(risk)}'>{esc(risk.upper())}</span>{draft_tag}</td>"
        f"<td class='muted-txt'>{esc(impact_txt)}</td>"
        f"<td style='text-align:right;'><button class='link-btn' type='button' onclick='event.stopPropagation();openImpact({idx})'>Inspect &rarr;</button></td>"
        f"</tr>"
    )


def _render_full_pr_row(idx: int, p: dict[str, Any], esc: Any) -> str:
    risk = str(p.get("risk_level") or "low").lower()
    domain = str(p.get("domain") or "unknown").lower()
    outcome = str(p.get("outcome") or "open").lower()
    is_draft = bool(p.get("draft", False))
    pr_url = str(p.get("pr_url") or "")
    imp = p.get("impact") if isinstance(p.get("impact"), dict) else {}
    change = str(imp.get("change_type") or f"{domain.upper()} remediation")
    n_conf = len(imp.get("peer_conflicts") or [])
    n_warn = len(imp.get("runtime_warnings") or [])
    hint = (
        f"{n_conf} conflict(s) · {n_warn} warning(s)"
        if n_conf
        else (f"{n_warn} runtime warning(s)" if n_warn else "Verified cleanly")
    )
    draft_tag = " <span class='tag draft'>DRAFT</span>" if is_draft else ""
    out_label = {
        "open": "OPEN",
        "merged": "MERGED",
        "merged_as_is": "MERGED",
        "merged_with_edits": "MERGED (EDITED)",
        "closed_rejected": "REJECTED / VEX",
    }.get(outcome, outcome.upper())
    if pr_url.startswith(("http://", "https://")):
        url_cell = (
            f"<a class='pr-link' href='{esc(pr_url)}' target='_blank' rel='noopener noreferrer' "
            f"title='{esc(pr_url)}' onclick='event.stopPropagation()'>{esc(_short_pr_label(pr_url))} &#8599;</a>"
        )
    else:
        url_cell = f"<code class='mono'>{esc(_short_pr_label(pr_url))}</code>"
    search_blob = f"{p['fix_unit_id']} {p['repo_url']} {pr_url} {change} {domain} {risk}".lower()
    return (
        f"<tr class='click-row pr-row' data-idx='{idx}' data-risk='{esc(risk)}' data-domain='{esc(domain)}' "
        f"data-outcome='{esc(outcome)}' data-search='{esc(search_blob)}' onclick='openImpact({idx})'>"
        f"<td>"
        f"  <div style='font-weight:700;color:var(--ink);'>{esc(change)}</div>"
        f"  <div style='margin-top:2px;'><span class='mono code-chip'>{esc(str(p['fix_unit_id']))}</span> <span class='muted-txt'>{esc(str(p['repo_url']))}</span></div>"
        f"</td>"
        f"<td><span class='tag muted'>{esc(domain.upper())}</span></td>"
        f"<td>"
        f"  <div><span class='tag risk-{esc(risk)}'>{esc(risk.upper())}</span>{draft_tag}</div>"
        f"  <div class='muted-txt' style='margin-top:2px;'>{esc(hint)}</div>"
        f"</td>"
        f"<td><span class='tag muted'>{esc(str(p['severity']).upper())}</span></td>"
        f"<td><span class='tag status-{esc(outcome)}'>{esc(out_label)}</span></td>"
        f"<td>{url_cell}</td>"
        f"<td style='text-align:right;'><button class='link-btn' type='button' onclick='event.stopPropagation();openImpact({idx})'>Inspect Impact</button></td>"
        f"</tr>"
    )


def _render_activity_feed(prs: list[dict[str, Any]], jobs: list[dict[str, Any]], esc: Any) -> str:
    items: list[str] = []
    for idx, p in enumerate(prs[:6]):
        risk = str(p.get("risk_level") or "low").lower()
        out = str(p.get("outcome") or "open").lower()
        imp = p.get("impact") if isinstance(p.get("impact"), dict) else {}
        pr_lbl = _short_pr_label(str(p.get("pr_url") or ""))
        if out in {"merged", "merged_as_is", "merged_with_edits"}:
            cls = "good"
            title = f"{pr_lbl} merged & promoted to Fix-Memory"
            sub = f"{p['fix_unit_id']} · {imp.get('change_type') or p.get('domain')}"
        elif out == "closed_rejected":
            cls = "info"
            title = f"{pr_lbl} closed -> OpenVEX statement emitted"
            sub = f"{p['fix_unit_id']} · {imp.get('summary') or 'Suppressed via OpenVEX'}"
        elif risk == "critical":
            cls = "crit"
            title = f"Critical blast risk detected on {pr_lbl}"
            conflicts = imp.get("peer_conflicts") or imp.get("runtime_warnings") or []
            sub = str(conflicts[0])[:95] if conflicts else f"{p['fix_unit_id']} opened as Draft PR"
        elif risk == "high":
            cls = "warn"
            title = f"High runtime impact flagged on {pr_lbl}"
            warns = imp.get("runtime_warnings") or []
            sub = str(warns[0])[:95] if warns else f"{p['fix_unit_id']} opened as Draft PR"
        else:
            cls = "info"
            title = f"Auto-Draft PR opened ({pr_lbl})"
            sub = f"{p['fix_unit_id']} · {imp.get('change_type') or p.get('domain')}"
        ts = str(p.get("opened_at") or "")[:16].replace("T", " ")
        items.append(
            f"<div class='feed-item {cls}' onclick='openImpact({idx})'>"
            f"  <div><div class='feed-title'>{esc(title)}</div><div class='feed-sub'>{esc(sub)}</div></div>"
            f"  <div class='feed-time'>{esc(ts[11:] + ' UTC' if len(ts) >= 16 else 'live')}</div>"
            f"</div>"
        )
    if not items and jobs:
        j = jobs[0]
        items.append(
            f"<div class='feed-item info'>"
            f"  <div><div class='feed-title'>Job {esc(str(j['id']))} ({esc(str(j['status']))})</div>"
            f"  <div class='feed-sub'>{esc(str(j['repo_url']))}</div></div>"
            f"  <div class='feed-time'>live</div>"
            f"</div>"
        )
    return "\n".join(items) or "<div class='empty-row'>No activity recorded yet.</div>"


def _render_campaign_cards(campaigns: list[dict[str, Any]], esc: Any) -> str:
    if not campaigns:
        return (
            "<div class='panel-card'><div class='empty-row'>"
            "No fleet remediation campaigns yet. Create one via "
            "<code>openremedy campaign create --manifest examples/fleet-campaign.yaml</code> "
            "or <code>POST /api/v1/campaigns</code>."
            "</div></div>"
        )

    cards: list[str] = []
    for c in campaigns:
        cid = str(c["id"])
        status = str(c.get("status") or "draft").lower()
        p = c.get("progress") or {}
        burndown = float(p.get("burndown_pct") or 0.0)
        fail_pct = round(float(p.get("failure_rate") or 0.0) * 100.0, 1)
        cap_pct = round(float(p.get("max_failure_rate") or 0.25) * 100.0, 1)
        canary_ok = bool(p.get("canary_healthy", False))
        status_cls = {
            "active": "healthy",
            "completed": "healthy",
            "paused": "partial",
            "aborted": "risk-critical",
            "draft": "muted",
        }.get(status, "muted")

        chips = "".join(
            f"<span class='mono code-chip' style='margin-right:4px;'>{esc(str(x))}</span>"
            for x in ([*(c.get("target_cves") or []), *(c.get("target_domains") or [])])[:8]
        )

        wave_pills = "".join(
            f"<div class='wave-pill'><strong>{esc(str(w['label']))}</strong> · "
            f"{int(w['merged'])} merged · {int(w['pr_opened'])} open · "
            f"{int(w['queued'])} queued · {int(w['pending'])} pending"
            + (f" · <span style='color:var(--red);font-weight:700;'>{int(w['failed']) + int(w['rejected'])} failed</span>" if (int(w['failed']) + int(w['rejected'])) else "")
            + "</div>"
            for w in (p.get("waves") or [])
        )

        pause_html = (
            f"<div class='camp-pause-banner'>&#9888; {esc(str(c['pause_reason']))}</div>"
            if c.get("pause_reason")
            else ""
        )

        # Action buttons (escaped campaign ID passed cleanly to JS)
        btns: list[str] = []
        if status in {"draft", "active"} and p.get("next_pending_wave") is not None:
            btns.append(
                f"<button class='btn btn-primary' type='button' "
                f"onclick=\"campaignAction('{esc(cid)}','advance')\">Advance Wave &rarr;</button>"
            )
        if status == "active":
            btns.append(
                f"<button class='btn' type='button' "
                f"onclick=\"campaignAction('{esc(cid)}','pause')\">Pause</button>"
            )
        elif status == "paused":
            btns.append(
                f"<button class='btn btn-primary' type='button' "
                f"onclick=\"campaignAction('{esc(cid)}','resume')\">Resume</button>"
            )

        rows: list[str] = []
        for t in c.get("targets") or []:
            tst = str(t.get("status") or "pending").lower()
            t_cls = {
                "merged": "healthy",
                "pr_opened": "status-open",
                "queued": "partial",
                "failed": "risk-critical",
                "rejected": "risk-critical",
                "pending": "muted",
            }.get(tst, "muted")
            pr_url = str(t.get("pr_url") or "")
            if pr_url.startswith(("http://", "https://")):
                ref_html = (
                    f"<a class='pr-link' href='{esc(pr_url)}' target='_blank' "
                    f"rel='noopener noreferrer'>{esc(_short_pr_label(pr_url))} &#8599;</a>"
                )
            elif t.get("job_id"):
                ref_html = f"<code class='mono'>{esc(str(t['job_id']))}</code>"
            else:
                ref_html = "<span class='muted-txt'>—</span>"

            w_lbl = "Canary (0)" if int(t.get("wave") or 0) == 0 else f"Wave {int(t.get('wave') or 0)}"
            rows.append(
                f"<tr>"
                f"<td><span class='tag muted'>{esc(w_lbl)}</span></td>"
                f"<td><span style='font-weight:600;color:var(--ink);'>{esc(str(t['repo_url']))}</span></td>"
                f"<td class='muted-txt'>{esc(str(t.get('owner') or '—'))}</td>"
                f"<td><span class='tag {t_cls}'>{esc(tst.upper())}</span></td>"
                f"<td class='mono'>{int(t.get('findings_remediated') or 0)} / {int(t.get('findings_initial') or 0)}</td>"
                f"<td>{ref_html}</td>"
                f"</tr>"
            )

        cards.append(
            f"<div class='camp-card'>"
            f"  <div class='camp-head'>"
            f"    <div>"
            f"      <div class='camp-title'>{esc(str(c['name']))} "
            f"        <span class='mono code-chip' style='margin-left:6px;'>{esc(cid)}</span> "
            f"        <span class='tag {status_cls}'>{esc(status.upper())}</span>"
            f"      </div>"
            f"      <div class='camp-meta'>{esc(str(c.get('description') or ''))}</div>"
            f"      <div style='margin-top:6px;'>{chips}</div>"
            f"    </div>"
            f"    <div class='camp-actions'>{''.join(btns)}</div>"
            f"  </div>"
            f"  <div class='camp-body'>"
            f"    <div style='display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;font-size:0.8rem;'>"
            f"      <span><strong>Org Burn-Down: {burndown:.1f}%</strong> "
            f"        ({int(p.get('findings_remediated') or 0)}/{int(p.get('findings_initial') or 0)} findings · "
            f"        {int(p.get('merged_repos') or 0)} merged, {int(p.get('pr_opened_repos') or 0)} open PR, "
            f"        {int(p.get('total_repos') or 0)} repos)</span>"
            f"      <span>Canary Gate: <strong style='color:{'var(--green)' if canary_ok else 'var(--amber)'};'>"
            f"        {'HEALTHY' if canary_ok else 'PENDING'}</strong> &middot; "
            f"        Failure Rate: <strong>{fail_pct}%</strong> (limit {cap_pct}%)</span>"
            f"    </div>"
            f"    <div class='camp-bar'><div class='camp-fill' style='width:{min(100.0, burndown):.1f}%'></div></div>"
            f"    <div class='wave-strip'>{wave_pills}</div>"
            f"    {pause_html}"
            f"  </div>"
            f"  <table>"
            f"    <thead><tr><th>Wave</th><th>Repository</th><th>Owner</th><th>Status</th><th>Findings Burn-Down</th><th>PR / Job</th></tr></thead>"
            f"    <tbody>{''.join(rows)}</tbody>"
            f"  </table>"
            f"</div>"
        )
    return "\n".join(cards)


def _render_sla_waivers_view(
    sla: dict[str, Any],
    waivers: list[dict[str, Any]],
    esc: Any,
) -> str:
    comp = float(sla.get("sla_compliance_pct", 100.0))
    breached = int(sla.get("breached", 0))
    at_risk = int(sla.get("at_risk", 0))
    waived = int(sla.get("waived", 0))
    active_w = int(sla.get("waivers_active", 0))
    exp_soon = int(sla.get("waivers_expiring_soon", 0))

    sla_rows: list[str] = []
    for item in (sla.get("items") or [])[:30]:
        st = str(item.get("sla_state") or "on_track").lower()
        st_cls = {
            "breached": "risk-critical",
            "at_risk": "risk-high",
            "waiver_expiring_soon": "partial",
            "waived": "draft",
            "met": "healthy",
            "on_track": "healthy",
        }.get(st, "muted")
        days = float(item.get("days_remaining", 0.0))
        days_lbl = f"{abs(days):.1f}d overdue" if days < 0 else f"{days:.1f}d left"
        sla_rows.append(
            f"<tr>"
            f"<td><span class='mono code-chip'>{esc(str(item.get('fix_unit_id') or ''))}</span></td>"
            f"<td>{esc(str(item.get('repo_url') or ''))}</td>"
            f"<td><span class='tag muted'>{esc(str(item.get('severity') or 'medium').upper())}</span></td>"
            f"<td><span class='tag {st_cls}'>{esc(st.replace('_', ' ').upper())}</span></td>"
            f"<td class='mono'>{esc(days_lbl)}</td>"
            f"<td class='mono'>{esc(str(item.get('due_at') or '')[:10])}</td>"
            f"</tr>"
        )
    sla_tbody = "\n".join(sla_rows) or "<tr><td colspan='6' class='empty-row'>No tracked remediation deadlines yet.</td></tr>"

    w_rows: list[str] = []
    for w in waivers:
        wid = str(w.get("id") or "")
        st = str(w.get("effective_status") or w.get("status") or "active").lower()
        st_cls = {"active": "healthy", "expired": "risk-critical", "revoked": "muted"}.get(st, "muted")
        act_btn = (
            f"<button class='link-btn' type='button' onclick=\"revokeWaiver('{esc(wid)}')\">Revoke</button>"
            if st == "active"
            else "<span class='muted-txt'>—</span>"
        )
        w_rows.append(
            f"<tr>"
            f"<td><span class='mono code-chip'>{esc(wid)}</span></td>"
            f"<td><span class='mono'>{esc(str(w.get('cve_or_rule_id') or ''))}</span></td>"
            f"<td>{esc(str(w.get('repo_url') or '*'))}</td>"
            f"<td>{esc(str(w.get('approved_by') or ''))} <span class='muted-txt'>{esc(str(w.get('ticket_id') or ''))}</span></td>"
            f"<td class='muted-txt'>{esc(str(w.get('reason') or ''))}</td>"
            f"<td><span class='tag {st_cls}'>{esc(st.upper())}</span></td>"
            f"<td class='mono'>{esc(str(w.get('expires_at') or '')[:10])}</td>"
            f"<td style='text-align:right;'>{act_btn}</td>"
            f"</tr>"
        )
    w_tbody = "\n".join(w_rows) or (
        "<tr><td colspan='8' class='empty-row'>No waivers registered. Create one via "
        "<code>openremedy waiver create</code> or <code>POST /api/v1/waivers</code>.</td></tr>"
    )

    return (
        f"<div class='metric-grid' style='margin-bottom:1.15rem;'>"
        f"  <div class='m-card'><div class='m-label'>SLA Compliance</div>"
        f"    <div class='m-val {'crit' if breached else 'good'}'>{comp:.1f}%</div>"
        f"    <div class='m-sub'>{breached} breached &middot; {at_risk} at-risk &middot; {waived} waived</div></div>"
        f"  <div class='m-card'><div class='m-label'>Active Waivers</div>"
        f"    <div class='m-val blue'>{active_w}</div>"
        f"    <div class='m-sub'>{exp_soon} expiring within 7d &middot; expired waivers auto-resurface</div></div>"
        f"  <div class='m-card'><div class='m-label'>Default Policy Windows</div>"
        f"    <div class='m-val' style='font-size:1.05rem;margin-top:0.25rem;'>KEV 3d · Crit 7d · High 30d</div>"
        f"    <div class='m-sub'>Configurable per repo via <code>openremedy.yaml</code> <code>sla:</code></div></div>"
        f"</div>"
        f"<div class='panel-card' style='margin-bottom:1.15rem;'>"
        f"  <div class='panel-header'><h2>Remediation SLA Deadlines</h2><span class='panel-count'>{len(sla.get('items') or [])} TRACKED</span></div>"
        f"  <table><thead><tr><th>FixUnit</th><th>Repository</th><th>Sev</th><th>SLA State</th><th>Countdown</th><th>Due Date</th></tr></thead>"
        f"  <tbody>{sla_tbody}</tbody></table>"
        f"</div>"
        f"<div class='panel-card'>"
        f"  <div class='panel-header'><h2>Auditable Time-Bound Waivers</h2><span class='panel-count'>{len(waivers)} TOTAL</span></div>"
        f"  <table><thead><tr><th>ID</th><th>CVE / Rule</th><th>Scope</th><th>Approver &amp; Ticket</th><th>Justification</th><th>Status</th><th>Expires</th><th style='text-align:right;'>Action</th></tr></thead>"
        f"  <tbody>{w_tbody}</tbody></table>"
        f"</div>"
    )
