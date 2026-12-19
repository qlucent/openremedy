"""Unified Executive, Operational & Custom Report Engine (HTML/PDF, Markdown, JSON, CSV)."""

from __future__ import annotations

import csv
import html
import io
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from openremedy.core.crown_jewels import (
    CrownJewelAsset,
    compute_executive_summary,
)
from openremedy.core.sla import SlaPolicy, WaiverRecord, summarize_sla_posture


class ReportPreset(StrEnum):
    EXECUTIVE = "executive"
    REMEDIATION = "remediation"
    COMPLIANCE = "compliance"
    FLEET = "fleet"
    CUSTOM = "custom"


class ReportSection(StrEnum):
    EXECUTIVE_KPIS = "executive_kpis"
    BOTTLENECKS = "bottlenecks"
    RISK_ACCEPTANCE = "risk_acceptance"
    TOXIC_COMBINATIONS = "toxic_combinations"
    REMEDIATION_LEDGER = "remediation_ledger"
    CAMPAIGNS = "campaigns"
    DEPENDENCY_RISKS = "dependency_risks"
    CONNECTORS_AUDIT = "connectors_audit"


PRESET_META: dict[str, dict[str, Any]] = {
    ReportPreset.EXECUTIVE.value: {
        "id": ReportPreset.EXECUTIVE.value,
        "name": "C-Level Executive Board Brief",
        "description": "1:1 match with the C-Level Exec View: KPIs, PR review bottlenecks, risk-acceptance waiver debt, and Toxic Combinations spotlight.",
        "default_title": "OpenRemedy C-Level Executive Security Brief",
        "default_audience": "CISO / CTO / Board Security Committee",
        "sections": [
            ReportSection.EXECUTIVE_KPIS.value,
            ReportSection.BOTTLENECKS.value,
            ReportSection.RISK_ACCEPTANCE.value,
            ReportSection.TOXIC_COMBINATIONS.value,
        ],
    },
    ReportPreset.REMEDIATION.value: {
        "id": ReportPreset.REMEDIATION.value,
        "name": "Vulnerability & PR Remediation Ledger",
        "description": "Complete verified PR, CVE, domain, and blast-radius remediation table filterable by domain, severity, tier, or CVE.",
        "default_title": "OpenRemedy Vulnerability & PR Remediation Ledger",
        "default_audience": "Product Security & Platform Engineering",
        "sections": [
            ReportSection.EXECUTIVE_KPIS.value,
            ReportSection.REMEDIATION_LEDGER.value,
            ReportSection.DEPENDENCY_RISKS.value,
        ],
    },
    ReportPreset.COMPLIANCE.value: {
        "id": ReportPreset.COMPLIANCE.value,
        "name": "Compliance, SLA & Audit Evidence Report",
        "description": "SLA compliance scorecard, expiring risk-acceptance waivers, configured connector posture, and immutable audit trail.",
        "default_title": "OpenRemedy Compliance, SLA & Audit Evidence Report",
        "default_audience": "GRC / Internal Audit / SOC2 & ISO-27001",
        "sections": [
            ReportSection.EXECUTIVE_KPIS.value,
            ReportSection.RISK_ACCEPTANCE.value,
            ReportSection.CONNECTORS_AUDIT.value,
        ],
    },
    ReportPreset.FLEET.value: {
        "id": ReportPreset.FLEET.value,
        "name": "Fleet Campaigns & Blast-Radius Report",
        "description": "Canary wave rollout progress, Shadow vs Draft/Live execution modes, org burn-down, and peer dependency conflicts.",
        "default_title": "OpenRemedy Fleet Campaigns & Blast-Radius Report",
        "default_audience": "Security Operations & Release Engineering",
        "sections": [
            ReportSection.CAMPAIGNS.value,
            ReportSection.DEPENDENCY_RISKS.value,
            ReportSection.REMEDIATION_LEDGER.value,
        ],
    },
}

SECTION_LABELS: dict[str, str] = {
    ReportSection.EXECUTIVE_KPIS.value: "Executive KPIs & Crown Jewel Posture",
    ReportSection.BOTTLENECKS.value: "PR Review Bottlenecks & Velocity",
    ReportSection.RISK_ACCEPTANCE.value: "Risk-Acceptance Debt & SLA Waivers",
    ReportSection.TOXIC_COMBINATIONS.value: "Toxic Combinations Spotlight",
    ReportSection.REMEDIATION_LEDGER.value: "Pull Requests & CVE Remediation Ledger",
    ReportSection.CAMPAIGNS.value: "Fleet Campaigns & Canary Waves",
    ReportSection.DEPENDENCY_RISKS.value: "Dependency Conflicts & Blast-Radius Warnings",
    ReportSection.CONNECTORS_AUDIT.value: "Connectors Health & Immutable Audit Log",
}

_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


class ReportRequest(BaseModel):
    title: str = ""
    audience: str = ""
    preset: str = ReportPreset.EXECUTIVE.value
    sections: list[str] = Field(default_factory=list)
    domain: str = ""
    min_severity: str = ""
    tier: str = ""
    search: str = ""
    format: str = "html"  # html | markdown | json | csv


def _norm_repo(url: str) -> str:
    return (url or "").strip().rstrip("/").lower()


def _matches_pr_filters(
    pr: dict[str, Any],
    *,
    domain: str,
    min_severity: str,
    tier: str,
    search: str,
    jewel_by_repo: dict[str, CrownJewelAsset],
) -> bool:
    if domain and str(pr.get("domain") or "").lower() != domain.lower():
        return False
    if min_severity:
        need = _SEV_RANK.get(min_severity.lower(), 0)
        have = _SEV_RANK.get(str(pr.get("severity") or "low").lower(), 0)
        if have < need:
            return False
    if tier:
        asset = jewel_by_repo.get(_norm_repo(str(pr.get("repo_url") or "")))
        asset_tier = asset.tier.value if asset else "unclassified"
        t_low = tier.lower()
        if t_low == "crown_jewels":
            if asset_tier not in {"tier_0", "tier_1"}:
                return False
        elif asset_tier != t_low:
            return False
    if search:
        q = search.strip().lower()
        cves = " ".join(str(c) for c in (pr.get("cve_ids") or []))
        imp = pr.get("impact") if isinstance(pr.get("impact"), dict) else {}
        blob = " ".join(
            [
                str(pr.get("fix_unit_id") or ""),
                str(pr.get("repo_url") or ""),
                str(pr.get("domain") or ""),
                str(pr.get("severity") or ""),
                str(pr.get("risk_level") or ""),
                str(pr.get("pr_url") or ""),
                cves,
                str(imp.get("change_summary") or ""),
            ]
        ).lower()
        if q not in blob:
            return False
    return True


def build_report_context(
    req: ReportRequest,
    *,
    prs: list[dict[str, Any]],
    crown_jewels: list[CrownJewelAsset],
    waivers: list[WaiverRecord],
    campaigns: list[dict[str, Any]],
    metrics: dict[str, Any],
    connectors: list[dict[str, Any]] | None = None,
    audit_events: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Filter control-plane telemetry and assemble a unified report context."""
    preset_key = (req.preset or ReportPreset.EXECUTIVE.value).strip().lower()
    preset_cfg = PRESET_META.get(preset_key, PRESET_META[ReportPreset.EXECUTIVE.value])

    valid_sections = set(SECTION_LABELS.keys())
    selected_sections = [s for s in req.sections if s in valid_sections]
    if not selected_sections:
        selected_sections = list(preset_cfg["sections"])

    jewel_by_repo = {_norm_repo(j.asset_key): j for j in crown_jewels}
    filtered_prs = [
        p
        for p in prs
        if _matches_pr_filters(
            p,
            domain=req.domain.strip(),
            min_severity=req.min_severity.strip(),
            tier=req.tier.strip(),
            search=req.search.strip(),
            jewel_by_repo=jewel_by_repo,
        )
    ]

    summary = compute_executive_summary(filtered_prs, crown_jewels, waivers, campaigns, metrics)
    sla = summarize_sla_posture(filtered_prs, SlaPolicy(), waivers)

    dep_risks: list[dict[str, Any]] = []
    for p in filtered_prs:
        imp = p.get("impact") if isinstance(p.get("impact"), dict) else {}
        confs = [str(c) for c in (imp.get("peer_conflicts") or [])]
        warns = [str(w) for w in (imp.get("runtime_warnings") or [])]
        if confs or warns:
            dep_risks.append(
                {
                    "fix_unit_id": str(p.get("fix_unit_id") or ""),
                    "repo_url": str(p.get("repo_url") or ""),
                    "domain": str(p.get("domain") or ""),
                    "risk_level": str(p.get("risk_level") or "low"),
                    "draft": bool(p.get("draft", False)),
                    "change_summary": str(imp.get("change_summary") or p.get("fix_unit_id") or ""),
                    "peer_conflicts": confs,
                    "runtime_warnings": warns,
                }
            )

    active_filters = {
        k: v
        for k, v in {
            "domain": req.domain.strip(),
            "min_severity": req.min_severity.strip(),
            "tier": req.tier.strip(),
            "search": req.search.strip(),
        }.items()
        if v
    }

    return {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "title": req.title.strip() or str(preset_cfg["default_title"]),
        "audience": req.audience.strip() or str(preset_cfg["default_audience"]),
        "preset": preset_key,
        "sections": selected_sections,
        "filters": active_filters,
        "total_prs_in_scope": len(filtered_prs),
        "total_prs_fleet": len(prs),
        "executive_summary": summary,
        "sla_summary": sla,
        "prs": filtered_prs,
        "campaigns": campaigns,
        "dependency_risks": dep_risks,
        "connectors": connectors or [],
        "audit_events": audit_events or [],
    }


def render_report_html(ctx: dict[str, Any]) -> str:
    """Render a print-to-PDF enterprise HTML report matching the live Control Plane UI."""
    esc = html.escape
    sections = set(ctx["sections"])
    summary = ctx["executive_summary"]
    cj = summary["crown_jewel_posture"]
    tox = summary["toxic_combinations"]
    cto = summary["cto_velocity"]
    debt = summary["risk_acceptance_ledger"]
    filters = ctx.get("filters") or {}

    filter_pills = "".join(
        f"<span class='pill pill-indigo'>{esc(k)}: {esc(str(v))}</span>" for k, v in filters.items()
    ) or "<span class='pill pill-neutral'>Full Fleet Scope</span>"

    parts: list[str] = []

    if ReportSection.EXECUTIVE_KPIS.value in sections:
        total_cj = int(cj.get("tier_0_count", 0)) + int(cj.get("tier_1_count", 0))
        posture_clr = "#047857" if float(cj.get("posture_score_pct", 0)) >= 80 else "#b45309"
        parts.append(
            f"<div class='kpi-grid'>"
            f"  <div class='kpi-card'><div class='kpi-lbl'>Crown Jewel Posture</div>"
            f"    <div class='kpi-val' style='color:{posture_clr};'>{cj['posture_score_pct']}%</div>"
            f"    <div class='kpi-sub'>{cj['crown_jewels_protected']}/{total_cj} Tier-0/1 protected &middot; {cj['crown_jewels_exposed']} exposed</div></div>"
            f"  <div class='kpi-card'><div class='kpi-lbl'>Toxic Combinations</div>"
            f"    <div class='kpi-val' style='color:{'#be123c' if tox['count'] else '#047857'};'>{tox['count']}</div>"
            f"    <div class='kpi-sub'>Crown Jewel + Exposure + Verified Fix</div></div>"
            f"  <div class='kpi-card'><div class='kpi-lbl'>Engineering Hours Saved</div>"
            f"    <div class='kpi-val'>{cto['estimated_eng_hours_saved']}h</div>"
            f"    <div class='kpi-sub'>{cto['pr_merge_rate_pct']}% approval &middot; {cto.get('pr_closure_rate_pct', 0)}% closed</div></div>"
            f"  <div class='kpi-card'><div class='kpi-lbl'>SLA Compliance</div>"
            f"    <div class='kpi-val' style='color:{'#047857' if float(debt['sla_compliance_pct']) >= 90 else '#be123c'};'>{debt['sla_compliance_pct']}%</div>"
            f"    <div class='kpi-sub'>{debt['active_waivers']} active waivers &middot; {debt['expiring_within_14d']} expiring &le;14d</div></div>"
            f"</div>"
        )

    show_bot = ReportSection.BOTTLENECKS.value in sections
    show_debt = ReportSection.RISK_ACCEPTANCE.value in sections
    if show_bot or show_debt:
        grid_cls = "two-col" if (show_bot and show_debt) else "one-col"
        cols: list[str] = []
        if show_bot:
            wait_h = float(cto.get("open_pr_avg_wait_hours") or cto.get("mttm_hours_avg") or 0.0)
            wait_lbl = f"{cto['mttm_hours_avg']}h" if float(cto.get("mttm_hours_avg") or 0) > 0 else f"{wait_h}h open"
            cols.append(
                f"<div class='panel'>"
                f"  <div class='panel-head'><div><h2 class='panel-title'>PR Review Bottlenecks vs. Automation</h2>"
                f"  <div class='panel-sub'>Verified PR speed (MTTVP) vs. engineering review wait (MTTM)</div></div>"
                f"  <span class='panel-meta'>VELOCITY</span></div>"
                f"  <div class='metric-rows'>"
                f"    <div class='m-row'><span>Automated Patch Generation (MTTVP)</span><span class='mono' style='color:#047857;font-weight:700;'>{cto['mttvp_minutes_avg']}m</span></div>"
                f"    <div class='m-row'><span>Engineering Review / Merge Wait</span><span class='mono' style='color:#b45309;font-weight:700;'>{esc(wait_lbl)}</span></div>"
                f"    <div class='m-row'><span>PR Merge Approval Rate</span><span class='mono' style='font-weight:700;'>{cto['pr_merge_rate_pct']}% ({cto['pr_reject_revert_rate_pct']}% reject)</span></div>"
                f"    <div class='m-row'><span>Noisy Findings Eliminated (VEX / Dedup)</span><span class='mono' style='font-weight:700;'>{cto['noisy_prs_eliminated']}</span></div>"
                f"  </div>"
                f"</div>"
            )
        if show_debt:
            cj_badge = " <span class='pill pill-amber'>CJ</span>"
            w_rows_list: list[str] = []
            for w in (debt.get("entries") or [])[:12]:
                repo_short = esc(str(w["repo_url"]).split("/")[-1] or str(w["repo_url"]))
                exp_cls = "pill-rose" if (w.get("expiring_soon") or w.get("expired")) else "pill-neutral"
                w_rows_list.append(
                    f"<tr><td class='mono'>{esc(str(w['cve_or_rule_id']))}</td>"
                    f"<td>{repo_short}{cj_badge if w.get('is_crown_jewel') else ''}</td>"
                    f"<td>{esc(str(w['approved_by']))}</td>"
                    f"<td><span class='pill {exp_cls}'>{w['days_left']}d left</span></td>"
                    f"<td>{esc(str(w.get('reason') or ''))}</td></tr>"
                )
            w_rows = "".join(w_rows_list) or "<tr><td colspan='5' class='empty-row'>Zero active risk-acceptance waivers.</td></tr>"
            cols.append(
                f"<div class='panel'>"
                f"  <div class='panel-head'><div><h2 class='panel-title'>Risk-Acceptance Debt Ledger</h2>"
                f"  <div class='panel-sub'>Approved expiring waivers &amp; Crown Jewel exceptions</div></div>"
                f"  <span class='panel-meta'>{debt['active_waivers']} ACTIVE</span></div>"
                f"  <table><thead><tr><th>CVE / Rule</th><th>Asset</th><th>Approver</th><th>Expiry</th><th>Justification</th></tr></thead>"
                f"  <tbody>{w_rows}</tbody></table>"
                f"</div>"
            )
        parts.append(f"<div class='{grid_cls}'>{''.join(cols)}</div>")

    if ReportSection.TOXIC_COMBINATIONS.value in sections:
        tox_rows = []
        for t in (tox.get("items") or [])[:15]:
            score = int(t.get("toxicity_score") or 0)
            bar_clr = "#e11d48" if score >= 85 else "#d97706"
            factors_html = " ".join(
                f"<span class='pill {'pill-amber' if 'TIER-0' in f else ('pill-rose' if ('INTERNET' in f or 'KEV' in f) else ('pill-emerald' if 'FIX' in f else 'pill-neutral'))}'>{esc(f)}</span>"
                for f in (t.get("factors") or [])[:3]
            )
            tox_rows.append(
                f"<tr><td><strong>{esc(str(t['asset_name']))}</strong><div class='sub mono'>{esc(str(t['fix_unit_id']))} &middot; {esc(str(t['tier_label']))}</div></td>"
                f"<td><span class='pill {'pill-rose' if t['severity'] == 'critical' else 'pill-amber'}'>{esc(str(t['severity']).upper())}</span></td>"
                f"<td><span class='pill {'pill-rose' if t['risk_level'] == 'critical' else ('pill-amber' if t['risk_level'] == 'high' else 'pill-emerald')}'>{esc(str(t['risk_level']).upper())}{' · DRAFT' if t.get('draft') else ''}</span></td>"
                f"<td><div class='meter'><div class='m-trk'><div class='m-fl' style='width:{score}%;background:{bar_clr};'></div></div><strong class='mono'>{score}</strong></div></td>"
                f"<td>{factors_html}</td>"
                f"<td>{esc(str(t['owner']))}</td></tr>"
            )
        parts.append(
            f"<div class='panel'>"
            f"  <div class='panel-head'><div><h2 class='panel-title'>Toxic Combinations Spotlight</h2>"
            f"  <div class='panel-sub'>Crown Jewels combining Internet/Regulated exposure with verified fixes ready</div></div>"
            f"  <span class='panel-meta'>{tox['count']} PRIORITY RISKS</span></div>"
            f"  <table><thead><tr><th>Business Asset</th><th>Sev</th><th>Blast Risk</th><th>Score</th><th>Risk Factors</th><th>Owner</th></tr></thead>"
            f"  <tbody>{''.join(tox_rows) or '<tr><td colspan=6 class=empty-row>No active Toxic Combinations detected.</td></tr>'}</tbody></table>"
            f"</div>"
        )

    if ReportSection.REMEDIATION_LEDGER.value in sections:
        pr_rows = []
        for p in ctx["prs"][:100]:
            imp = p.get("impact") if isinstance(p.get("impact"), dict) else {}
            change = str(imp.get("change_summary") or p.get("fix_unit_id") or "")
            cves = ", ".join(str(c) for c in (p.get("cve_ids") or [])[:3])
            pr_url = str(p.get("pr_url") or "")
            mode_lbl = "SHADOW PREVIEW" if pr_url.startswith("shadow://") else ("DRY-RUN" if pr_url.startswith("dry-run://") else ("DRAFT PR" if p.get("draft") else "READY PR"))
            pr_rows.append(
                f"<tr><td><strong>{esc(change)}</strong><div class='sub mono'>{esc(str(p.get('fix_unit_id') or ''))} &middot; {esc(str(p.get('repo_url') or '').split('/')[-1])}</div></td>"
                f"<td class='mono'>{esc(cves or '—')}</td>"
                f"<td><span class='pill pill-neutral'>{esc(str(p.get('domain') or '').upper())}</span></td>"
                f"<td><span class='pill {'pill-rose' if p.get('severity') == 'critical' else ('pill-amber' if p.get('severity') == 'high' else 'pill-neutral')}'>{esc(str(p.get('severity') or '').upper())}</span></td>"
                f"<td><span class='pill {'pill-rose' if p.get('risk_level') == 'critical' else ('pill-amber' if p.get('risk_level') == 'high' else 'pill-emerald')}'>{esc(str(p.get('risk_level') or 'low').upper())}</span></td>"
                f"<td><span class='pill pill-indigo'>{mode_lbl}</span></td>"
                f"<td>{esc(str(p.get('outcome') or 'open').upper())}</td></tr>"
            )
        parts.append(
            f"<div class='panel'>"
            f"  <div class='panel-head'><div><h2 class='panel-title'>Pull Requests &amp; CVE Remediation Ledger</h2>"
            f"  <div class='panel-sub'>Showing {len(ctx['prs'])} tracked remediation item(s) matching scope filters</div></div>"
            f"  <span class='panel-meta'>{len(ctx['prs'])} ITEMS</span></div>"
            f"  <table><thead><tr><th>Remediation / FixUnit</th><th>Matched CVEs</th><th>Domain</th><th>Severity</th><th>Blast Risk</th><th>Delivery</th><th>Outcome</th></tr></thead>"
            f"  <tbody>{''.join(pr_rows) or '<tr><td colspan=7 class=empty-row>No pull requests matched the selected filters.</td></tr>'}</tbody></table>"
            f"</div>"
        )

    if ReportSection.CAMPAIGNS.value in sections:
        c_rows = []
        for c in ctx["campaigns"][:30]:
            p = c.get("progress") or {}
            rollout = c.get("rollout") if isinstance(c.get("rollout"), dict) else {}
            mode = str(rollout.get("execution_mode") or "draft_pr").upper()
            c_rows.append(
                f"<tr><td><strong>{esc(str(c['name']))}</strong><div class='sub mono'>{esc(str(c['id']))}</div></td>"
                f"<td><span class='pill pill-neutral'>{esc(str(c.get('status') or 'draft').upper())}</span></td>"
                f"<td><span class='pill pill-indigo'>{esc(mode)}</span></td>"
                f"<td class='mono'>{p.get('burndown_pct', 0)}% ({p.get('findings_remediated', 0)}/{p.get('findings_initial', 0)})</td>"
                f"<td class='mono'>{p.get('total_repos', 0)} repos ({p.get('merged_repos', 0)} merged, {p.get('pr_opened_repos', 0)} open)</td>"
                f"<td>{'HEALTHY' if p.get('canary_healthy') else 'PENDING'}</td></tr>"
            )
        parts.append(
            f"<div class='panel'>"
            f"  <div class='panel-head'><div><h2 class='panel-title'>Fleet Campaigns &amp; Canary Rollouts</h2>"
            f"  <div class='panel-sub'>Cross-repository campaign wave progress and canary gate status</div></div>"
            f"  <span class='panel-meta'>{len(ctx['campaigns'])} CAMPAIGNS</span></div>"
            f"  <table><thead><tr><th>Campaign</th><th>Status</th><th>Mode</th><th>Burn-Down</th><th>Fleet Repos</th><th>Canary Gate</th></tr></thead>"
            f"  <tbody>{''.join(c_rows) or '<tr><td colspan=6 class=empty-row>No fleet campaigns configured.</td></tr>'}</tbody></table>"
            f"</div>"
        )

    if ReportSection.DEPENDENCY_RISKS.value in sections:
        dr_rows = []
        for r in ctx["dependency_risks"][:30]:
            issues = "<br>".join(esc(x) for x in (r["peer_conflicts"] + r["runtime_warnings"])[:4])
            dr_rows.append(
                f"<tr><td><strong>{esc(r['change_summary'])}</strong><div class='sub mono'>{esc(r['fix_unit_id'])} &middot; {esc(r['repo_url'].split('/')[-1])}</div></td>"
                f"<td><span class='pill {'pill-rose' if r['risk_level'] == 'critical' else 'pill-amber'}'>{esc(r['risk_level'].upper())}</span></td>"
                f"<td>{'AUTO-DRAFT' if r['draft'] else 'READY'}</td>"
                f"<td>{issues}</td></tr>"
            )
        parts.append(
            f"<div class='panel'>"
            f"  <div class='panel-head'><div><h2 class='panel-title'>Dependency Conflicts &amp; Blast-Radius Warnings</h2>"
            f"  <div class='panel-sub'>Peer constraint conflicts and runtime breaking risks gated before merge</div></div>"
            f"  <span class='panel-meta'>{len(ctx['dependency_risks'])} FLAGGED</span></div>"
            f"  <table><thead><tr><th>FixUnit / Repo</th><th>Blast Risk</th><th>Gate</th><th>Detected Conflicts &amp; Warnings</th></tr></thead>"
            f"  <tbody>{''.join(dr_rows) or '<tr><td colspan=4 class=empty-row>Zero peer dependency conflicts detected in scope.</td></tr>'}</tbody></table>"
            f"</div>"
        )

    if ReportSection.CONNECTORS_AUDIT.value in sections:
        cn_rows = "".join(
            f"<tr><td><strong>{esc(str(c.get('name') or ''))}</strong><div class='sub mono'>{esc(str(c.get('provider') or ''))}</div></td>"
            f"<td>{esc(str(c.get('category') or ''))}</td>"
            f"<td class='mono'>{esc(str(c.get('endpoint_url') or '—'))}</td>"
            f"<td><span class='pill {'pill-emerald' if c.get('status') in {'connected', 'configured'} else 'pill-amber'}'>{esc(str(c.get('status') or 'configured').upper())}</span></td></tr>"
            for c in ctx["connectors"][:20]
        ) or "<tr><td colspan='4' class='empty-row'>No connectors registered.</td></tr>"
        au_rows = "".join(
            f"<tr><td class='mono'>{esc(str(a.get('timestamp') or '')[:19].replace('T', ' '))}</td>"
            f"<td>{esc(str(a.get('actor') or ''))} ({esc(str(a.get('role') or ''))})</td>"
            f"<td><span class='pill pill-neutral'>{esc(str(a.get('action') or ''))}</span></td>"
            f"<td class='mono'>{esc(str(a.get('resource_type') or ''))}/{esc(str(a.get('resource_id') or ''))}</td></tr>"
            for a in ctx["audit_events"][:15]
        ) or "<tr><td colspan='4' class='empty-row'>No audit events recorded yet.</td></tr>"
        parts.append(
            f"<div class='two-col'>"
            f"  <div class='panel'><div class='panel-head'><div><h2 class='panel-title'>Enterprise Connectors</h2><div class='panel-sub'>Configured scanners, SCM, SIEM &amp; ChatOps</div></div><span class='panel-meta'>{len(ctx['connectors'])} TOTAL</span></div>"
            f"  <table><thead><tr><th>Connector</th><th>Category</th><th>Endpoint</th><th>Status</th></tr></thead><tbody>{cn_rows}</tbody></table></div>"
            f"  <div class='panel'><div class='panel-head'><div><h2 class='panel-title'>Recent Immutable Audit Events</h2><div class='panel-sub'>RBAC-attributed governance trail</div></div><span class='panel-meta'>{len(ctx['audit_events'])} EVENTS</span></div>"
            f"  <table><thead><tr><th>Timestamp</th><th>Actor</th><th>Action</th><th>Resource</th></tr></thead><tbody>{au_rows}</tbody></table></div>"
            f"</div>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>{esc(ctx['title'])}</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 28px; line-height: 1.48; }}
  .wrap {{ max-width: 1120px; margin: 0 auto; }}
  .hdr {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; background: #0f172a; color: #f8fafc; padding: 20px 24px; border-radius: 12px; margin-bottom: 18px; }}
  .hdr h1 {{ margin: 0 0 4px; font-size: 20px; letter-spacing: -0.02em; }}
  .hdr-meta {{ font-size: 12.5px; color: #94a3b8; }}
  .hdr-pills {{ display: flex; gap: 6px; flex-wrap: wrap; margin-top: 10px; }}
  .print-btn {{ background: #2563eb; color: #fff; border: none; border-radius: 7px; padding: 9px 15px; font-size: 12.5px; font-weight: 600; cursor: pointer; white-space: nowrap; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 16px; }}
  .kpi-card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px 16px; }}
  .kpi-lbl {{ font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: .05em; color: #64748b; }}
  .kpi-val {{ font-size: 25px; font-weight: 700; margin-top: 4px; color: #0f172a; }}
  .kpi-sub {{ font-size: 12px; color: #64748b; margin-top: 3px; }}
  .two-col {{ display: grid; grid-template-columns: 1fr 1fr; gap: 14px; margin-bottom: 16px; }}
  .one-col {{ margin-bottom: 16px; }}
  .panel {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; margin-bottom: 16px; overflow: hidden; break-inside: avoid; }}
  .two-col .panel {{ margin-bottom: 0; }}
  .panel-head {{ padding: 12px 16px; border-bottom: 1px solid #e2e8f0; display: flex; justify-content: space-between; align-items: center; gap: 10px; }}
  .panel-title {{ margin: 0; font-size: 14.5px; font-weight: 700; color: #0f172a; }}
  .panel-sub {{ font-size: 12px; color: #64748b; margin-top: 2px; }}
  .panel-meta {{ font-size: 11px; font-weight: 700; padding: 3px 9px; border-radius: 99px; background: #f1f5f9; color: #475569; white-space: nowrap; }}
  .metric-rows {{ padding: 6px 16px; }}
  .m-row {{ display: flex; justify-content: space-between; padding: 9px 0; border-bottom: 1px solid #f1f5f9; font-size: 12.8px; color: #334155; }}
  .m-row:last-child {{ border-bottom: none; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; }}
  th, td {{ text-align: left; padding: 9px 13px; border-bottom: 1px solid #f1f5f9; vertical-align: top; }}
  th {{ background: #f8fafc; font-size: 11px; text-transform: uppercase; letter-spacing: .04em; color: #64748b; font-weight: 600; }}
  .sub {{ font-size: 11px; color: #64748b; margin-top: 2px; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11.8px; }}
  .empty-row {{ text-align: center; color: #64748b; padding: 20px; }}
  .pill {{ display: inline-block; font-size: 10.8px; font-weight: 600; padding: 2px 7px; border-radius: 99px; border: 1px solid transparent; white-space: nowrap; }}
  .pill-emerald {{ background: #ecfdf5; color: #047857; border-color: #a7f3d0; }}
  .pill-amber {{ background: #fffbeb; color: #b45309; border-color: #fde68a; }}
  .pill-rose {{ background: #fff1f2; color: #be123c; border-color: #fecdd3; }}
  .pill-indigo {{ background: #eef2ff; color: #3730a3; border-color: #c7d2fe; }}
  .pill-neutral {{ background: #f1f5f9; color: #334155; border-color: #e2e8f0; }}
  .meter {{ display: flex; align-items: center; gap: 7px; }}
  .m-trk {{ width: 54px; height: 6px; border-radius: 99px; background: #e2e8f0; overflow: hidden; }}
  .m-fl {{ height: 100%; border-radius: 99px; }}
  @media print {{
    body {{ background: #fff; padding: 0; }}
    .print-btn {{ display: none; }}
    .hdr {{ -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
    .pill, .m-fl {{ -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
  }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <div>
      <h1>{esc(ctx['title'])}</h1>
      <div class="hdr-meta">Prepared for: <strong>{esc(ctx['audience'])}</strong> &bull; Generated {esc(ctx['generated_at'])} UTC &bull; {ctx['total_prs_in_scope']}/{ctx['total_prs_fleet']} tracked PRs in scope</div>
      <div class="hdr-pills">{filter_pills}</div>
    </div>
    <button class="print-btn" onclick="window.print()">Print / Save PDF</button>
  </div>
  {''.join(parts)}
</div>
</body>
</html>"""


def render_report_markdown(ctx: dict[str, Any]) -> str:
    """Render a structured GitHub/Confluence Markdown report matching the selected sections."""
    sections = set(ctx["sections"])
    summary = ctx["executive_summary"]
    cj = summary["crown_jewel_posture"]
    tox = summary["toxic_combinations"]
    cto = summary["cto_velocity"]
    debt = summary["risk_acceptance_ledger"]

    lines: list[str] = [
        f"# {ctx['title']}",
        "",
        f"- **Prepared For:** {ctx['audience']}",
        f"- **Generated:** `{ctx['generated_at']} UTC`",
        f"- **Scope:** {ctx['total_prs_in_scope']}/{ctx['total_prs_fleet']} tracked PRs"
        + (f" (`{ctx['filters']}`)" if ctx.get("filters") else " (Full Fleet)"),
        "",
    ]

    if ReportSection.EXECUTIVE_KPIS.value in sections:
        total_cj = int(cj.get("tier_0_count", 0)) + int(cj.get("tier_1_count", 0))
        lines.extend(
            [
                "## Executive KPIs & Crown Jewel Posture",
                "",
                "| Dimension | Current Posture | Signal |",
                "| :--- | :--- | :--- |",
                f"| **Crown Jewel Posture** | **{cj['posture_score_pct']}%** ({cj['crown_jewels_protected']}/{total_cj} protected) | {cj['crown_jewels_exposed']} Tier-0/1 asset(s) exposed |",
                f"| **Toxic Combinations** | **{tox['count']}** active priority risks | Crown Jewel + Exposure + Verified Fix |",
                f"| **Engineering Hours Saved** | **{cto['estimated_eng_hours_saved']}h** | {cto['pr_merge_rate_pct']}% approval / {cto.get('pr_closure_rate_pct', 0)}% closed |",
                f"| **SLA Compliance** | **{debt['sla_compliance_pct']}%** | {debt['active_waivers']} active waivers ({debt['expiring_within_14d']} expiring <=14d) |",
                "",
            ]
        )

    if ReportSection.BOTTLENECKS.value in sections:
        lines.extend(
            [
                "## PR Review Bottlenecks vs. Automation",
                "",
                f"- **Automated Patch Generation (MTTVP):** `{cto['mttvp_minutes_avg']}m`",
                f"- **Engineering Review / Merge Wait (MTTM):** `{cto['mttm_hours_avg']}h` (open PR wait: `{cto.get('open_pr_avg_wait_hours', 0)}h`)",
                f"- **PR Merge Approval Rate:** `{cto['pr_merge_rate_pct']}%` (`{cto['pr_reject_revert_rate_pct']}%` reject/revert)",
                f"- **Noisy Findings Eliminated:** `{cto['noisy_prs_eliminated']}`",
                "",
            ]
        )

    if ReportSection.RISK_ACCEPTANCE.value in sections:
        lines.extend(["## Risk-Acceptance Debt & SLA Waivers", ""])
        if debt.get("entries"):
            lines.extend(
                [
                    "| Waiver ID | CVE / Rule | Asset | Approved By | Days Left | Reason |",
                    "| :--- | :--- | :--- | :--- | :---: | :--- |",
                ]
            )
            for w in debt["entries"][:15]:
                lines.append(
                    f"| `{w['id']}` | `{w['cve_or_rule_id']}` | `{w['repo_url']}` | {w['approved_by']} | {w['days_left']}d | {w['reason']} |"
                )
        else:
            lines.append("_Zero active risk-acceptance waivers._")
        lines.append("")

    if ReportSection.TOXIC_COMBINATIONS.value in sections:
        lines.extend(["## Toxic Combinations Spotlight", ""])
        if tox.get("items"):
            lines.extend(
                [
                    "| Business Asset | FixUnit | Severity | Blast Risk | Score | Risk Factors | Owner |",
                    "| :--- | :--- | :---: | :---: | :---: | :--- | :--- |",
                ]
            )
            for t in tox["items"][:15]:
                lines.append(
                    f"| {t['asset_name']} | `{t['fix_unit_id']}` | `{str(t['severity']).upper()}` | "
                    f"`{str(t['risk_level']).upper()}` | **{t['toxicity_score']}** | {', '.join(t['factors'])} | {t['owner']} |"
                )
        else:
            lines.append("_No active Toxic Combinations detected on Crown Jewels._")
        lines.append("")

    if ReportSection.REMEDIATION_LEDGER.value in sections:
        lines.extend(["## Pull Requests & CVE Remediation Ledger", ""])
        if ctx["prs"]:
            lines.extend(
                [
                    "| FixUnit | Repository | Matched CVEs | Domain | Severity | Blast Risk | Outcome |",
                    "| :--- | :--- | :--- | :---: | :---: | :---: | :---: |",
                ]
            )
            for p in ctx["prs"][:100]:
                cves = ", ".join(str(c) for c in (p.get("cve_ids") or [])[:4]) or "-"
                lines.append(
                    f"| `{p.get('fix_unit_id')}` | `{p.get('repo_url')}` | {cves} | `{p.get('domain')}` | "
                    f"`{str(p.get('severity') or '').upper()}` | `{str(p.get('risk_level') or 'low').upper()}` | `{str(p.get('outcome') or 'open').upper()}` |"
                )
        else:
            lines.append("_No pull requests matched the selected filters._")
        lines.append("")

    if ReportSection.CAMPAIGNS.value in sections:
        lines.extend(["## Fleet Campaigns & Canary Waves", ""])
        if ctx["campaigns"]:
            lines.extend(
                [
                    "| Campaign | ID | Status | Mode | Burn-Down | Canary Gate |",
                    "| :--- | :--- | :---: | :---: | :---: | :---: |",
                ]
            )
            for c in ctx["campaigns"][:30]:
                p = c.get("progress") or {}
                rollout = c.get("rollout") if isinstance(c.get("rollout"), dict) else {}
                mode = str(rollout.get("execution_mode") or "draft_pr").upper()
                lines.append(
                    f"| {c['name']} | `{c['id']}` | `{str(c.get('status') or 'draft').upper()}` | `{mode}` | "
                    f"{p.get('burndown_pct', 0)}% | {'HEALTHY' if p.get('canary_healthy') else 'PENDING'} |"
                )
        else:
            lines.append("_No fleet campaigns configured._")
        lines.append("")

    if ReportSection.DEPENDENCY_RISKS.value in sections:
        lines.extend(["## Dependency Conflicts & Blast-Radius Warnings", ""])
        if ctx["dependency_risks"]:
            for r in ctx["dependency_risks"][:30]:
                issues = "; ".join(r["peer_conflicts"] + r["runtime_warnings"])
                lines.append(f"- **`{r['fix_unit_id']}`** (`{r['risk_level'].upper()}`): {issues}")
        else:
            lines.append("_Zero peer dependency conflicts detected in scope._")
        lines.append("")

    if ReportSection.CONNECTORS_AUDIT.value in sections:
        lines.extend(["## Enterprise Connectors & Immutable Audit Log", ""])
        lines.append(f"- **Configured Connectors:** `{len(ctx['connectors'])}`")
        lines.append(f"- **Audit Events Included:** `{len(ctx['audit_events'])}`")
        if ctx["audit_events"]:
            lines.extend(["", "| Timestamp | Actor | Action | Resource |", "| :--- | :--- | :--- | :--- |"])
            for a in ctx["audit_events"][:15]:
                lines.append(
                    f"| `{str(a.get('timestamp') or '')[:19]}` | {a.get('actor')} ({a.get('role')}) | `{a.get('action')}` | `{a.get('resource_type')}/{a.get('resource_id')}` |"
                )
        lines.append("")

    return "\n".join(lines)


def render_report_csv(ctx: dict[str, Any]) -> str:
    """Render an Excel-ready CSV remediation & CVE ledger for the filtered scope."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "fix_unit_id",
            "repo_url",
            "domain",
            "severity",
            "risk_level",
            "draft",
            "outcome",
            "matched_cves",
            "change_summary",
            "peer_conflicts_count",
            "pr_url",
            "created_at",
        ]
    )
    for p in ctx["prs"]:
        imp = p.get("impact") if isinstance(p.get("impact"), dict) else {}
        writer.writerow(
            [
                str(p.get("fix_unit_id") or ""),
                str(p.get("repo_url") or ""),
                str(p.get("domain") or ""),
                str(p.get("severity") or ""),
                str(p.get("risk_level") or "low"),
                "true" if p.get("draft") else "false",
                str(p.get("outcome") or "open"),
                ";".join(str(c) for c in (p.get("cve_ids") or [])),
                str(imp.get("change_summary") or ""),
                len(imp.get("peer_conflicts") or []),
                str(p.get("pr_url") or ""),
                str(p.get("created_at") or ""),
            ]
        )
    return buf.getvalue()
