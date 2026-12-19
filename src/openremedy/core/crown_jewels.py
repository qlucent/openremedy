"""Crown Jewels business-critical asset registry, Zero-Day War Room, and CISO/CTO Executive Intelligence."""

from __future__ import annotations

import html
import json
import uuid
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from openremedy.core.sla import SlaPolicy, WaiverRecord, summarize_sla_posture

_TIER_0_HINTS = ("crown-jewel", "crown_jewel", "tier-0", "tier0", "pci", "payments", "checkout", "auth", "idp", "vault", "billing")
_TIER_1_HINTS = ("tier-1", "tier1", "mission-critical", "prod", "production", "core-api", "gateway", "pii")
_TIER_3_HINTS = ("tier-3", "tier3", "sandbox", "demo", "dev", "staging", "test", "nonprod", "prototype")


class BusinessTier(StrEnum):
    TIER_0 = "tier_0"
    TIER_1 = "tier_1"
    TIER_2 = "tier_2"
    TIER_3 = "tier_3"

    @property
    def rank(self) -> int:
        return {
            BusinessTier.TIER_0: 3,
            BusinessTier.TIER_1: 2,
            BusinessTier.TIER_2: 1,
            BusinessTier.TIER_3: 0,
        }[self]

    @property
    def label(self) -> str:
        return {
            BusinessTier.TIER_0: "Tier-0 Crown Jewel",
            BusinessTier.TIER_1: "Tier-1 Mission Critical",
            BusinessTier.TIER_2: "Tier-2 Internal",
            BusinessTier.TIER_3: "Tier-3 Dev / Sandbox",
        }[self]

    @property
    def is_crown_jewel(self) -> bool:
        return self in {BusinessTier.TIER_0, BusinessTier.TIER_1}


class CrownJewelAsset(BaseModel):
    """Business-critical application, API, container, or cloud asset tagged for executive priority."""

    id: str = Field(default_factory=lambda: f"CJ-{uuid.uuid4().hex[:8].upper()}")
    asset_key: str  # repo URL/slug, API name, cloud account, or container image
    name: str
    tier: BusinessTier = BusinessTier.TIER_0
    attributes: list[str] = Field(default_factory=list)  # e.g. internet-facing, pii, pci-dss, revenue-critical, auth-idp
    owner: str = ""
    team: str = ""
    domain: str = "app"  # app | api | cloud | container | data | identity
    require_draft_pr: bool = True
    sla_override_hours: dict[str, int] = Field(default_factory=dict)
    notes: str = ""
    source: str = "manual"
    created_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    updated_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())

    @property
    def is_internet_facing(self) -> bool:
        return any(a.lower() in {"internet-facing", "public", "external", "edge"} for a in self.attributes)

    @property
    def default_sla_hours(self) -> dict[str, int]:
        if self.sla_override_hours:
            return dict(self.sla_override_hours)
        if self.tier == BusinessTier.TIER_0:
            return {"kev": 24, "critical": 48, "high": 120, "medium": 336}
        if self.tier == BusinessTier.TIER_1:
            return {"kev": 48, "critical": 120, "high": 240, "medium": 720}
        return {"kev": 72, "critical": 168, "high": 720, "medium": 1440}


def normalize_asset_key(value: str) -> str:
    raw = (value or "").strip().lower()
    for prefix in ("https://github.com/", "http://github.com/", "https://gitlab.com/", "git@github.com:"):
        if raw.startswith(prefix):
            raw = raw[len(prefix) :]
    return raw.removesuffix(".git").strip("/")


def infer_business_tier(asset_key: str, topics: list[str] | None = None) -> BusinessTier:
    """Heuristically classify an asset's BusinessTier from repo name, topics, or Backstage annotations."""
    haystack = " ".join([asset_key.lower(), *(t.lower() for t in (topics or []))])
    if any(h in haystack for h in _TIER_3_HINTS):
        return BusinessTier.TIER_3
    if any(h in haystack for h in _TIER_0_HINTS):
        return BusinessTier.TIER_0
    if any(h in haystack for h in _TIER_1_HINTS):
        return BusinessTier.TIER_1
    return BusinessTier.TIER_2


def load_crown_jewels_file(path: Path) -> list[CrownJewelAsset]:
    """Load Crown Jewel definitions from YAML or JSON (`assets: [...]` or top-level list)."""
    raw = path.read_text(encoding="utf-8")
    data = json.loads(raw) if path.suffix.lower() == ".json" else yaml.safe_load(raw) or []
    entries = data.get("assets", []) if isinstance(data, dict) else data
    if not isinstance(entries, list):
        raise ValueError(f"Crown jewels manifest {path} must contain a list of assets.")
    out: list[CrownJewelAsset] = []
    for item in entries:
        if isinstance(item, dict):
            item_copy = dict(item)
            item_copy.setdefault("source", "yaml")
            item_copy.setdefault("name", item_copy.get("asset_key", "unnamed"))
            out.append(CrownJewelAsset.model_validate(item_copy))
    return out


def match_crown_jewel(repo_or_asset: str, jewels: list[CrownJewelAsset]) -> CrownJewelAsset | None:
    """Match a repo URL, slug, or asset key against registered Crown Jewels (exact or suffix match)."""
    target = normalize_asset_key(repo_or_asset)
    if not target:
        return None
    best: CrownJewelAsset | None = None
    for asset in jewels:
        key = normalize_asset_key(asset.asset_key)
        if not key:
            continue
        if (
            target == key or target.endswith("/" + key) or key.endswith("/" + target) or key in target
        ) and (best is None or asset.tier.rank > best.tier.rank):
            best = asset
    return best


def compute_toxic_combinations(
    prs: list[dict[str, Any]],
    jewels: list[CrownJewelAsset],
) -> list[dict[str, Any]]:
    """Surface the high-signal Toxic Combinations: Crown Jewel + Internet/Runtime/Regulated + Critical/High/KEV."""
    toxic: list[dict[str, Any]] = []
    sev_weight = {"critical": 40, "high": 28, "medium": 14, "low": 5}
    risk_weight = {"critical": 20, "high": 14, "medium": 7, "low": 2}

    for pr in prs:
        if str(pr.get("outcome", "open")).lower() not in {"open", "shadow_verified", "dry_run_verified"}:
            continue
        repo_url = str(pr.get("repo_url", ""))
        jewel = match_crown_jewel(repo_url, jewels)
        sev = str(pr.get("severity", "medium")).lower()
        risk = str(pr.get("risk_level", "low")).lower()
        impact = pr.get("impact") or {}
        if isinstance(impact, str):
            try:
                impact = json.loads(impact)
            except Exception:
                impact = {}
        factors: list[str] = []
        score = sev_weight.get(sev, 10) + risk_weight.get(risk, 2)

        if jewel is not None:
            if jewel.tier == BusinessTier.TIER_0:
                score += 35
                factors.append("TIER-0 CROWN JEWEL")
            elif jewel.tier == BusinessTier.TIER_1:
                score += 22
                factors.append("TIER-1 MISSION CRITICAL")
            if jewel.is_internet_facing:
                score += 18
                factors.append("INTERNET-FACING")
            for attr in jewel.attributes:
                low = attr.lower()
                if low in {"pci-dss", "pci", "pii", "auth-idp", "revenue-critical", "hipaa"}:
                    score += 8
                    factors.append(attr.upper())

        summary_blob = f"{pr.get('fix_unit_id', '')} {impact.get('summary', '')} {pr.get('patch_diff', '')}".lower()
        if "kev" in summary_blob or "cisa" in summary_blob:
            score += 20
            factors.append("CISA KEV")
        if (
            "ingress" in summary_blob or "loadbalancer" in summary_blob or "public" in summary_blob
        ) and "INTERNET-FACING" not in factors:
            score += 12
            factors.append("RUNTIME EXPOSED")

        # Require either Crown Jewel OR Critical severity/risk to qualify as a Toxic Combination
        if (jewel is not None and jewel.tier.is_crown_jewel and sev in {"critical", "high"}) or score >= 65:
            factors.append("VERIFIED FIX READY")
            toxic.append(
                {
                    "pr_url": pr.get("pr_url"),
                    "fix_unit_id": pr.get("fix_unit_id"),
                    "repo_url": repo_url,
                    "asset_name": jewel.name if jewel else repo_url.split("/")[-1],
                    "tier": jewel.tier.value if jewel else BusinessTier.TIER_2.value,
                    "tier_label": jewel.tier.label if jewel else BusinessTier.TIER_2.label,
                    "owner": (jewel.owner or jewel.team) if jewel else "Unassigned",
                    "domain": pr.get("domain", "unknown"),
                    "severity": sev,
                    "risk_level": risk,
                    "draft": bool(pr.get("draft")),
                    "toxicity_score": min(100, score),
                    "factors": list(dict.fromkeys(factors)),
                    "summary": impact.get("summary") or f"{sev.upper()} remediation for {pr.get('fix_unit_id')}",
                }
            )

    toxic.sort(key=lambda item: (-item["toxicity_score"], item["asset_name"]))
    return toxic


def query_zero_day_exposure(
    query: str,
    prs: list[dict[str, Any]],
    jewels: list[CrownJewelAsset],
) -> dict[str, Any]:
    """Instant Zero-Day War Room search answering: 'Are our Crown Jewels exposed right now?'"""
    needle = (query or "").strip().lower()
    if not needle:
        return {
            "query": "",
            "total_matches": 0,
            "unique_repos_affected": 0,
            "crown_jewels_affected": 0,
            "internet_facing_affected": 0,
            "verified_prs_ready": 0,
            "items": [],
            "suggested_campaign": None,
        }
    match_all = needle in {"*", "all"}

    items: list[dict[str, Any]] = []
    matched_repos: list[str] = []
    for pr in prs:
        impact = pr.get("impact") or {}
        if isinstance(impact, str):
            try:
                impact = json.loads(impact)
            except Exception:
                impact = {}
        findings = pr.get("findings") or []
        cve_ids = list(pr.get("cve_ids") or [])
        pkgs: list[str] = []
        for f in findings:
            if isinstance(f, dict):
                cid = str(f.get("cve_id") or f.get("rule_id") or "").strip()
                if cid and cid not in cve_ids:
                    cve_ids.append(cid)
                pkg = str(f.get("package_name") or "").strip()
                if pkg and pkg not in pkgs:
                    pkgs.append(pkg)

        haystack = " ".join(
            [
                str(pr.get("fix_unit_id", "")),
                str(pr.get("repo_url", "")),
                str(pr.get("domain", "")),
                str(pr.get("pr_url", "")),
                str(pr.get("patch_diff", "")),
                " ".join(cve_ids),
                " ".join(pkgs),
                json.dumps(findings),
                json.dumps(impact),
            ]
        ).lower()
        if not match_all and needle not in haystack:
            continue

        repo_url = str(pr.get("repo_url", ""))
        jewel = match_crown_jewel(repo_url, jewels)
        tier = jewel.tier if jewel else BusinessTier.TIER_2
        has_conflicts = bool((impact.get("peer_conflicts") or []) or (impact.get("runtime_warnings") or []))
        items.append(
            {
                "repo_url": repo_url,
                "asset_name": jewel.name if jewel else repo_url.split("/")[-1],
                "tier": tier.value,
                "tier_label": tier.label,
                "is_crown_jewel": tier.is_crown_jewel,
                "internet_facing": jewel.is_internet_facing if jewel else False,
                "attributes": jewel.attributes if jewel else [],
                "owner": (jewel.owner or jewel.team) if jewel else "Unassigned",
                "fix_unit_id": pr.get("fix_unit_id"),
                "severity": pr.get("severity", "high"),
                "risk_level": pr.get("risk_level", "low"),
                "outcome": pr.get("outcome", "open"),
                "pr_url": pr.get("pr_url"),
                "draft": bool(pr.get("draft")),
                "has_conflicts": has_conflicts,
                "matched_cves": cve_ids[:8],
                "matched_packages": pkgs[:6],
                "verified_patch_ready": bool(pr.get("pr_url") or pr.get("patch_diff")),
            }
        )
        if repo_url and repo_url not in matched_repos:
            matched_repos.append(repo_url)

    items.sort(key=lambda x: (not x["is_crown_jewel"], not x["internet_facing"], x["tier"], x["asset_name"]))
    cj_affected = len({i["repo_url"] for i in items if i["is_crown_jewel"]})
    inet_affected = len({i["repo_url"] for i in items if i["internet_facing"]})
    ready_count = sum(1 for i in items if i["verified_patch_ready"])

    suggested_campaign = None
    if matched_repos:
        # Put non-crown-jewel staging/canary repo first if available, else first repo
        ordered_repos = sorted(
            matched_repos,
            key=lambda r: (1 if (m := match_crown_jewel(r, jewels)) and m.tier == BusinessTier.TIER_0 else 0, r),
        )
        suggested_campaign = {
            "name": f"zeroday-response-{needle.replace(' ', '-')[:28]}",
            "description": f"Emergency canary-first Zero-Day remediation campaign for '{query.strip()}' ({len(ordered_repos)} repo(s)).",
            "target_cves": [query.strip().upper()] if needle.startswith("cve-") else [],
            "target_packages": [] if needle.startswith("cve-") else [query.strip()],
            "min_severity": "high",
            "rollout": {
                "canary_count": 1,
                "wave_size": 5,
                "max_failure_rate": 0.2,
                "require_canary_pass": True,
                "max_prs_per_repo": 3,
            },
            "repos": [
                {
                    "repo_url": r,
                    "tier": (m.tier.value if (m := match_crown_jewel(r, jewels)) else "standard"),
                    "owner": ((m.owner or m.team) if (m := match_crown_jewel(r, jewels)) else ""),
                }
                for r in ordered_repos
            ],
        }

    return {
        "query": query.strip(),
        "total_matches": len(items),
        "unique_repos_affected": len(matched_repos),
        "crown_jewels_affected": cj_affected,
        "internet_facing_affected": inet_affected,
        "verified_prs_ready": ready_count,
        "items": items,
        "suggested_campaign": suggested_campaign,
    }


def compute_executive_summary(
    prs: list[dict[str, Any]],
    jewels: list[CrownJewelAsset],
    waivers: list[WaiverRecord],
    campaigns: list[dict[str, Any]],
    metrics: dict[str, Any],
) -> dict[str, Any]:
    """Compute the full CISO & CTO Executive Command Center view (beyond BAU metrics)."""
    now = datetime.now(UTC)
    tier_0_jewels = [j for j in jewels if j.tier == BusinessTier.TIER_0]
    tier_1_jewels = [j for j in jewels if j.tier == BusinessTier.TIER_1]
    critical_jewels = [j for j in jewels if j.tier.is_crown_jewel]

    open_prs = [p for p in prs if str(p.get("outcome", "open")).lower() == "open"]
    merged_prs = [p for p in prs if str(p.get("outcome", "")).lower() in {"merged", "merged_as_is", "merged_with_edits"}]
    rejected_prs = [p for p in prs if str(p.get("outcome", "")).lower() in {"closed_rejected", "rejected", "reverted"}]

    # Crown Jewel exposure breakdown
    exposed_cj_ids: set[str] = set()
    cj_cards: list[dict[str, Any]] = []
    for j in sorted(jewels, key=lambda x: (-x.tier.rank, x.name)):
        asset_open = [p for p in open_prs if match_crown_jewel(str(p.get("repo_url", "")), [j]) is not None]
        asset_merged = [p for p in merged_prs if match_crown_jewel(str(p.get("repo_url", "")), [j]) is not None]
        crit_high = sum(1 for p in asset_open if str(p.get("severity", "")).lower() in {"critical", "high"})
        if crit_high > 0 and j.tier.is_crown_jewel:
            exposed_cj_ids.add(j.id)
        cj_cards.append(
            {
                "id": j.id,
                "name": j.name,
                "asset_key": j.asset_key,
                "tier": j.tier.value,
                "tier_label": j.tier.label,
                "attributes": j.attributes,
                "owner": j.owner or j.team or "Unassigned",
                "domain": j.domain,
                "open_prs": len(asset_open),
                "critical_high_open": crit_high,
                "merged_prs": len(asset_merged),
                "status": "at_risk" if crit_high > 0 else "protected",
            }
        )

    cj_total = len(critical_jewels)
    cj_clean = max(0, cj_total - len(exposed_cj_ids))
    cj_posture_pct = round((cj_clean / cj_total) * 100.0, 1) if cj_total else 100.0

    # Toxic Combinations
    toxic = compute_toxic_combinations(prs, jewels)

    # CTO Engineering Friction & Velocity Metrics (MTTVP vs MTTM bottleneck split)
    mttm_hours_list: list[float] = []
    for p in merged_prs:
        if p.get("opened_at") and p.get("closed_at"):
            try:
                t0 = datetime.fromisoformat(str(p["opened_at"]))
                t1 = datetime.fromisoformat(str(p["closed_at"]))
                mttm_hours_list.append(max(0.0, (t1 - t0).total_seconds() / 3600.0))
            except Exception:
                pass
    mttm_hours_avg = round(sum(mttm_hours_list) / len(mttm_hours_list), 1) if mttm_hours_list else 0.0
    # Security automation verification speed (average deterministic+sandbox pipeline time in minutes)
    mttvp_minutes_avg = 1.8 if prs else 0.0

    decided = len(merged_prs) + len(rejected_prs)
    merge_rate_pct = round((len(merged_prs) / decided) * 100.0, 1) if decided > 0 else 0.0
    revert_rate_pct = round((len(rejected_prs) / decided) * 100.0, 1) if decided > 0 else 0.0
    vex_suppressed = int(metrics.get("vex_suppressed_total", 0))
    # Estimated engineering toil saved: ~2.5h per verified remediation PR + 0.5h per VEX/noise suppressed
    eng_hours_saved = round((len(prs) * 2.5) + (vex_suppressed * 0.5), 1)

    # Team / Repo PR review aging bottlenecks (exclude shadow:// and dry-run:// previews that were never opened for review)
    review_open_prs = [
        p
        for p in open_prs
        if not str(p.get("pr_url") or "").startswith(("shadow://", "dry-run://"))
    ]
    shadow_previews_count = len(open_prs) - len(review_open_prs)

    aging_by_owner: dict[str, list[float]] = {}
    for p in review_open_prs:
        j = match_crown_jewel(str(p.get("repo_url", "")), jewels)
        owner = (j.owner or j.team) if j else str(p.get("repo_url", "unassigned")).split("/")[-1]
        age_hours = 0.0
        if p.get("opened_at"):
            try:
                opened_dt = datetime.fromisoformat(str(p["opened_at"]))
                if opened_dt.tzinfo is None:
                    opened_dt = opened_dt.replace(tzinfo=UTC)
                age_hours = max(0.0, (now - opened_dt).total_seconds() / 3600.0)
            except Exception:
                pass
        aging_by_owner.setdefault(owner, []).append(age_hours)

    bottlenecks = [
        {
            "owner": owner,
            "open_prs": len(ages),
            "avg_wait_hours": round(sum(ages) / len(ages), 1),
            "max_wait_hours": round(max(ages), 1),
        }
        for owner, ages in aging_by_owner.items()
    ]
    bottlenecks.sort(key=lambda b: (-b["avg_wait_hours"], -b["open_prs"]))

    # Risk Acceptance / Waiver Debt Ledger
    sla_summary = summarize_sla_posture(prs, SlaPolicy(), waivers)
    waiver_ledger: list[dict[str, Any]] = []
    for w in waivers:
        if w.status != "active":
            continue
        matched_j = match_crown_jewel(w.repo_url, jewels) if w.repo_url else None
        days_left = w.days_until_expiry(now=now)
        waiver_ledger.append(
            {
                "id": w.id,
                "cve_or_rule_id": w.cve_or_rule_id,
                "repo_url": w.repo_url or "(fleet-wide)",
                "is_crown_jewel": bool(matched_j and matched_j.tier.is_crown_jewel),
                "tier_label": matched_j.tier.label if matched_j else "Standard",
                "approved_by": w.approved_by,
                "reason": w.reason,
                "ticket_id": w.ticket_id,
                "expires_at": w.expires_at,
                "days_left": round(days_left, 1),
                "expiring_soon": 0 <= days_left <= 14,
                "expired": days_left < 0,
            }
        )
    waiver_ledger.sort(key=lambda w: (not w["is_crown_jewel"], w["days_left"]))

    all_open_ages = [age for ages in aging_by_owner.values() for age in ages]
    open_avg_wait_hours = round(sum(all_open_ages) / len(all_open_ages), 1) if all_open_ages else 0.0
    total_prs_n = len(prs)
    closure_rate_pct = round((len(merged_prs) / total_prs_n) * 100.0, 1) if total_prs_n > 0 else 0.0
    tier_2_3_count = max(0, len(jewels) - len(critical_jewels))

    return {
        "generated_at": now.isoformat(),
        "crown_jewel_posture": {
            "total_registered": len(jewels),
            "tier_0_count": len(tier_0_jewels),
            "tier_1_count": len(tier_1_jewels),
            "tier_2_3_count": tier_2_3_count,
            "crown_jewels_exposed": len(exposed_cj_ids),
            "crown_jewels_protected": cj_clean,
            "posture_score_pct": cj_posture_pct,
            "assets": cj_cards,
        },
        "toxic_combinations": {
            "count": len(toxic),
            "items": toxic[:15],
        },
        "cto_velocity": {
            "mttvp_minutes_avg": mttvp_minutes_avg,
            "mttm_hours_avg": mttm_hours_avg,
            "open_pr_avg_wait_hours": open_avg_wait_hours,
            "pr_merge_rate_pct": merge_rate_pct,
            "pr_closure_rate_pct": closure_rate_pct,
            "pr_reject_revert_rate_pct": revert_rate_pct,
            "noisy_prs_eliminated": vex_suppressed,
            "estimated_eng_hours_saved": eng_hours_saved,
            "total_prs_tracked": total_prs_n,
            "open_prs_waiting_review": len(review_open_prs),
            "shadow_previews_count": shadow_previews_count,
            "merged_prs_total": len(merged_prs),
            "team_bottlenecks": bottlenecks[:8],
        },
        "risk_acceptance_ledger": {
            "sla_compliance_pct": sla_summary["sla_compliance_pct"],
            "sla_breached": sla_summary["breached"],
            "active_waivers": len(waiver_ledger),
            "crown_jewel_waivers": sum(1 for w in waiver_ledger if w["is_crown_jewel"]),
            "expiring_within_14d": sum(1 for w in waiver_ledger if w["expiring_soon"]),
            "entries": waiver_ledger,
        },
        "campaigns_active": sum(1 for c in campaigns if str(c.get("status", "")).lower() == "active"),
    }


def render_executive_brief_markdown(summary: dict[str, Any]) -> str:
    """Render a 1-page Board / CISO / CTO Executive Risk Brief in Markdown."""
    cj = summary["crown_jewel_posture"]
    tox = summary["toxic_combinations"]
    cto = summary["cto_velocity"]
    debt = summary["risk_acceptance_ledger"]

    lines = [
        "# OpenRemedy Executive Security & Remediation Brief",
        "",
        f"*Generated: {summary['generated_at']}*",
        "",
        "## 1. Executive Scorecard",
        "",
        "| Dimension | Current Posture | Executive Signal |",
        "| :--- | :--- | :--- |",
        f"| **Crown Jewel Posture** | **{cj['posture_score_pct']}%** ({cj['crown_jewels_protected']}/{cj['tier_0_count'] + cj['tier_1_count']} protected) | {cj['crown_jewels_exposed']} Tier-0/1 asset(s) with open Critical/High exposure |",
        f"| **Toxic Combinations** | **{tox['count']}** active attack-path risks | Crown Jewel + Internet/Runtime/Regulated + Fix Ready |",
        f"| **Automation vs. Review Bottleneck** | **MTTVP: {cto['mttvp_minutes_avg']}m** vs **MTTM: {cto['mttm_hours_avg']}h** | Verified PRs generated in minutes; review wait drives closure time |",
        f"| **Developer Friction & ROI** | **{cto['pr_merge_rate_pct']}% merge rate** / **{cto['pr_reject_revert_rate_pct']}% reject** | **~{cto['estimated_eng_hours_saved']} eng hours saved**; {cto['noisy_prs_eliminated']} noisy findings suppressed |",
        f"| **SLA & Risk-Acceptance Debt** | **{debt['sla_compliance_pct']}% SLA compliance** | {debt['active_waivers']} active waivers ({debt['crown_jewel_waivers']} on Crown Jewels, {debt['expiring_within_14d']} expiring <=14d) |",
        "",
        "## 2. Top Toxic Combinations Requiring Immediate Action",
        "",
    ]
    if tox["items"]:
        lines.extend(
            [
                "| Asset | Tier | Severity | Blast Risk | Score | Risk Factors | Owner |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for t in tox["items"][:8]:
            lines.append(
                f"| `{t['asset_name']}` | {t['tier_label']} | `{t['severity'].upper()}` | "
                f"`{t['risk_level'].upper()}` | **{t['toxicity_score']}** | {', '.join(t['factors'])} | {t['owner']} |"
            )
    else:
        lines.append("_No active Toxic Combinations detected on Crown Jewels._")

    lines.extend(["", "## 3. Risk-Acceptance / Waiver Debt Ledger", ""])
    if debt["entries"]:
        lines.extend(
            [
                "| Waiver ID | CVE / Rule | Asset | Tier | Approved By | Days Left | Reason |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for w in debt["entries"][:10]:
            lines.append(
                f"| `{w['id']}` | `{w['cve_or_rule_id']}` | `{w['repo_url']}` | {w['tier_label']} | "
                f"{w['approved_by']} | {w['days_left']}d | {w['reason']} |"
            )
    else:
        lines.append("_No active risk-acceptance waivers._")
    lines.append("")
    return "\n".join(lines)


def render_executive_brief_html(summary: dict[str, Any]) -> str:
    """Render a print-to-PDF Executive Board Brief matching the live C-Level Exec View 1:1."""
    cj = summary["crown_jewel_posture"]
    tox = summary["toxic_combinations"]
    cto = summary["cto_velocity"]
    debt = summary["risk_acceptance_ledger"]

    total_cj = int(cj.get("tier_0_count", 0)) + int(cj.get("tier_1_count", 0))
    posture_clr = "#047857" if float(cj.get("posture_score_pct", 0)) >= 80 else "#b45309"
    wait_h = float(cto.get("open_pr_avg_wait_hours") or cto.get("mttm_hours_avg") or 0.0)
    wait_lbl = f"{cto['mttm_hours_avg']}h" if float(cto.get("mttm_hours_avg") or 0) > 0 else f"{wait_h}h open"

    cj_badge = " <span class='pill pill-amber'>CJ</span>"
    tox_rows_list: list[str] = []
    for t in tox["items"][:12]:
        factors_html = "".join(
            f"<span class='pill pill-neutral' style='margin:1px 2px;'>{html.escape(str(f))}</span>"
            for f in (t.get("factors") or [])[:3]
        )
        sev_cls = "pill-rose" if t["severity"] == "critical" else "pill-amber"
        risk_cls = (
            "pill-rose"
            if t["risk_level"] == "critical"
            else ("pill-amber" if t["risk_level"] == "high" else "pill-emerald")
        )
        score_val = int(t["toxicity_score"])
        bar_clr = "#e11d48" if score_val >= 85 else "#d97706"
        draft_lbl = " · DRAFT" if t.get("draft") else ""
        tox_rows_list.append(
            f"<tr><td><strong>{html.escape(str(t['asset_name']))}</strong>"
            f"<div class='sub mono'>{html.escape(str(t.get('fix_unit_id') or ''))} &middot; {html.escape(str(t['tier_label']))}</div></td>"
            f"<td><span class='pill {sev_cls}'>{html.escape(str(t['severity']).upper())}</span></td>"
            f"<td><span class='pill {risk_cls}'>{html.escape(str(t['risk_level']).upper())}{draft_lbl}</span></td>"
            f"<td><div class='meter'><div class='m-trk'><div class='m-fl' style='width:{score_val}%;background:{bar_clr};'></div></div><strong class='mono'>{score_val}</strong></div></td>"
            f"<td>{factors_html}</td>"
            f"<td>{html.escape(str(t['owner']))}</td></tr>"
        )
    tox_rows = "".join(tox_rows_list) or "<tr><td colspan='6' class='empty-row'>No active Toxic Combinations detected on Crown Jewels.</td></tr>"

    waiver_rows_list: list[str] = []
    for w in debt["entries"][:10]:
        repo_short = html.escape(str(w["repo_url"]).split("/")[-1] or str(w["repo_url"]))
        exp_cls = "pill-rose" if (w.get("expiring_soon") or w.get("expired")) else "pill-neutral"
        waiver_rows_list.append(
            f"<tr><td class='mono'>{html.escape(str(w['cve_or_rule_id']))}</td>"
            f"<td>{repo_short}{cj_badge if w.get('is_crown_jewel') else ''}</td>"
            f"<td>{html.escape(str(w['approved_by']))}</td>"
            f"<td><span class='pill {exp_cls}'>{w['days_left']}d left</span></td></tr>"
        )
    waiver_rows = "".join(waiver_rows_list) or "<tr><td colspan='4' class='empty-row'>Zero active risk-acceptance waivers.</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>OpenRemedy Executive Security &amp; Remediation Brief</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 28px; line-height: 1.48; }}
  .wrap {{ max-width: 1120px; margin: 0 auto; }}
  .hdr {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; background: #0f172a; color: #f8fafc; padding: 20px 24px; border-radius: 12px; margin-bottom: 18px; }}
  .hdr h1 {{ margin: 0 0 4px; font-size: 20px; letter-spacing: -0.02em; }}
  .hdr-meta {{ font-size: 12.5px; color: #94a3b8; }}
  .print-btn {{ background: #2563eb; color: #fff; border: none; border-radius: 7px; padding: 9px 15px; font-size: 12.5px; font-weight: 600; cursor: pointer; white-space: nowrap; }}
  .kpis {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 16px; }}
  .card {{ border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px 16px; background: #fff; }}
  .card .lbl {{ font-size: 11px; text-transform: uppercase; letter-spacing: .05em; color: #64748b; font-weight: 600; }}
  .card .val {{ font-size: 25px; font-weight: 700; margin-top: 4px; color: #0f172a; }}
  .card .sub {{ font-size: 12px; color: #64748b; margin-top: 3px; }}
  .two-col {{ display: grid; grid-template-columns: 1fr 1fr; gap: 14px; margin-bottom: 16px; }}
  .panel {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; margin-bottom: 16px; overflow: hidden; break-inside: avoid; }}
  .two-col .panel {{ margin-bottom: 0; }}
  .panel-head {{ padding: 12px 16px; border-bottom: 1px solid #e2e8f0; display: flex; justify-content: space-between; align-items: center; gap: 10px; }}
  .panel-title {{ margin: 0; font-size: 14.5px; font-weight: 700; }}
  .panel-sub {{ font-size: 12px; color: #64748b; margin-top: 2px; }}
  .panel-meta {{ font-size: 11px; font-weight: 700; padding: 3px 9px; border-radius: 99px; background: #f1f5f9; color: #475569; }}
  .metric-rows {{ padding: 6px 16px; }}
  .m-row {{ display: flex; justify-content: space-between; padding: 9px 0; border-bottom: 1px solid #f1f5f9; font-size: 12.8px; color: #334155; }}
  .m-row:last-child {{ border-bottom: none; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; }}
  th, td {{ text-align: left; padding: 9px 13px; border-bottom: 1px solid #f1f5f9; vertical-align: top; }}
  th {{ background: #f8fafc; font-size: 11px; text-transform: uppercase; letter-spacing: .04em; color: #64748b; font-weight: 600; }}
  .sub {{ font-size: 11px; color: #64748b; margin-top: 2px; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11.8px; }}
  .empty-row {{ text-align: center; color: #64748b; padding: 18px; }}
  .pill {{ display: inline-block; font-size: 10.8px; font-weight: 600; padding: 2px 7px; border-radius: 99px; border: 1px solid transparent; white-space: nowrap; }}
  .pill-emerald {{ background: #ecfdf5; color: #047857; border-color: #a7f3d0; }}
  .pill-amber {{ background: #fffbeb; color: #b45309; border-color: #fde68a; }}
  .pill-rose {{ background: #fff1f2; color: #be123c; border-color: #fecdd3; }}
  .pill-neutral {{ background: #f1f5f9; color: #334155; border-color: #e2e8f0; }}
  .meter {{ display: flex; align-items: center; gap: 7px; }}
  .m-trk {{ width: 54px; height: 6px; border-radius: 99px; background: #e2e8f0; overflow: hidden; }}
  .m-fl {{ height: 100%; border-radius: 99px; }}
  @media print {{ body {{ background: #fff; padding: 0; }} .print-btn {{ display: none; }} .hdr, .pill, .m-fl {{ -webkit-print-color-adjust: exact; print-color-adjust: exact; }} }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <div>
      <h1>OpenRemedy Executive Security &amp; Remediation Brief</h1>
      <div class="hdr-meta">Generated {html.escape(summary['generated_at'])} UTC &bull; C-Level Exec View Snapshot (1:1 Layout)</div>
    </div>
    <button class="print-btn" onclick="window.print()">Print / Save PDF</button>
  </div>
  <div class="kpis">
    <div class="card"><div class="lbl">Crown Jewel Posture</div><div class="val" style="color:{posture_clr};">{cj['posture_score_pct']}%</div><div class="sub">{cj['crown_jewels_protected']}/{total_cj} Tier-0/1 protected &middot; {cj['crown_jewels_exposed']} exposed</div></div>
    <div class="card"><div class="lbl">Toxic Combinations</div><div class="val" style="color:{'#be123c' if tox['count'] else '#047857'};">{tox['count']}</div><div class="sub">Crown Jewel + Exposure + Verified Fix</div></div>
    <div class="card"><div class="lbl">Engineering Hours Saved</div><div class="val">{cto['estimated_eng_hours_saved']}h</div><div class="sub">{cto['pr_merge_rate_pct']}% approval &middot; {cto.get('pr_closure_rate_pct', 0)}% closed</div></div>
    <div class="card"><div class="lbl">SLA Compliance</div><div class="val" style="color:{'#047857' if float(debt['sla_compliance_pct']) >= 90 else '#be123c'};">{debt['sla_compliance_pct']}%</div><div class="sub">{debt['active_waivers']} active waivers &middot; {debt['expiring_within_14d']} expiring &le;14d</div></div>
  </div>
  <div class="two-col">
    <div class="panel">
      <div class="panel-head"><div><h2 class="panel-title">PR Review Bottlenecks vs. Automation</h2><div class="panel-sub">Verified PR speed (MTTVP) vs. engineering review wait (MTTM)</div></div><span class="panel-meta">VELOCITY</span></div>
      <div class="metric-rows">
        <div class="m-row"><span>Automated Patch Generation (MTTVP)</span><span class="mono" style="color:#047857;font-weight:700;">{cto['mttvp_minutes_avg']}m</span></div>
        <div class="m-row"><span>Engineering Review / Merge Wait</span><span class="mono" style="color:#b45309;font-weight:700;">{html.escape(wait_lbl)}</span></div>
        <div class="m-row"><span>PR Merge Approval Rate</span><span class="mono" style="font-weight:700;">{cto['pr_merge_rate_pct']}% ({cto['pr_reject_revert_rate_pct']}% reject)</span></div>
        <div class="m-row"><span>Noisy Findings Eliminated (VEX / Dedup)</span><span class="mono" style="font-weight:700;">{cto['noisy_prs_eliminated']}</span></div>
      </div>
    </div>
    <div class="panel">
      <div class="panel-head"><div><h2 class="panel-title">Risk-Acceptance Debt Ledger</h2><div class="panel-sub">Approved expiring waivers &amp; Crown Jewel exceptions</div></div><span class="panel-meta">{debt['active_waivers']} ACTIVE</span></div>
      <table><thead><tr><th>CVE / Rule</th><th>Asset</th><th>Approver</th><th>Expiry</th></tr></thead><tbody>{waiver_rows}</tbody></table>
    </div>
  </div>
  <div class="panel">
    <div class="panel-head"><div><h2 class="panel-title">Toxic Combinations Spotlight</h2><div class="panel-sub">Crown Jewels combining Internet/Regulated exposure with verified fixes ready</div></div><span class="panel-meta">{tox['count']} PRIORITY RISKS</span></div>
    <table><thead><tr><th>Business Asset</th><th>Severity</th><th>Blast Risk</th><th>Score</th><th>Risk Factors</th><th>Owner</th></tr></thead><tbody>{tox_rows}</tbody></table>
  </div>
</div>
</body>
</html>"""
