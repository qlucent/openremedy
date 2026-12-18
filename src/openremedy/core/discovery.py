"""Zero-Touch Organization Discovery (`openremedy discover`) & Shadow / Audit-Only Rollout Reporting."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
import yaml
from pydantic import BaseModel, Field

from openremedy.core.models import RemediationOutcome

_CANARY_HINTS = ("canary", "staging", "stage", "sandbox", "dev", "demo", "nonprod", "non-prod", "test", "qa")


class DiscoveredRepo(BaseModel):
    full_name: str
    html_url: str
    default_branch: str = "main"
    language: str | None = None
    topics: list[str] = Field(default_factory=list)
    archived: bool = False
    fork: bool = False
    private: bool = False
    suggested_tier: str = "standard"


def classify_repo_tier(name: str, topics: list[str] | None = None) -> str:
    """Heuristically classify non-production / staging / demo repos as Wave-0 canary targets."""
    haystack = " ".join([name.lower(), *(t.lower() for t in (topics or []))])
    return "canary" if any(hint in haystack for hint in _CANARY_HINTS) else "standard"


def discover_github_org_repos(
    org: str,
    *,
    token: str | None = None,
    api_base_url: str = "https://api.github.com",
    include_topics: list[str] | None = None,
    languages: list[str] | None = None,
    exclude_archived: bool = True,
    exclude_forks: bool = True,
    max_pages: int = 10,
    transport: httpx.BaseTransport | None = None,
) -> list[DiscoveredRepo]:
    """Enumerate repositories in a GitHub Organization (or GitHub Enterprise Server org)."""
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "openremedy-discover"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    want_topics = {t.strip().lower() for t in (include_topics or []) if t.strip()}
    want_langs = {lang.strip().lower() for lang in (languages or []) if lang.strip()}
    discovered: list[DiscoveredRepo] = []

    with httpx.Client(base_url=api_base_url.rstrip("/"), headers=headers, transport=transport, timeout=20.0) as client:
        for page in range(1, max_pages + 1):
            resp = client.get(f"/orgs/{quote(org, safe='')}/repos", params={"per_page": 100, "page": page})
            resp.raise_for_status()
            items = resp.json()
            if not isinstance(items, list) or not items:
                break
            for item in items:
                archived = bool(item.get("archived", False))
                fork = bool(item.get("fork", False))
                if exclude_archived and archived:
                    continue
                if exclude_forks and fork:
                    continue
                topics = [str(t) for t in (item.get("topics") or [])]
                lang = item.get("language")
                if want_topics and not (want_topics & {t.lower() for t in topics}):
                    continue
                if want_langs and (not lang or str(lang).lower() not in want_langs):
                    continue
                full_name = str(item.get("full_name") or f"{org}/{item.get('name', 'unknown')}")
                discovered.append(
                    DiscoveredRepo(
                        full_name=full_name,
                        html_url=str(item.get("html_url") or f"https://github.com/{full_name}"),
                        default_branch=str(item.get("default_branch") or "main"),
                        language=str(lang) if lang else None,
                        topics=topics,
                        archived=archived,
                        fork=fork,
                        private=bool(item.get("private", False)),
                        suggested_tier=classify_repo_tier(full_name, topics),
                    )
                )
            if len(items) < 100:
                break
    return discovered


def discover_gitlab_group_repos(
    group: str,
    *,
    token: str | None = None,
    gitlab_url: str = "https://gitlab.com",
    include_topics: list[str] | None = None,
    exclude_archived: bool = True,
    max_pages: int = 10,
    transport: httpx.BaseTransport | None = None,
) -> list[DiscoveredRepo]:
    """Enumerate projects in a GitLab Group (including subgroups)."""
    headers = {"User-Agent": "openremedy-discover"}
    if token:
        headers["PRIVATE-TOKEN"] = token
    want_topics = {t.strip().lower() for t in (include_topics or []) if t.strip()}
    discovered: list[DiscoveredRepo] = []

    base = f"{gitlab_url.rstrip('/')}/api/v4"
    with httpx.Client(base_url=base, headers=headers, transport=transport, timeout=20.0) as client:
        for page in range(1, max_pages + 1):
            resp = client.get(
                f"/groups/{quote(group, safe='')}/projects",
                params={"include_subgroups": "true", "per_page": 100, "page": page},
            )
            resp.raise_for_status()
            items = resp.json()
            if not isinstance(items, list) or not items:
                break
            for item in items:
                archived = bool(item.get("archived", False))
                if exclude_archived and archived:
                    continue
                topics = [str(t) for t in (item.get("topics") or item.get("tag_list") or [])]
                if want_topics and not (want_topics & {t.lower() for t in topics}):
                    continue
                full_name = str(item.get("path_with_namespace") or item.get("name") or "unknown")
                discovered.append(
                    DiscoveredRepo(
                        full_name=full_name,
                        html_url=str(item.get("web_url") or f"{gitlab_url.rstrip('/')}/{full_name}"),
                        default_branch=str(item.get("default_branch") or "main"),
                        language=None,
                        topics=topics,
                        archived=archived,
                        fork=bool(item.get("forked_from_project")),
                        private=str(item.get("visibility", "private")) == "private",
                        suggested_tier=classify_repo_tier(full_name, topics),
                    )
                )
            if len(items) < 100:
                break
    return discovered


def build_fleet_campaign_from_repos(
    org_name: str,
    repos: list[DiscoveredRepo],
    *,
    canary_count: int = 2,
    wave_size: int = 10,
    min_severity: str = "high",
) -> dict[str, Any]:
    """Generate a ready-to-run `CampaignSpec`-compatible fleet manifest with Wave-0 canary repos first."""
    canaries = [r for r in repos if r.suggested_tier == "canary"]
    standards = [r for r in repos if r.suggested_tier != "canary"]
    ordered = canaries + standards

    repo_entries: list[dict[str, Any]] = []
    for idx, r in enumerate(ordered):
        tier = "canary" if (r.suggested_tier == "canary" or idx < canary_count) else "standard"
        repo_entries.append(
            {
                "repo_url": r.html_url,
                "tier": tier,
                "owner": r.full_name.split("/")[0] if "/" in r.full_name else org_name,
            }
        )

    eff_canary = min(canary_count, len(repo_entries)) if repo_entries else 0
    return {
        "name": f"{org_name}-org-onboarding",
        "description": (
            f"Auto-discovered fleet remediation campaign for {org_name} "
            f"({len(repo_entries)} repositories; Wave 0 starts with {eff_canary} canary repo(s))."
        ),
        "min_severity": min_severity,
        "rollout": {
            "canary_count": eff_canary,
            "wave_size": max(1, wave_size),
            "max_failure_rate": 0.25,
            "require_canary_pass": True,
            "max_prs_per_repo": 3,
        },
        "repos": repo_entries,
    }


def write_fleet_campaign_yaml(campaign_dict: dict[str, Any], out_path: Path) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(yaml.safe_dump(campaign_dict, sort_keys=False), encoding="utf-8")
    return out_path


def summarize_shadow_outcomes(outcomes: list[RemediationOutcome], repo_url: str) -> dict[str, Any]:
    """Compute executive readiness KPIs for a Shadow / Audit-Only rollout run."""
    verified = [o for o in outcomes if o.status in {"shadow_verified", "dry_run_verified"}]
    ready_prs = [o for o in verified if not o.draft]
    draft_prs = [o for o in verified if o.draft]
    failed = [o for o in outcomes if o.status == "failed"]
    skipped = [o for o in outcomes if o.status in {"skipped", "suggest_only", "suppressed_vex"}]

    cves_cleared: set[str] = set()
    risk_counts: Counter[str] = Counter()
    domain_counts: Counter[str] = Counter()
    for o in verified:
        domain_counts[o.fix_unit.domain.value] += 1
        if o.impact is not None:
            risk_counts[o.impact.risk_level.value] += 1
        for f in o.fix_unit.findings:
            if f.cve_id:
                cves_cleared.add(f.cve_id)

    total_attempted = len(verified) + len(failed)
    pass_rate = round((len(verified) / total_attempted) * 100.0, 1) if total_attempted else 0.0
    return {
        "repo_url": repo_url,
        "mode": "shadow_audit_only",
        "remote_prs_opened": 0,
        "total_fix_units": len(outcomes),
        "shadow_verified": len(verified),
        "projected_ready_prs": len(ready_prs),
        "projected_draft_prs": len(draft_prs),
        "failed": len(failed),
        "skipped_or_manual": len(skipped),
        "verification_pass_rate_pct": pass_rate,
        "unique_cves_cleared": sorted(cves_cleared),
        "blast_radius_breakdown": dict(risk_counts),
        "domain_breakdown": dict(domain_counts),
    }


def render_shadow_readiness_markdown(outcomes: list[RemediationOutcome], repo_url: str) -> str:
    """Render an executive ProdSec / VP Engineering Shadow Rollout Readiness Report in Markdown."""
    s = summarize_shadow_outcomes(outcomes, repo_url)
    lines = [
        "# OpenRemedy Shadow Rollout Readiness Report",
        "",
        f"> **Audit-Only Guarantee:** Executed in `--shadow-mode` against `{repo_url}`. "
        "**0 PRs opened**, **0 remote branches pushed**, **0 ITSM tickets created**.",
        "",
        "## Executive Summary",
        "",
        "| Metric | Projected Value |",
        "| :--- | :--- |",
        f"| Total FixUnits Evaluated | **{s['total_fix_units']}** |",
        f"| Sandbox-Verified Fixes (Shadow) | **{s['shadow_verified']}** ({s['verification_pass_rate_pct']}% pass rate) |",
        f"| Projected Ready PRs (Low Blast Radius) | **{s['projected_ready_prs']}** |",
        f"| Projected Auto-Draft PRs (Medium+ Blast Radius) | **{s['projected_draft_prs']}** |",
        f"| Failed / Needs Manual Review | **{s['failed']}** |",
        f"| Skipped / VEX-Suppressed / Suggest-Only | **{s['skipped_or_manual']}** |",
        f"| Unique CVEs Cleared | **{len(s['unique_cves_cleared'])}** |",
        "",
    ]

    if s["blast_radius_breakdown"]:
        lines.extend(["## Blast Radius Breakdown (Verified Fixes)", ""])
        for level in ("critical", "high", "medium", "low"):
            if level in s["blast_radius_breakdown"]:
                lines.append(f"- **{level.upper()}**: {s['blast_radius_breakdown'][level]} projected PR(s)")
        lines.append("")

    lines.extend(
        [
            "## Projected Remediation Breakdown",
            "",
            "| FixUnit | Domain | Max Severity | Blast Radius | Projected PR Mode | Status | Details |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for o in outcomes:
        risk = o.impact.risk_level.value.upper() if o.impact else "-"
        pr_mode = (
            ("Auto-Draft PR" if o.draft else "Ready PR")
            if o.status in {"shadow_verified", "dry_run_verified"}
            else "No PR"
        )
        lines.append(
            f"| `{o.fix_unit.id}` | `{o.fix_unit.domain.value}` | `{o.fix_unit.max_severity.value.upper()}` | "
            f"`{risk}` | {pr_mode} | `{o.status}` | {o.message} |"
        )
    lines.append("")
    return "\n".join(lines)
