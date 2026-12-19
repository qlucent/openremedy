"""Fleet-scale remediation campaign orchestration: canary-first waves, circuit breakers, and CVE burn-down."""

from __future__ import annotations

import json
import re
from enum import StrEnum
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field


class CampaignStatus(StrEnum):
    DRAFT = "draft"
    ACTIVE = "active"
    PAUSED = "paused"
    COMPLETED = "completed"
    ABORTED = "aborted"


class ExecutionMode(StrEnum):
    SHADOW = "shadow"
    DRAFT_PR = "draft_pr"
    LIVE_PR = "live_pr"


class TargetStatus(StrEnum):
    PENDING = "pending"
    QUEUED = "queued"
    PR_OPENED = "pr_opened"
    MERGED = "merged"
    FAILED = "failed"
    REJECTED = "rejected"
    SKIPPED = "skipped"


class CampaignTargetSpec(BaseModel):
    repo_url: str
    tier: str = ""
    owner: str = ""
    findings_count: int = 0


class CampaignRolloutPolicy(BaseModel):
    canary_count: int = Field(default=1, ge=0)
    wave_size: int = Field(default=5, ge=1)
    max_failure_rate: float = Field(default=0.25, ge=0.0, le=1.0)
    require_canary_pass: bool = True
    max_prs_per_repo: int = Field(default=3, ge=1)
    execution_mode: ExecutionMode = ExecutionMode.DRAFT_PR


class CampaignSpec(BaseModel):
    name: str
    description: str = ""
    target_cves: list[str] = Field(default_factory=list)
    target_packages: list[str] = Field(default_factory=list)
    target_domains: list[str] = Field(default_factory=list)
    min_severity: str = "high"
    rollout: CampaignRolloutPolicy = Field(default_factory=CampaignRolloutPolicy)
    repos: list[CampaignTargetSpec] = Field(default_factory=list)


class WaveAdvanceResult(BaseModel):
    campaign_id: str
    wave: int | None = None
    launched_repos: list[str] = Field(default_factory=list)
    skipped_rate_limited: list[str] = Field(default_factory=list)
    job_ids: list[str] = Field(default_factory=list)
    blocked_reason: str | None = None
    circuit_breaker_tripped: bool = False


def load_campaign_manifest(path: Path) -> CampaignSpec:
    """Load a Fleet Campaign specification from YAML or JSON."""
    raw_text = path.read_text(encoding="utf-8")
    data = json.loads(raw_text) if path.suffix.lower() == ".json" else yaml.safe_load(raw_text) or {}
    if not isinstance(data, dict):
        raise ValueError(f"Campaign manifest {path} must be a YAML/JSON mapping.")
    # Allow shorthand string repo entries alongside full CampaignTargetSpec dicts
    raw_repos = data.get("repos") or []
    normalized_repos: list[dict[str, Any]] = []
    for entry in raw_repos:
        if isinstance(entry, str):
            normalized_repos.append({"repo_url": entry})
        elif isinstance(entry, dict):
            normalized_repos.append(entry)
    data["repos"] = normalized_repos
    return CampaignSpec.model_validate(data)


def assign_waves(spec: CampaignSpec) -> list[dict[str, Any]]:
    """Assign each target repository to Canary (wave 0) or phased rollout waves (wave 1..N)."""
    seen: set[str] = set()
    unique_repos: list[CampaignTargetSpec] = []
    for r in spec.repos:
        key = r.repo_url.strip().rstrip("/")
        if not key or key in seen:
            continue
        seen.add(key)
        unique_repos.append(r.model_copy(update={"repo_url": key}))

    explicit_canaries: list[CampaignTargetSpec] = []
    explicit_waves: dict[int, list[CampaignTargetSpec]] = {}
    unassigned: list[CampaignTargetSpec] = []

    for r in unique_repos:
        tier_low = r.tier.strip().lower()
        if tier_low in {"canary", "wave_0", "wave-0", "0"}:
            explicit_canaries.append(r)
        else:
            m = re.match(r"^wave[_-]?(\d+)$", tier_low)
            if m:
                wave_num = max(0, int(m.group(1)))
                if wave_num == 0:
                    explicit_canaries.append(r)
                else:
                    explicit_waves.setdefault(wave_num, []).append(r)
            else:
                unassigned.append(r)

    canaries = list(explicit_canaries)
    if not canaries and spec.rollout.canary_count > 0 and unassigned:
        take = min(spec.rollout.canary_count, len(unassigned))
        canaries = unassigned[:take]
        unassigned = unassigned[take:]

    assigned: list[dict[str, Any]] = []
    for r in canaries:
        assigned.append(
            {
                "repo_url": r.repo_url,
                "wave": 0,
                "tier": r.tier or "canary",
                "owner": r.owner,
                "findings_initial": max(0, int(r.findings_count)),
            }
        )

    for wave_num in sorted(explicit_waves):
        for r in explicit_waves[wave_num]:
            assigned.append(
                {
                    "repo_url": r.repo_url,
                    "wave": wave_num,
                    "tier": r.tier or f"wave_{wave_num}",
                    "owner": r.owner,
                    "findings_initial": max(0, int(r.findings_count)),
                }
            )

    next_wave = max(explicit_waves.keys(), default=0) + 1
    wave_size = max(1, spec.rollout.wave_size)
    for idx in range(0, len(unassigned), wave_size):
        chunk = unassigned[idx : idx + wave_size]
        w_num = next_wave + (idx // wave_size)
        for r in chunk:
            assigned.append(
                {
                    "repo_url": r.repo_url,
                    "wave": w_num,
                    "tier": r.tier or f"wave_{w_num}",
                    "owner": r.owner,
                    "findings_initial": max(0, int(r.findings_count)),
                }
            )

    assigned.sort(key=lambda item: (item["wave"], item["repo_url"]))
    return assigned


def compute_campaign_progress(
    campaign: dict[str, Any],
    targets: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compute live org-wide burn-down, per-wave counts, canary health, and circuit-breaker state."""
    total_repos = len(targets)
    status_counts = {s.value: 0 for s in TargetStatus}
    findings_initial = 0
    findings_remediated = 0
    waves_map: dict[int, dict[str, Any]] = {}

    for t in targets:
        st = str(t.get("status") or TargetStatus.PENDING.value).lower()
        if st in status_counts:
            status_counts[st] += 1
        init_f = int(t.get("findings_initial") or 0)
        rem_f = int(t.get("findings_remediated") or 0)
        findings_initial += init_f
        findings_remediated += min(rem_f, init_f) if init_f > 0 else rem_f

        w = int(t.get("wave") or 0)
        bucket = waves_map.setdefault(
            w,
            {
                "wave": w,
                "label": "Canary" if w == 0 else f"Wave {w}",
                "total": 0,
                "pending": 0,
                "queued": 0,
                "pr_opened": 0,
                "merged": 0,
                "failed": 0,
                "rejected": 0,
                "skipped": 0,
            },
        )
        bucket["total"] += 1
        if st in bucket:
            bucket[st] += 1

    attempted = (
        status_counts["pr_opened"]
        + status_counts["merged"]
        + status_counts["failed"]
        + status_counts["rejected"]
    )
    failed_or_rejected = status_counts["failed"] + status_counts["rejected"]
    failure_rate = round(failed_or_rejected / attempted, 4) if attempted > 0 else 0.0

    # Burn-down percentage: prefer finding-weighted burn-down when finding counts exist,
    # otherwise compute repo-level remediation progress (merged=100%, pr_opened=50%).
    if findings_initial > 0:
        burndown_pct = round(min(100.0, (findings_remediated / findings_initial) * 100.0), 1)
    elif total_repos > 0:
        repo_credit = status_counts["merged"] + 0.5 * status_counts["pr_opened"]
        burndown_pct = round(min(100.0, (repo_credit / total_repos) * 100.0), 1)
    else:
        burndown_pct = 0.0

    rollout = campaign.get("rollout") if isinstance(campaign.get("rollout"), dict) else {}
    max_failure_rate = float(rollout.get("max_failure_rate", 0.25))
    circuit_breaker_tripped = attempted > 0 and failure_rate > max_failure_rate

    canary_bucket = waves_map.get(0)
    if canary_bucket is None or canary_bucket["total"] == 0:
        canary_healthy = True
        canary_completed = True
    else:
        canary_bad = canary_bucket["failed"] + canary_bucket["rejected"]
        canary_good = canary_bucket["pr_opened"] + canary_bucket["merged"]
        canary_healthy = canary_bad == 0 and canary_good == canary_bucket["total"]
        canary_completed = canary_bucket["pending"] == 0 and canary_bucket["queued"] == 0

    pending_waves = sorted(w for w, b in waves_map.items() if b["pending"] > 0)
    next_pending_wave = pending_waves[0] if pending_waves else None
    all_terminal = total_repos > 0 and all(
        str(t.get("status") or "").lower() in {"merged", "skipped"}
        for t in targets
    )

    return {
        "total_repos": total_repos,
        "canary_repos": canary_bucket["total"] if canary_bucket else 0,
        "pending_repos": status_counts["pending"],
        "queued_repos": status_counts["queued"],
        "pr_opened_repos": status_counts["pr_opened"],
        "merged_repos": status_counts["merged"],
        "failed_repos": status_counts["failed"],
        "rejected_repos": status_counts["rejected"],
        "skipped_repos": status_counts["skipped"],
        "findings_initial": findings_initial,
        "findings_remediated": findings_remediated,
        "burndown_pct": burndown_pct,
        "failure_rate": failure_rate,
        "max_failure_rate": max_failure_rate,
        "circuit_breaker_tripped": circuit_breaker_tripped,
        "canary_healthy": canary_healthy,
        "canary_completed": canary_completed,
        "total_waves": len(waves_map),
        "next_pending_wave": next_pending_wave,
        "all_terminal": all_terminal,
        "waves": [waves_map[w] for w in sorted(waves_map)],
    }


def _norm_repo(repo_url: str) -> str:
    return (repo_url or "").strip().rstrip("/").lower()


class CampaignController:
    """High-level controller managing fleet remediation campaigns on top of JobStore/PostgresJobStore."""

    def __init__(self, store: Any) -> None:
        self.store = store

    def create_campaign(self, spec: CampaignSpec) -> dict[str, Any]:
        if not spec.repos:
            raise ValueError("Campaign must include at least one target repository.")
        assigned = assign_waves(spec)
        return self.store.create_campaign(
            name=spec.name,
            description=spec.description,
            target_cves=spec.target_cves,
            target_packages=spec.target_packages,
            target_domains=spec.target_domains,
            min_severity=spec.min_severity,
            rollout=spec.rollout.model_dump(),
            targets=assigned,
        )

    def sync_campaign(self, campaign_id: str) -> dict[str, Any]:
        """Reconcile campaign target states against tracked PRs and remediation jobs in the store."""
        camp = self.store.get_campaign(campaign_id)
        if camp is None:
            raise KeyError(f"Campaign not found: {campaign_id}")

        prs = self.store.list_prs(limit=500)
        jobs = self.store.list_jobs(limit=500)

        prs_by_repo: dict[str, list[dict[str, Any]]] = {}
        for pr in prs:
            prs_by_repo.setdefault(_norm_repo(str(pr.get("repo_url") or "")), []).append(pr)

        jobs_by_id = {str(j["id"]): j for j in jobs}

        for target in camp.get("targets", []):
            repo_key = _norm_repo(str(target["repo_url"]))
            cur_status = str(target.get("status") or "pending").lower()
            repo_prs = prs_by_repo.get(repo_key, [])
            job = jobs_by_id.get(str(target.get("job_id") or ""))

            # Never auto-complete unlaunched PENDING targets from pre-existing PRs on the same repo.
            if cur_status == TargetStatus.PENDING.value and job is None:
                continue

            new_status = cur_status
            pr_url = target.get("pr_url") or ""
            prs_opened = int(target.get("prs_opened") or 0)
            findings_initial = int(target.get("findings_initial") or 0)
            findings_rem = int(target.get("findings_remediated") or 0)

            if repo_prs:
                outcomes = {str(p.get("outcome") or "open").lower() for p in repo_prs}
                pr_url = str(repo_prs[0].get("pr_url") or pr_url)
                prs_opened = max(prs_opened, len(repo_prs))
                if any(o in {"merged", "merged_as_is", "merged_with_edits"} for o in outcomes):
                    new_status = TargetStatus.MERGED.value
                    if findings_initial > 0:
                        findings_rem = findings_initial
                elif any(o == "open" for o in outcomes):
                    new_status = TargetStatus.PR_OPENED.value
                    if findings_initial > 0 and findings_rem == 0:
                        findings_rem = max(1, findings_initial // 2)
                elif outcomes and outcomes <= {"closed_rejected", "rejected"}:
                    new_status = TargetStatus.REJECTED.value
            elif job is not None:
                jst = str(job.get("status") or "").lower()
                if jst == "failed":
                    new_status = TargetStatus.FAILED.value
                elif jst == "completed" and int(job.get("prs_opened") or 0) > 0:
                    new_status = TargetStatus.PR_OPENED.value
                    prs_opened = max(prs_opened, int(job.get("prs_opened") or 0))
                elif jst == "completed" and int(job.get("prs_opened") or 0) == 0:
                    new_status = TargetStatus.MERGED.value
                    if findings_initial > 0:
                        findings_rem = findings_initial

            if (
                new_status != cur_status
                or pr_url != (target.get("pr_url") or "")
                or prs_opened != int(target.get("prs_opened") or 0)
                or findings_rem != int(target.get("findings_remediated") or 0)
            ):
                self.store.update_campaign_target(
                    campaign_id,
                    target["repo_url"],
                    status=new_status,
                    pr_url=pr_url or None,
                    prs_opened=prs_opened,
                    findings_remediated=findings_rem,
                )

        updated = self.store.get_campaign(campaign_id)
        assert updated is not None
        progress = updated["progress"]
        camp_status = str(updated["status"]).lower()

        # Auto-trip circuit breaker if failure rate exceeded while active
        if camp_status == CampaignStatus.ACTIVE.value and progress["circuit_breaker_tripped"]:
            pct = round(progress["failure_rate"] * 100.0, 1)
            cap = round(progress["max_failure_rate"] * 100.0, 1)
            self.store.update_campaign_status(
                campaign_id,
                CampaignStatus.PAUSED.value,
                pause_reason=f"Circuit breaker tripped: failure/rejection rate {pct}% exceeded limit {cap}%.",
            )
        elif camp_status in {CampaignStatus.ACTIVE.value, CampaignStatus.DRAFT.value} and progress["all_terminal"]:
            self.store.update_campaign_status(campaign_id, CampaignStatus.COMPLETED.value, pause_reason="")

        final = self.store.get_campaign(campaign_id)
        assert final is not None
        return final

    def advance_wave(
        self,
        campaign_id: str,
        *,
        force: bool = False,
        max_open_prs_per_repo: int | None = None,
    ) -> WaveAdvanceResult:
        """Launch the next pending rollout wave, enforcing Canary Gate & Circuit Breaker safety."""
        camp = self.sync_campaign(campaign_id)
        status = str(camp["status"]).lower()
        progress = camp["progress"]
        rollout = camp.get("rollout") or {}

        if status == CampaignStatus.ABORTED.value:
            return WaveAdvanceResult(campaign_id=campaign_id, blocked_reason="Campaign is aborted.")
        if status == CampaignStatus.COMPLETED.value:
            return WaveAdvanceResult(campaign_id=campaign_id, blocked_reason="Campaign is already completed.")
        if status == CampaignStatus.PAUSED.value and not force:
            reason = camp.get("pause_reason") or "Campaign is paused. Resume before advancing."
            return WaveAdvanceResult(
                campaign_id=campaign_id,
                blocked_reason=reason,
                circuit_breaker_tripped=bool(progress.get("circuit_breaker_tripped")),
            )

        if progress["circuit_breaker_tripped"] and not force:
            pct = round(progress["failure_rate"] * 100.0, 1)
            cap = round(progress["max_failure_rate"] * 100.0, 1)
            reason = f"Circuit breaker tripped: failure/rejection rate {pct}% exceeded limit {cap}%."
            self.store.update_campaign_status(campaign_id, CampaignStatus.PAUSED.value, pause_reason=reason)
            return WaveAdvanceResult(
                campaign_id=campaign_id,
                blocked_reason=reason,
                circuit_breaker_tripped=True,
            )

        next_wave = progress.get("next_pending_wave")
        if next_wave is None:
            return WaveAdvanceResult(campaign_id=campaign_id, blocked_reason="No pending waves remaining.")

        require_canary = bool(rollout.get("require_canary_pass", True))
        if next_wave > 0 and require_canary and not force and not progress["canary_healthy"]:
            return WaveAdvanceResult(
                campaign_id=campaign_id,
                wave=next_wave,
                blocked_reason=(
                    "Canary gate blocked: Wave 0 canary repo(s) must open verified PRs or merge with "
                    "zero failures before launching Wave 1+."
                ),
            )

        pr_cap = max_open_prs_per_repo or int(rollout.get("max_prs_per_repo", 3))
        execution_mode = str(rollout.get("execution_mode") or ExecutionMode.DRAFT_PR.value).lower()
        pending_targets = [
            t
            for t in camp.get("targets", [])
            if int(t.get("wave") or 0) == next_wave and str(t.get("status") or "") == TargetStatus.PENDING.value
        ]

        launched: list[str] = []
        skipped: list[str] = []
        job_ids: list[str] = []

        for t in pending_targets:
            repo_url = str(t["repo_url"])
            open_prs = self.store.count_open_prs(repo_url)
            if execution_mode != ExecutionMode.SHADOW.value and open_prs >= pr_cap and not force:
                skipped.append(repo_url)
                continue
            job = self.store.enqueue_job(
                repo_url=repo_url,
                source=f"campaign:{campaign_id}:wave-{next_wave}",
                findings_count=int(t.get("findings_initial") or 0),
                payload={
                    "campaign_id": campaign_id,
                    "campaign_name": camp["name"],
                    "wave": next_wave,
                    "execution_mode": execution_mode,
                    "shadow_mode": execution_mode == ExecutionMode.SHADOW.value,
                    "dry_run": execution_mode == ExecutionMode.SHADOW.value,
                    "target_cves": camp.get("target_cves", []),
                    "target_packages": camp.get("target_packages", []),
                    "target_domains": camp.get("target_domains", []),
                    "min_severity": camp.get("min_severity", "high"),
                },
            )
            self.store.update_campaign_target(
                campaign_id,
                repo_url,
                status=TargetStatus.QUEUED.value,
                job_id=job["id"],
            )
            launched.append(repo_url)
            job_ids.append(job["id"])

        if launched or status == CampaignStatus.DRAFT.value:
            self.store.update_campaign_status(
                campaign_id,
                CampaignStatus.ACTIVE.value,
                pause_reason="",
                current_wave=next_wave,
            )

        return WaveAdvanceResult(
            campaign_id=campaign_id,
            wave=next_wave,
            launched_repos=launched,
            skipped_rate_limited=skipped,
            job_ids=job_ids,
        )

    def pause_campaign(self, campaign_id: str, reason: str = "Paused by operator") -> dict[str, Any]:
        self.store.update_campaign_status(campaign_id, CampaignStatus.PAUSED.value, pause_reason=reason)
        camp = self.store.get_campaign(campaign_id)
        if camp is None:
            raise KeyError(f"Campaign not found: {campaign_id}")
        return camp

    def resume_campaign(self, campaign_id: str) -> dict[str, Any]:
        self.store.update_campaign_status(campaign_id, CampaignStatus.ACTIVE.value, pause_reason="")
        camp = self.store.get_campaign(campaign_id)
        if camp is None:
            raise KeyError(f"Campaign not found: {campaign_id}")
        return camp

    def abort_campaign(self, campaign_id: str, reason: str = "Aborted by operator") -> dict[str, Any]:
        self.store.update_campaign_status(campaign_id, CampaignStatus.ABORTED.value, pause_reason=reason)
        camp = self.store.get_campaign(campaign_id)
        if camp is None:
            raise KeyError(f"Campaign not found: {campaign_id}")
        return camp

    def update_execution_mode(self, campaign_id: str, execution_mode: str) -> dict[str, Any]:
        mode = ExecutionMode(execution_mode.strip().lower())
        camp = self.store.get_campaign(campaign_id)
        if camp is None:
            raise KeyError(f"Campaign not found: {campaign_id}")
        rollout = dict(camp.get("rollout") or {})
        rollout["execution_mode"] = mode.value
        self.store.update_campaign_rollout(campaign_id, rollout)
        updated = self.store.get_campaign(campaign_id)
        assert updated is not None
        return updated

    def delete_campaign(self, campaign_id: str, *, force: bool = False) -> bool:
        camp = self.store.get_campaign(campaign_id)
        if camp is None:
            raise KeyError(f"Campaign not found: {campaign_id}")
        status = str(camp.get("status") or "").lower()
        if status == CampaignStatus.ACTIVE.value and not force:
            raise ValueError("Cannot delete an active campaign; pause or abort it first (or pass force=true).")
        return bool(self.store.delete_campaign(campaign_id))

    def render_campaign_markdown(self, campaign_id: str) -> str:
        camp = self.sync_campaign(campaign_id)
        p = camp["progress"]
        lines = [
            f"## Fleet Remediation Campaign: {camp['name']} (`{camp['id']}`)",
            "",
            f"- **Status:** `{camp['status'].upper()}`"
            + (f" — *{camp['pause_reason']}*" if camp.get("pause_reason") else ""),
            f"- **Org Burn-Down:** **{p['burndown_pct']}%** "
            f"({p['findings_remediated']}/{p['findings_initial']} findings · "
            f"{p['merged_repos']} merged, {p['pr_opened_repos']} open PRs, {p['queued_repos']} queued, {p['pending_repos']} pending)",
            f"- **Canary Gate (Wave 0):** {'HEALTHY' if p['canary_healthy'] else 'PENDING / BLOCKED'} "
            f"· **Failure Rate:** `{round(p['failure_rate'] * 100.0, 1)}%` (circuit breaker limit `{round(p['max_failure_rate'] * 100.0, 1)}%`)",
        ]
        if camp.get("target_cves"):
            lines.append(f"- **Target CVEs / Rules:** `{', '.join(camp['target_cves'])}`")
        if camp.get("target_domains"):
            lines.append(f"- **Domains:** `{', '.join(camp['target_domains'])}`")

        lines.extend(
            [
                "",
                "### Rollout Waves",
                "| Wave | Repos | Pending | Queued | PR Open | Merged | Failed/Rej |",
                "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
            ]
        )
        for w in p["waves"]:
            lines.append(
                f"| **{w['label']}** | {w['total']} | {w['pending']} | {w['queued']} | "
                f"{w['pr_opened']} | {w['merged']} | {w['failed'] + w['rejected']} |"
            )

        lines.extend(
            [
                "",
                "### Fleet Repositories",
                "| Wave | Repository | Owner | Status | Findings | PR / Job |",
                "| :---: | :--- | :--- | :---: | :---: | :--- |",
            ]
        )
        for t in camp.get("targets", []):
            ref = t.get("pr_url") or t.get("job_id") or "-"
            lines.append(
                f"| `{t['wave']}` | `{t['repo_url']}` | {t.get('owner') or '-'} | "
                f"`{t['status']}` | {t.get('findings_remediated', 0)}/{t.get('findings_initial', 0)} | {ref} |"
            )
        return "\n".join(lines) + "\n"
