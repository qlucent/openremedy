"""SLA due-date enforcement, breach evaluation, and auditable time-bound waivers."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from openremedy.core.models import Finding


class SlaState(StrEnum):
    ON_TRACK = "on_track"
    AT_RISK = "at_risk"
    BREACHED = "breached"
    WAIVED = "waived"
    WAIVER_EXPIRING_SOON = "waiver_expiring_soon"
    MET = "met"


class WaiverStatus(StrEnum):
    ACTIVE = "active"
    EXPIRED = "expired"
    REVOKED = "revoked"


class SlaPolicy(BaseModel):
    """Remediation SLA windows (in days) by severity and CISA KEV status."""

    kev_days: int = Field(default=3, ge=1)
    critical_days: int = Field(default=7, ge=1)
    high_days: int = Field(default=30, ge=1)
    medium_days: int = Field(default=90, ge=1)
    low_days: int = Field(default=180, ge=1)
    at_risk_threshold_pct: float = Field(default=0.25, ge=0.0, le=1.0)
    waiver_expiring_days: int = Field(default=7, ge=1)

    def days_for(self, severity: str, *, is_kev: bool = False) -> int:
        if is_kev:
            return self.kev_days
        sev = (severity or "medium").lower()
        return {
            "critical": self.critical_days,
            "high": self.high_days,
            "medium": self.medium_days,
            "low": self.low_days,
        }.get(sev, self.medium_days)


class WaiverRecord(BaseModel):
    """Auditable, time-bound vulnerability waiver / risk acceptance."""

    id: str = Field(default_factory=lambda: f"WVR-{uuid.uuid4().hex[:10].upper()}")
    cve_or_rule_id: str
    repo_url: str = ""
    package_name: str = ""
    reason: str
    approved_by: str
    ticket_id: str = ""
    expires_at: str
    status: str = WaiverStatus.ACTIVE.value
    created_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())

    def effective_status(self, *, now: datetime | None = None) -> WaiverStatus:
        cur = now or datetime.now(UTC)
        if str(self.status).lower() == WaiverStatus.REVOKED.value:
            return WaiverStatus.REVOKED
        exp = _parse_dt(self.expires_at)
        if exp is None or exp <= cur:
            return WaiverStatus.EXPIRED
        return WaiverStatus.ACTIVE

    def days_until_expiry(self, *, now: datetime | None = None) -> float:
        cur = now or datetime.now(UTC)
        exp = _parse_dt(self.expires_at)
        if exp is None:
            return -1.0
        return round((exp - cur).total_seconds() / 86400.0, 2)


class SlaEvaluation(BaseModel):
    due_at: str
    sla_days: int
    days_remaining: float
    sla_state: SlaState
    waiver_id: str | None = None
    waiver_expires_at: str | None = None


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt
    except ValueError:
        return None


def _norm_repo(repo_url: str) -> str:
    return (repo_url or "").strip().rstrip("/").lower()


def load_waivers_file(path: Path) -> list[WaiverRecord]:
    """Load time-bound waivers from a GitOps YAML or JSON file."""
    text = path.read_text(encoding="utf-8")
    raw = json.loads(text) if path.suffix.lower() == ".json" else yaml.safe_load(text)
    if isinstance(raw, dict):
        items = raw.get("waivers") or []
    elif isinstance(raw, list):
        items = raw
    else:
        items = []
    return [WaiverRecord.model_validate(item) for item in items if isinstance(item, dict)]


def _waiver_matches(
    waiver: WaiverRecord,
    *,
    cve_or_rule_ids: set[str],
    repo_url: str = "",
    package_name: str = "",
) -> bool:
    target_id = waiver.cve_or_rule_id.strip().upper()
    norm_ids = {x.strip().upper() for x in cve_or_rule_ids if x}
    if target_id != "*" and target_id not in norm_ids:
        return False
    if waiver.repo_url and repo_url and _norm_repo(waiver.repo_url) != _norm_repo(repo_url):
        return False
    if waiver.repo_url and not repo_url:
        return False
    return not (
        waiver.package_name
        and package_name
        and waiver.package_name.strip().lower() != package_name.strip().lower()
    )


def apply_waiver_filter(
    findings: list[Finding],
    waivers: list[WaiverRecord],
    *,
    repo_url: str = "",
    now: datetime | None = None,
) -> tuple[list[Finding], list[Finding], list[WaiverRecord]]:
    """Filter actively waived findings while re-surfacing expired waivers for audit visibility."""
    cur = now or datetime.now(UTC)
    active_findings: list[Finding] = []
    waived_findings: list[Finding] = []
    expired_triggered: dict[str, WaiverRecord] = {}

    for f in findings:
        ids = {x for x in (f.cve_id, f.rule_id) if x}
        effective_repo = repo_url or f.repo_url
        matched_active: WaiverRecord | None = None

        for w in waivers:
            if not _waiver_matches(
                w,
                cve_or_rule_ids=ids,
                repo_url=effective_repo,
                package_name=f.package_name or "",
            ):
                continue
            st = w.effective_status(now=cur)
            if st == WaiverStatus.ACTIVE:
                matched_active = w
                break
            if st == WaiverStatus.EXPIRED:
                expired_triggered[w.id] = w

        if matched_active is not None:
            waived_findings.append(f)
        else:
            active_findings.append(f)

    return active_findings, waived_findings, list(expired_triggered.values())


def evaluate_pr_sla(
    pr: dict[str, Any],
    policy: SlaPolicy | None = None,
    waivers: list[WaiverRecord] | None = None,
    *,
    now: datetime | None = None,
) -> SlaEvaluation:
    """Evaluate SLA due date, breach state, and active waiver status for a tracked remediation PR."""
    pol = policy or SlaPolicy()
    cur = now or datetime.now(UTC)
    opened = _parse_dt(str(pr.get("opened_at") or "")) or cur
    severity = str(pr.get("severity") or "medium").lower()
    imp = pr.get("impact") if isinstance(pr.get("impact"), dict) else {}
    is_kev = bool(pr.get("is_kev") or imp.get("is_kev", False))
    sla_days = pol.days_for(severity, is_kev=is_kev)
    due = opened + timedelta(days=sla_days)
    outcome = str(pr.get("outcome") or "open").lower()

    if outcome in {"merged", "merged_as_is", "merged_with_edits"}:
        closed = _parse_dt(str(pr.get("closed_at") or "")) or cur
        rem = round((due - closed).total_seconds() / 86400.0, 2)
        return SlaEvaluation(
            due_at=due.isoformat(),
            sla_days=sla_days,
            days_remaining=rem,
            sla_state=SlaState.MET,
        )

    # Check if an active waiver applies to this PR's repo / fix_unit / CVE
    candidate_ids: set[str] = {str(pr.get("fix_unit_id") or "")}
    for key in ("cve_ids", "rule_ids"):
        vals = imp.get(key)
        if isinstance(vals, list):
            candidate_ids.update(str(v) for v in vals)
    repo_url = str(pr.get("repo_url") or "")
    for w in waivers or []:
        if w.effective_status(now=cur) != WaiverStatus.ACTIVE:
            continue
        if _waiver_matches(w, cve_or_rule_ids=candidate_ids, repo_url=repo_url):
            exp_days = w.days_until_expiry(now=cur)
            state = (
                SlaState.WAIVER_EXPIRING_SOON
                if exp_days <= pol.waiver_expiring_days
                else SlaState.WAIVED
            )
            return SlaEvaluation(
                due_at=due.isoformat(),
                sla_days=sla_days,
                days_remaining=round((due - cur).total_seconds() / 86400.0, 2),
                sla_state=state,
                waiver_id=w.id,
                waiver_expires_at=w.expires_at,
            )

    rem = round((due - cur).total_seconds() / 86400.0, 2)
    if rem < 0:
        state = SlaState.BREACHED
    elif rem <= sla_days * pol.at_risk_threshold_pct:
        state = SlaState.AT_RISK
    else:
        state = SlaState.ON_TRACK

    return SlaEvaluation(
        due_at=due.isoformat(),
        sla_days=sla_days,
        days_remaining=rem,
        sla_state=state,
    )


def summarize_sla_posture(
    prs: list[dict[str, Any]],
    policy: SlaPolicy | None = None,
    waivers: list[WaiverRecord] | None = None,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Compute org-wide SLA compliance, breach counts, and waiver expiry audit metrics."""
    pol = policy or SlaPolicy()
    cur = now or datetime.now(UTC)
    w_list = waivers or []

    counts = {s.value: 0 for s in SlaState}
    evaluated_prs: list[dict[str, Any]] = []
    for pr in prs:
        ev = evaluate_pr_sla(pr, pol, w_list, now=cur)
        counts[ev.sla_state.value] += 1
        evaluated_prs.append(
            {
                "pr_url": pr.get("pr_url", ""),
                "repo_url": pr.get("repo_url", ""),
                "fix_unit_id": pr.get("fix_unit_id", ""),
                "severity": pr.get("severity", "medium"),
                "outcome": pr.get("outcome", "open"),
                **ev.model_dump(),
            }
        )

    waivers_active = 0
    waivers_expiring_soon = 0
    waivers_expired = 0
    waivers_revoked = 0
    for w in w_list:
        st = w.effective_status(now=cur)
        if st == WaiverStatus.ACTIVE:
            waivers_active += 1
            if w.days_until_expiry(now=cur) <= pol.waiver_expiring_days:
                waivers_expiring_soon += 1
        elif st == WaiverStatus.EXPIRED:
            waivers_expired += 1
        elif st == WaiverStatus.REVOKED:
            waivers_revoked += 1

    total = len(prs)
    compliant = total - counts[SlaState.BREACHED.value]
    compliance_pct = round((compliant / total) * 100.0, 1) if total > 0 else 100.0

    return {
        "total_tracked": total,
        "sla_compliance_pct": compliance_pct,
        "on_track": counts[SlaState.ON_TRACK.value],
        "at_risk": counts[SlaState.AT_RISK.value],
        "breached": counts[SlaState.BREACHED.value],
        "waived": counts[SlaState.WAIVED.value] + counts[SlaState.WAIVER_EXPIRING_SOON.value],
        "met": counts[SlaState.MET.value],
        "waivers_active": waivers_active,
        "waivers_expiring_soon": waivers_expiring_soon,
        "waivers_expired": waivers_expired,
        "waivers_revoked": waivers_revoked,
        "policy": pol.model_dump(),
        "items": evaluated_prs,
    }


def render_sla_markdown(summary: dict[str, Any], waivers: list[WaiverRecord]) -> str:
    lines = [
        "## OpenRemedy SLA & Waiver Compliance Report",
        "",
        f"- **SLA Compliance Rate:** **{summary['sla_compliance_pct']}%** "
        f"({summary['breached']} breached · {summary['at_risk']} at-risk · "
        f"{summary['on_track']} on-track · {summary['waived']} waived · {summary['met']} met)",
        f"- **Waivers Audit:** `{summary['waivers_active']}` active "
        f"(`{summary['waivers_expiring_soon']}` expiring within {summary['policy']['waiver_expiring_days']}d) · "
        f"`{summary['waivers_expired']}` expired · `{summary['waivers_revoked']}` revoked",
        "",
        "### Tracked Remediation SLA Deadlines",
        "| FixUnit | Repository | Sev | SLA State | Days Left | Due Date (UTC) |",
        "| :--- | :--- | :---: | :---: | :---: | :--- |",
    ]
    for item in summary.get("items", []):
        lines.append(
            f"| `{item['fix_unit_id']}` | `{item['repo_url']}` | `{str(item['severity']).upper()}` | "
            f"`{item['sla_state']}` | {item['days_remaining']}d | {str(item['due_at'])[:10]} |"
        )
    if waivers:
        lines.extend(
            [
                "",
                "### Registered Waivers",
                "| ID | CVE / Rule | Repo | Approved By | Ticket | Status | Expires |",
                "| :--- | :--- | :--- | :--- | :--- | :---: | :--- |",
            ]
        )
        for w in waivers:
            lines.append(
                f"| `{w.id}` | `{w.cve_or_rule_id}` | `{w.repo_url or '*'}` | "
                f"{w.approved_by} | {w.ticket_id or '-'} | `{w.effective_status().value}` | {w.expires_at[:10]} |"
            )
    return "\n".join(lines) + "\n"
