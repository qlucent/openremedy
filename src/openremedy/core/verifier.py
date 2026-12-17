"""Pre- vs. post-patch scanner delta verification and security regression detection."""

from __future__ import annotations

from pydantic import BaseModel, Field

from openremedy.core.models import Finding, Severity


class ScanDeltaResult(BaseModel):
    passed: bool
    cleared_ids: list[str] = Field(default_factory=list)
    remaining_target_ids: list[str] = Field(default_factory=list)
    new_regressions: list[Finding] = Field(default_factory=list)
    summary: str = ""


def compare_scan_findings(
    target_findings: list[Finding],
    post_findings: list[Finding],
    baseline_findings: list[Finding] | None = None,
    regression_min_severity: Severity = Severity.HIGH,
) -> ScanDeltaResult:
    """Compare target findings before patching against post-patch scanner output."""
    target_by_key = {_finding_key(f): f for f in target_findings}
    baseline_keys = {_finding_key(f) for f in (baseline_findings or target_findings)}
    post_by_key = {_finding_key(f): f for f in post_findings}

    cleared: list[str] = []
    remaining: list[str] = []
    for key, f in target_by_key.items():
        label = f.cve_id or f.rule_id or f.id
        if key in post_by_key:
            remaining.append(label)
        else:
            cleared.append(label)

    regressions = [
        f
        for key, f in post_by_key.items()
        if key not in baseline_keys and f.severity.rank >= regression_min_severity.rank
    ]

    passed = len(remaining) == 0 and len(regressions) == 0
    parts: list[str] = []
    if remaining:
        parts.append(f"Target findings still present after patch: {', '.join(sorted(remaining))}")
    if regressions:
        reg_labels = [f"{r.cve_id or r.rule_id or r.title} ({r.severity.value})" for r in regressions]
        parts.append(f"Patch introduced new security regression(s): {', '.join(reg_labels)}")
    if passed:
        parts.append(f"All {len(cleared)} target finding(s) cleared with zero new regressions.")

    return ScanDeltaResult(
        passed=passed,
        cleared_ids=sorted(cleared),
        remaining_target_ids=sorted(remaining),
        new_regressions=regressions,
        summary="; ".join(parts),
    )


def _finding_key(f: Finding) -> str:
    ident = (f.cve_id or f.rule_id or f.title).upper()
    target = (
        f.package_name
        or (f.location.file_path if f.location else "")
        or f.manifest_path
        or f.image_ref
        or ""
    ).lower()
    return f"{f.domain.value}|{ident}|{target}"
