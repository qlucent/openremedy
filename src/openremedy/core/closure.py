"""Post-merge scanner closure verifier for confirming merged PRs eliminated vulnerabilities."""

from __future__ import annotations

from pydantic import BaseModel, Field

from openremedy.core.models import Finding, FixUnit
from openremedy.core.verifier import compare_scan_findings


class ClosureCheckItem(BaseModel):
    fix_unit_id: str
    closed: bool
    cleared_ids: list[str] = Field(default_factory=list)
    persisting_ids: list[str] = Field(default_factory=list)
    summary: str = ""


class ClosureReport(BaseModel):
    total_checked: int
    closed_count: int
    persisting_count: int
    closure_rate: float
    items: list[ClosureCheckItem] = Field(default_factory=list)


def verify_post_merge_closure(
    merged_units: list[FixUnit],
    post_merge_findings: list[Finding],
) -> ClosureReport:
    """Confirm via fresh post-merge scanner data whether merged FixUnits cleared their findings."""
    items: list[ClosureCheckItem] = []
    for unit in merged_units:
        delta = compare_scan_findings(
            target_findings=unit.findings,
            post_findings=post_merge_findings,
            baseline_findings=post_merge_findings,  # Closure check focuses on target elimination
        )
        is_closed = len(delta.remaining_target_ids) == 0
        items.append(
            ClosureCheckItem(
                fix_unit_id=unit.id,
                closed=is_closed,
                cleared_ids=delta.cleared_ids,
                persisting_ids=delta.remaining_target_ids,
                summary="Confirmed closed post-merge." if is_closed else delta.summary,
            )
        )

    total = len(items)
    closed = sum(1 for i in items if i.closed)
    persisting = total - closed
    rate = round((closed / total) * 100.0, 1) if total > 0 else 100.0
    return ClosureReport(
        total_checked=total,
        closed_count=closed,
        persisting_count=persisting,
        closure_rate=rate,
        items=items,
    )
