"""Closed-loop PR/MR feedback synchronizer for TrajectoryStore and FixMemoryStore."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from openremedy.core.vex_generator import (
    PRRejectionEvent,
    infer_vex_justification,
    write_openvex_document,
)
from openremedy.plugins.scm.github import GitHubSCM
from openremedy.plugins.scm.gitlab import GitLabSCM
from openremedy.telemetry.memory import FixMemoryEntry, FixMemoryStore
from openremedy.telemetry.trajectory import TrajectoryStore

_GITHUB_PR_RE = re.compile(r"^https?://([^/]+)/([^/]+/[^/]+)/pull/(\d+)")
_GITLAB_MR_RE = re.compile(r"^(https?://[^/]+)/(.+?)/-/merge_requests/(\d+)")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


def _normalize_unified_diff(diff: str) -> str:
    """Strip git-specific metadata lines (`diff --git`, `index`, mode) for accurate diff comparison."""
    lines = [
        line
        for line in diff.strip().splitlines()
        if not line.startswith(("diff --git ", "index ", "new file mode ", "deleted file mode ", "old mode ", "new mode "))
    ]
    return "\n".join(lines).strip()


@dataclass(slots=True)
class FeedbackSyncSummary:
    checked: int = 0
    updated: int = 0
    merged_as_is: int = 0
    merged_with_edits: int = 0
    closed_rejected: int = 0
    promoted_to_memory: int = 0
    vex_statements_generated: int = 0


def sync_pr_feedback(
    trajectory_store: TrajectoryStore,
    fix_memory: FixMemoryStore | None = None,
    github_token: str | None = None,
    gitlab_token: str | None = None,
    transport: httpx.BaseTransport | None = None,
    vex_out: Path | None = None,
) -> FeedbackSyncSummary:
    """Poll GitHub/GHE & GitLab for PR/MR outcomes and update trajectories + Fix-Memory."""
    records = trajectory_store.load_all()
    summary = FeedbackSyncSummary()
    updated_records = []

    for rec in records:
        if not rec.pr_url or not rec.pr_url.startswith(("http://", "https://")) or rec.pr_outcome:
            updated_records.append(rec)
            continue

        feedback = _fetch_for_url(
            rec.pr_url,
            github_token=github_token,
            gitlab_token=gitlab_token,
            transport=transport,
        )
        if feedback is None:
            updated_records.append(rec)
            continue

        summary.checked += 1
        state = str(feedback.get("state") or "").lower()
        merged = bool(feedback.get("merged"))
        comments = list(feedback.get("review_comments") or [])
        final_diff = feedback.get("final_diff")

        outcome: str | None = None
        if merged:
            if final_diff and _normalize_unified_diff(final_diff) != _normalize_unified_diff(rec.candidate_diff):
                outcome = "merged_with_edits"
                summary.merged_with_edits += 1
            else:
                outcome = "merged_as_is"
                summary.merged_as_is += 1
        elif state == "closed":
            outcome = "closed_rejected"
            summary.closed_rejected += 1

        if outcome:
            summary.updated += 1
            new_rec = rec.model_copy(
                update={
                    "pr_outcome": outcome,
                    "final_merged_diff": final_diff or (rec.candidate_diff if merged else None),
                    "review_comments": comments,
                }
            )
            updated_records.append(new_rec)

            if merged and fix_memory is not None:
                best_diff = new_rec.final_merged_diff or new_rec.candidate_diff
                if best_diff and fix_memory.add(
                    FixMemoryEntry(
                        domain=new_rec.domain,
                        ecosystem=new_rec.ecosystem,
                        summary=f"Merged PR fix ({new_rec.fix_unit_id})",
                        rationale="; ".join(comments[:3]) if comments else "Human-reviewed & merged PR.",
                        accepted_diff=best_diff,
                        source=outcome,
                    )
                ):
                    summary.promoted_to_memory += 1
        else:
            updated_records.append(rec)

    if summary.updated > 0:
        trajectory_store.rewrite_all(updated_records)

    if vex_out is not None:
        rejection_events: list[PRRejectionEvent] = []
        for rec in updated_records:
            if rec.pr_outcome != "closed_rejected":
                continue
            combined_comment = " ".join(rec.review_comments).strip()
            if not combined_comment or infer_vex_justification(combined_comment) is None:
                continue
            cve_match = _CVE_RE.search(combined_comment) or _CVE_RE.search(rec.fix_unit_id)
            vuln_id = cve_match.group(0).upper() if cve_match else rec.fix_unit_id
            rejection_events.append(
                PRRejectionEvent(
                    vuln_id=vuln_id,
                    product=rec.ecosystem or "",
                    pr_url=rec.pr_url or "",
                    reviewer_comment=combined_comment,
                )
            )
        if rejection_events:
            write_openvex_document(rejection_events, vex_out)
            summary.vex_statements_generated = len(rejection_events)

    return summary


def _fetch_for_url(
    pr_url: str,
    github_token: str | None,
    gitlab_token: str | None,
    transport: httpx.BaseTransport | None,
) -> dict[str, Any] | None:
    gh_match = _GITHUB_PR_RE.match(pr_url)
    if gh_match:
        host, repo, pr_num = gh_match.group(1), gh_match.group(2), int(gh_match.group(3))
        api_base = "https://api.github.com" if host == "github.com" else f"https://{host}/api/v3"
        scm = GitHubSCM(repo=repo, token=github_token, api_base_url=api_base, transport=transport)
        return scm.fetch_pr_feedback(pr_num)

    gl_match = _GITLAB_MR_RE.match(pr_url)
    if gl_match:
        base_url, project, mr_iid = gl_match.group(1), gl_match.group(2), int(gl_match.group(3))
        scm = GitLabSCM(project_path=project, token=gitlab_token, gitlab_url=base_url, transport=transport)
        return scm.fetch_mr_feedback(mr_iid)

    return None
