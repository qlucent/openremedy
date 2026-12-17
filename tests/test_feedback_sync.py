"""Tests for closed-loop PR/MR feedback synchronization and human-edited DPO export."""

import json
from pathlib import Path

import httpx

from openremedy.core.models import Domain, TrajectoryRecord
from openremedy.telemetry.feedback import sync_pr_feedback
from openremedy.telemetry.memory import FixMemoryStore
from openremedy.telemetry.trajectory import TrajectoryStore


def test_sync_pr_feedback_captures_human_edits_rejections_and_promotes_memory(tmp_path: Path) -> None:
    traj_store = TrajectoryStore(tmp_path / "runs.jsonl")
    mem_store = FixMemoryStore(tmp_path / "mem.jsonl")

    traj_store.record(
        TrajectoryRecord(
            trajectory_id="TRJ-GH-1",
            fix_unit_id="FIX-SQLI",
            domain=Domain.CODE,
            ecosystem="python",
            fixer_used="llm_agent",
            candidate_diff="- bad()\n+ bot_fix()\n",
            build_passed=True,
            tests_passed=True,
            policy_guard_passed=True,
            pr_url="https://github.com/example/app/pull/10",
        )
    )
    traj_store.record(
        TrajectoryRecord(
            trajectory_id="TRJ-GL-1",
            fix_unit_id="FIX-REJ",
            domain=Domain.PACKAGE,
            ecosystem="node",
            fixer_used="deterministic_bump",
            candidate_diff="- a\n+ b\n",
            build_passed=True,
            tests_passed=True,
            policy_guard_passed=True,
            pr_url="https://gitlab.example.com/sec/app/-/merge_requests/5",
        )
    )

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "/repos/example/app/pulls/10/comments" in url:
            return httpx.Response(200, json=[{"body": "Switched to internal SafeDB helper"}])
        if "/repos/example/app/pulls/10" in url:
            if "diff" in request.headers.get("accept", ""):
                return httpx.Response(200, text="- bad()\n+ safe_db_fix()\n")
            return httpx.Response(200, json={"state": "closed", "merged": True})
        if "/merge_requests/5/notes" in url:
            return httpx.Response(200, json=[{"body": "Breaking change, closing", "system": False}])
        if "/merge_requests/5" in url:
            return httpx.Response(200, json={"state": "closed"})
        return httpx.Response(404)

    summary = sync_pr_feedback(
        traj_store,
        fix_memory=mem_store,
        github_token="ghp_test",
        gitlab_token="glpat-test",
        transport=httpx.MockTransport(handler),
    )

    assert summary.checked == 2
    assert summary.merged_with_edits == 1
    assert summary.closed_rejected == 1
    assert summary.promoted_to_memory == 1

    # Human-edited merged PR should automatically produce a high-signal DPO pair!
    dpo_path = tmp_path / "dpo.jsonl"
    assert traj_store.export_dpo_pairs_jsonl(dpo_path) == 1
    pair = json.loads(dpo_path.read_text(encoding="utf-8").splitlines()[0])
    assert "safe_db_fix" in pair["chosen"]
    assert "bot_fix" in pair["rejected"]
    assert len(mem_store.load_all()) == 1
