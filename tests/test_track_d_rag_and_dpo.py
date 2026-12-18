"""Tests for Track D: Fix-Memory RAG prompt injection and closed-loop SFT / DPO / RLVR exports."""

from __future__ import annotations

import json
from pathlib import Path

from openremedy.core.models import CodeLocation, Domain, Finding, FixStrategy, FixUnit, Severity, TrajectoryRecord
from openremedy.plugins.fixers.llm_agent import LLMAgentFixer
from openremedy.telemetry.memory import FixMemoryEntry, FixMemoryStore
from openremedy.telemetry.trajectory import TrajectoryStore


class _CapturingLLM:
    def __init__(self) -> None:
        self.last_user_prompt = ""

    def chat(
        self,
        messages: list[dict[str, str]],
        model: str | None = None,
        temperature: float = 0.0,
    ) -> str:
        self.last_user_prompt = "\n".join(m.get("content", "") for m in messages)
        return json.dumps(
            {
                "summary": "Use parameterized SQL query",
                "rationale": "Replaced f-string SQL with bound parameter",
                "edits": [
                    {
                        "file_path": "app.py",
                        "new_content": 'def get_user(cur, name):\n    return cur.execute("SELECT * FROM users WHERE name = ?", (name,))\n',
                    }
                ],
            }
        )


def test_fix_memory_rag_injects_verified_reference_into_llm_prompt(tmp_path: Path) -> None:
    mem = FixMemoryStore(tmp_path / "memory.jsonl")
    mem.add(
        FixMemoryEntry(
            id="MEM-SQLI-1",
            domain=Domain.CODE,
            ecosystem="python",
            rule_ids=["python.lang.security.audit.formatted-sql-query"],
            cwe_ids=["CWE-89"],
            summary="Use parameterized cursor.execute for SQLi",
            rationale="Bound parameters prevent SQL injection",
            accepted_diff='- cur.execute(f"SELECT * FROM t WHERE id={x}")\n+ cur.execute("SELECT * FROM t WHERE id=?", (x,))',
        )
    )

    (tmp_path / "app.py").write_text(
        'def get_user(cur, name):\n    return cur.execute(f"SELECT * FROM users WHERE name = {name}")\n',
        encoding="utf-8",
    )
    finding = Finding(
        scanner="semgrep",
        domain=Domain.CODE,
        severity=Severity.HIGH,
        cwe_ids=["CWE-89"],
        rule_id="python.lang.security.audit.formatted-sql-query",
        title="SQL injection",
        ecosystem="python",
        location=CodeLocation(file_path="app.py", start_line=2),
    )
    unit = FixUnit(
        id="FIX-SQLI-TEST",
        repo_url="org/app",
        domain=Domain.CODE,
        findings=[finding],
        recommended_strategy=FixStrategy.LLM_AGENT,
        target_files=["app.py"],
        summary="Fix SQL injection in app.py",
    )

    llm = _CapturingLLM()
    fixer = LLMAgentFixer(llm=llm, model="mock-local", fix_memory=mem, agent_mode="single")
    proposal = fixer.propose_fix(unit, tmp_path)
    assert proposal is not None
    assert "MEM-SQLI-1" in llm.last_user_prompt or "parameterized cursor.execute" in llm.last_user_prompt


def test_closed_loop_sft_dpo_and_rlvr_exports_capture_passes_failures_and_human_edits(tmp_path: Path) -> None:
    store = TrajectoryStore(tmp_path / "runs.jsonl")

    # 1. Automated failed attempt followed by verified pass for FIX-A -> generates retry DPO pair + negative/positive RLVR
    store.record(
        TrajectoryRecord(
            trajectory_id="TRJ-FAIL-1",
            fix_unit_id="FIX-A",
            domain=Domain.CODE,
            ecosystem="python",
            fixer_used="llm_agent",
            candidate_diff="--- a/app.py\n+++ b/app.py\n-bad\n+still_bad\n",
            build_passed=False,
            tests_passed=False,
            rescan_cleared=False,
            policy_guard_passed=True,
            failure_reasons=["tests_failed"],
        )
    )
    store.record(
        TrajectoryRecord(
            trajectory_id="TRJ-PASS-1",
            fix_unit_id="FIX-A",
            domain=Domain.CODE,
            ecosystem="python",
            fixer_used="llm_agent",
            candidate_diff="--- a/app.py\n+++ b/app.py\n-bad\n+good_param_query\n",
            build_passed=True,
            tests_passed=True,
            rescan_cleared=True,
            policy_guard_passed=True,
        )
    )
    # 2. Human-edited merged PR for FIX-B -> generates high-signal human preference DPO pair
    store.record(
        TrajectoryRecord(
            trajectory_id="TRJ-HUMAN-1",
            fix_unit_id="FIX-B",
            domain=Domain.CODE,
            ecosystem="go",
            fixer_used="llm_agent",
            candidate_diff="--- a/main.go\n+++ b/main.go\n-old\n+agent_fix\n",
            final_merged_diff="--- a/main.go\n+++ b/main.go\n-old\n+human_hardened_fix\n",
            pr_outcome="merged_with_edits",
            review_comments=["Use filepath.Clean + prefix check"],
            build_passed=True,
            tests_passed=True,
            rescan_cleared=True,
            policy_guard_passed=True,
        )
    )

    sft_path = tmp_path / "sft.jsonl"
    dpo_path = tmp_path / "dpo.jsonl"
    rlvr_path = tmp_path / "rlvr.jsonl"
    assert store.export_sft_jsonl(sft_path) == 2
    assert store.export_dpo_pairs_jsonl(dpo_path) == 2
    assert store.export_rlvr_jsonl(rlvr_path) == 3

    dpo_rows = [json.loads(line) for line in dpo_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert any(r["fix_unit_id"] == "FIX-A" and "good_param_query" in r["chosen"] for r in dpo_rows)
    assert any(r["fix_unit_id"] == "FIX-B" and "human_hardened_fix" in r["chosen"] for r in dpo_rows)

    rlvr_rows = [json.loads(line) for line in rlvr_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert any(r["reward"] < 0 for r in rlvr_rows)
    assert any(r["reward"] > 1.0 for r in rlvr_rows)
