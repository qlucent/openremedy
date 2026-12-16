"""Tests for Fix-Memory RAG store, automatic LLM prompt injection, and `openremedy memory` CLI."""

import json
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from openremedy.cli.main import app
from openremedy.core.models import (
    CodeLocation,
    Domain,
    Finding,
    FixStrategy,
    FixUnit,
    Severity,
    TrajectoryRecord,
)
from openremedy.plugins.fixers.llm_agent import LLMAgentFixer
from openremedy.telemetry.memory import FixMemoryEntry, FixMemoryStore
from openremedy.telemetry.trajectory import TrajectoryStore


def test_fix_memory_ranking_and_deduplication(tmp_path: Path) -> None:
    store = FixMemoryStore(tmp_path / "fix_memory.jsonl")
    sqli_entry = FixMemoryEntry(
        domain=Domain.CODE,
        ecosystem="python",
        rule_ids=["py/sql-injection"],
        cwe_ids=["CWE-089"],
        summary="Parameterize SQLite query",
        rationale="Use ? placeholders instead of f-strings",
        accepted_diff='- cursor.execute(f"SELECT {u}")\n+ cursor.execute("SELECT ?", (u,))\n',
    )
    xss_entry = FixMemoryEntry(
        domain=Domain.CODE,
        ecosystem="node",
        rule_ids=["js/reflected-xss"],
        cwe_ids=["CWE-079"],
        summary="Escape HTML output",
        accepted_diff="- res.send(name)\n+ res.send(escapeHtml(name))\n",
    )

    assert store.add(sqli_entry) is True
    assert store.add(sqli_entry) is False  # Deduplicated by content hash
    assert store.add(xss_entry) is True

    results = store.search(
        domain=Domain.CODE,
        ecosystem="python",
        rule_ids={"py/sql-injection"},
        cwe_ids={"CWE-089"},
        top_k=1,
    )
    assert len(results) == 1
    assert results[0].id == sqli_entry.id


def test_llm_agent_injects_verified_fix_memory_into_prompt(tmp_path: Path) -> None:
    store = FixMemoryStore(tmp_path / "mem.jsonl")
    store.add(
        FixMemoryEntry(
            domain=Domain.CODE,
            ecosystem="python",
            rule_ids=["py/sql-injection"],
            cwe_ids=["CWE-089"],
            summary="Use SafeQuery parameterized helper",
            rationale="Standardized SQLi remediation pattern.",
            accepted_diff='- cursor.execute(f"SELECT {x}")\n+ cursor.execute("SELECT ?", (x,))\n',
        )
    )

    captured_prompt: dict[str, str] = {}

    class _CapturingLLM:
        name = "capturing"
        default_model = "test-model"

        def chat(self, messages: list[dict[str, Any]], model: str | None = None, temperature: float = 0.0) -> str:
            captured_prompt["user"] = messages[-1]["content"]
            return json.dumps({
                "summary": "Parameterize query",
                "rationale": "Followed reference pattern",
                "edits": [{"file_path": "svc.py", "new_content": "cursor.execute('SELECT ?', (u,))\n"}],
            })

    (tmp_path / "svc.py").write_text("cursor.execute(f'SELECT {u}')\n", encoding="utf-8")
    unit = FixUnit(
        id="FIX-MEM-TEST",
        repo_url="example/svc",
        domain=Domain.CODE,
        findings=[
            Finding(
                scanner="codeql",
                domain=Domain.CODE,
                severity=Severity.CRITICAL,
                rule_id="py/sql-injection",
                cwe_ids=["CWE-089"],
                title="SQL injection",
                location=CodeLocation(file_path="svc.py", start_line=1),
            )
        ],
        recommended_strategy=FixStrategy.LLM_AGENT,
        target_files=["svc.py"],
    )

    patch = LLMAgentFixer(llm=_CapturingLLM(), fix_memory=store).propose_fix(unit, tmp_path)
    assert patch is not None
    assert "VERIFIED REFERENCE FIXES FROM PAST REMEDIATIONS" in captured_prompt["user"]
    assert "Use SafeQuery parameterized helper" in captured_prompt["user"]


def test_memory_cli_sync_list_and_search(tmp_path: Path) -> None:
    traj_path = tmp_path / "runs.jsonl"
    mem_path = tmp_path / "mem.jsonl"
    TrajectoryStore(traj_path).record(
        TrajectoryRecord(
            trajectory_id="TRJ-1",
            fix_unit_id="FIX-1",
            domain=Domain.CODE,
            ecosystem="python",
            fixer_used="llm_agent",
            candidate_diff="- bad()\n+ good()\n",
            build_passed=True,
            tests_passed=True,
            policy_guard_passed=True,
        )
    )

    runner = CliRunner()
    res_sync = runner.invoke(app, ["memory", "sync", "--trajectories", str(traj_path), "--memory-file", str(mem_path)])
    assert res_sync.exit_code == 0
    assert "Synced 1 new verified fix" in res_sync.stdout

    res_list = runner.invoke(app, ["memory", "list", "--memory-file", str(mem_path)])
    assert res_list.exit_code == 0
    assert "FIX-1" in res_list.stdout

    res_search = runner.invoke(
        app,
        ["memory", "search", "--ecosystem", "python", "--query", "FIX-1", "--memory-file", str(mem_path)],
    )
    assert res_search.exit_code == 0
    assert "VERIFIED REFERENCE FIXES" in res_search.stdout
