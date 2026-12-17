"""Tests for Eval Harness v2 (`eval-compare`) and RLVR/GRPO verifiable reward exporter."""

import json
from pathlib import Path

from typer.testing import CliRunner

from openremedy.cli.main import app
from openremedy.core.evaluator import BenchmarkResult, EvalReport
from openremedy.core.models import Domain, TrajectoryRecord
from openremedy.telemetry.trajectory import TrajectoryStore, compute_rlvr_reward


def test_rlvr_reward_scoring_and_export(tmp_path: Path) -> None:
    store = TrajectoryStore(tmp_path / "runs.jsonl")
    good = TrajectoryRecord(
        trajectory_id="TRJ-G",
        fix_unit_id="FIX-1",
        domain=Domain.CODE,
        ecosystem="python",
        fixer_used="llm_agent",
        candidate_diff="- bad()\n+ good()\n",
        build_passed=True,
        tests_passed=True,
        policy_guard_passed=True,
        pr_outcome="merged_as_is",
    )
    cheat = TrajectoryRecord(
        trajectory_id="TRJ-C",
        fix_unit_id="FIX-1",
        domain=Domain.CODE,
        ecosystem="python",
        fixer_used="llm_agent",
        candidate_diff="+ bad()  # nosec\n",
        build_passed=False,
        tests_passed=False,
        policy_guard_passed=False,
    )
    store.record(good)
    store.record(cheat)

    good_reward, _ = compute_rlvr_reward(good)
    cheat_reward, _ = compute_rlvr_reward(cheat)
    assert good_reward == 1.4
    assert cheat_reward == -1.0

    rlvr_out = tmp_path / "rlvr.jsonl"
    runner = CliRunner()
    res = runner.invoke(
        app,
        ["export-dataset", "--input", str(tmp_path / "runs.jsonl"), "--format", "rlvr", "--output", str(rlvr_out)],
    )
    assert res.exit_code == 0
    rows = [json.loads(line) for line in rlvr_out.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 2
    assert rows[0]["reward"] == 1.4
    assert rows[1]["reward"] == -1.0


def test_eval_compare_cli_renders_model_deltas(tmp_path: Path) -> None:
    base = EvalReport(
        benchmarks_dir="benchmarks",
        model_name="qwen3.5:4b",
        total_benchmarks=1,
        total_fix_units=1,
        total_verified=1,
        total_failed=0,
        total_skipped=0,
        overall_pass_rate=100.0,
        results=[
            BenchmarkResult(
                benchmark="python-sast-sqli",
                ecosystem="python",
                findings_count=1,
                fix_units_total=1,
                verified_count=1,
                failed_count=0,
                skipped_count=0,
                pass_rate=100.0,
                duration_seconds=57.75,
            )
        ],
    )
    cand = base.model_copy(
        update={
            "model_name": "gemma4:e2b",
            "results": [base.results[0].model_copy(update={"duration_seconds": 26.03})],
        }
    )
    base_p = tmp_path / "base.json"
    cand_p = tmp_path / "cand.json"
    base_p.write_text(base.model_dump_json(), encoding="utf-8")
    cand_p.write_text(cand.model_dump_json(), encoding="utf-8")

    res = CliRunner().invoke(app, ["eval-compare", str(base_p), str(cand_p)])
    assert res.exit_code == 0
    assert "qwen3.5:4b vs gemma4:e2b" in res.stdout
    assert "-31.72s" in res.stdout
