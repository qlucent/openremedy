"""End-to-end orchestrator, retry self-healing, DPO trajectory export, and CLI tests."""

import json
import shutil
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from openremedy.cli.main import app
from openremedy.core.orchestrator import OrchestratorConfig, RemediationOrchestrator
from openremedy.plugins.fixers.deterministic import DeterministicBumpFixer
from openremedy.plugins.fixers.llm_agent import LLMAgentFixer, _extract_json_payload
from openremedy.plugins.sandboxes.local import LocalSandbox
from openremedy.plugins.scanners.sarif import SarifScanner
from openremedy.plugins.scanners.trivy import TrivyScanner
from openremedy.plugins.scm.local_git import LocalGitSCM
from openremedy.telemetry.trajectory import TrajectoryStore

BENCHMARKS = Path(__file__).resolve().parents[1] / "benchmarks"


class MockSelfHealingLLM:
    """Simulates a local LLM that tries `# nosec` first, gets rejected by PolicyGuard, then fixes properly."""

    name = "mock_llm"
    default_model = "Qwen/Qwen3-Coder-30B-A3B-Instruct"

    def __init__(self) -> None:
        self.calls = 0

    def chat(self, messages: list[dict[str, Any]], model: str | None = None, temperature: float = 0.0) -> str:
        self.calls += 1
        if self.calls == 1:
            # Attempt 1: tries to cheat with `# nosec` -> must be blocked by PatchPolicyGuard
            bad_code = (
                'import sqlite3\n\n'
                'def get_user_by_name(conn: sqlite3.Connection, username: str) -> tuple | None:\n'
                '    cursor = conn.cursor()\n'
                '    query = f"SELECT id, username FROM users WHERE username = \'{username}\'"  # nosec\n'
                '    cursor.execute(query)\n'
                '    return cursor.fetchone()\n'
            )
            return json.dumps({
                "summary": "Silence warning",
                "rationale": "Added nosec",
                "edits": [{"file_path": "app.py", "new_content": bad_code}],
            })

        # Attempt 2: receives policy violation feedback and writes real parameterized SQL fix
        assert "nosec" in messages[-1]["content"].lower()
        good_code = (
            'import sqlite3\n\n'
            'def get_user_by_name(conn: sqlite3.Connection, username: str) -> tuple | None:\n'
            '    cursor = conn.cursor()\n'
            '    cursor.execute("SELECT id, username FROM users WHERE username = ?", (username,))\n'
            '    return cursor.fetchone()\n'
        )
        return json.dumps({
            "summary": "Parameterize SQLite query to prevent SQL injection",
            "rationale": "Replaced f-string SQL interpolation with bound parameter placeholder.",
            "edits": [{"file_path": "app.py", "new_content": good_code}],
        })


def test_e2e_deterministic_sca_pipeline(tmp_path: Path) -> None:
    repo = tmp_path / "pkg-repo"
    shutil.copytree(BENCHMARKS / "python-pkg-cve", repo)
    findings = TrivyScanner().ingest(repo / "trivy.json", repo_url="org/pkg-repo")

    traj_file = tmp_path / "trajectories.jsonl"
    orch = RemediationOrchestrator(
        fixers={"deterministic_bump": DeterministicBumpFixer()},
        sandbox=LocalSandbox(),
        scm=LocalGitSCM(output_dir=tmp_path / "patches"),
        trajectory_store=TrajectoryStore(traj_file),
        config=OrchestratorConfig(dry_run=True, max_prs_per_run=5),
    )

    outcomes = orch.run(findings, workspace_dir=repo)
    assert len(outcomes) == 2
    assert all(o.status == "dry_run_verified" for o in outcomes)
    assert len(TrajectoryStore(traj_file).load_all()) == 2


def test_e2e_llm_anti_cheat_retry_and_dpo_export(tmp_path: Path) -> None:
    repo = tmp_path / "sqli-repo"
    shutil.copytree(BENCHMARKS / "python-sast-sqli", repo)
    # Add a minimal test script and .remediate.yaml so LocalSandbox executes real unit verification
    (repo / "test_sqli.py").write_text(
        "import sqlite3\n"
        "from app import get_user_by_name\n"
        "conn = sqlite3.connect(':memory:')\n"
        "conn.execute('CREATE TABLE users (id INT, username TEXT)')\n"
        "conn.execute(\"INSERT INTO users VALUES (1, 'alice')\")\n"
        "assert get_user_by_name(conn, 'alice') == (1, 'alice')\n"
        "assert get_user_by_name(conn, \"' OR '1'='1\") is None\n",
        encoding="utf-8",
    )
    (repo / ".remediate.yaml").write_text(
        'name: python\nbuild_cmd: "python -m py_compile app.py"\ntest_cmd: "python test_sqli.py"\n',
        encoding="utf-8",
    )

    findings = SarifScanner().ingest(repo / "codeql.sarif", repo_url="org/sqli-repo")
    mock_llm = MockSelfHealingLLM()
    traj_store = TrajectoryStore(tmp_path / "runs.jsonl")

    orch = RemediationOrchestrator(
        fixers={"llm_agent": LLMAgentFixer(llm=mock_llm)},
        sandbox=LocalSandbox(),
        scm=LocalGitSCM(output_dir=tmp_path / "patches"),
        trajectory_store=traj_store,
        config=OrchestratorConfig(dry_run=True, max_retries=2),
    )

    outcomes = orch.run(findings, workspace_dir=repo)
    assert len(outcomes) == 1
    assert outcomes[0].status == "dry_run_verified"
    assert mock_llm.calls == 2

    # Attempt 1 failed policy guard + Attempt 2 passed => exports a DPO (chosen, rejected) pair!
    dpo_out = tmp_path / "dpo.jsonl"
    dpo_count = traj_store.export_dpo_pairs_jsonl(dpo_out)
    assert dpo_count == 1
    pair = json.loads(dpo_out.read_text(encoding="utf-8").splitlines()[0])
    assert "# nosec" in pair["rejected"]
    assert "WHERE username = ?" in pair["chosen"]


def test_cli_plan_and_detect_commands() -> None:
    from openremedy import __version__

    runner = CliRunner()
    res_ver = runner.invoke(app, ["version"])
    assert res_ver.exit_code == 0
    assert __version__ in res_ver.stdout

    res_plan = runner.invoke(
        app,
        [
            "plan",
            "--trivy",
            str(BENCHMARKS / "python-pkg-cve" / "trivy.json"),
            "--sarif",
            str(BENCHMARKS / "python-sast-sqli" / "codeql.sarif"),
        ],
    )
    assert res_plan.exit_code == 0
    assert "OpenRemedy Plan" in res_plan.stdout
    assert "llm_agent" in res_plan.stdout
    assert "deterministic_bump" in res_plan.stdout


def test_extract_json_payload_handles_think_blocks_and_prose() -> None:
    raw = (
        "<think>Analyzing CWE-89 SQL injection...</think>\n"
        'Here is the fix:\n{"summary": "Fix SQLi", "edits": []}\nThanks!'
    )
    parsed = _extract_json_payload(raw)
    assert parsed == {"summary": "Fix SQLi", "edits": []}
