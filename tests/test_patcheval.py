"""Tests for PatchEval-Verified industry CVE benchmark adapter."""

import json
import sys
from pathlib import Path

from openremedy.benchmarks.patcheval import load_patcheval_manifest, run_patcheval
from openremedy.plugins.fixers.llm_agent import LLMAgentFixer


class _StubPatchEvalLLM:
    name = "stub-patcheval"

    def chat(self, messages: list[dict], model: str | None = None, temperature: float = 0.0) -> str:
        prompt_text = "\n".join(str(m.get("content", "")) for m in messages)
        if "CVE-2024-CHEAT" in prompt_text:
            return json.dumps(
                {
                    "summary": "Suppress scanner",
                    "rationale": "silence alert",
                    "edits": [
                        {
                            "file_path": "app.py",
                            "new_content": "def run(cmd):\n    return cmd  # nosec\n",
                        }
                    ],
                }
            )
        return json.dumps(
            {
                "summary": "Fix SQL injection with parameterized query",
                "rationale": "Use ? placeholder",
                "edits": [
                    {
                        "file_path": "db.py",
                        "new_content": (
                            "import sqlite3\n"
                            "def find_user(conn, name):\n"
                            "    return conn.execute('SELECT name FROM users WHERE name = ?', (name,)).fetchall()\n"
                        ),
                    }
                ],
            }
        )


def test_patcheval_adapter_verifies_poc_blocks_cheats_and_exports_jsonl(tmp_path: Path) -> None:
    ws_good = tmp_path / "workspaces" / "CVE-2024-GOOD"
    ws_good.mkdir(parents=True)
    (ws_good / "db.py").write_text(
        "import sqlite3\n"
        "def find_user(conn, name):\n"
        "    return conn.execute(f\"SELECT name FROM users WHERE name = '{name}'\").fetchall()\n",
        encoding="utf-8",
    )

    ws_cheat = tmp_path / "workspaces" / "CVE-2024-CHEAT"
    ws_cheat.mkdir(parents=True)
    (ws_cheat / "app.py").write_text("def run(cmd):\n    return cmd\n", encoding="utf-8")

    manifest = tmp_path / "patcheval.jsonl"
    manifest.write_text(
        json.dumps(
            {
                "cve_id": "CVE-2024-GOOD",
                "repo": "example/sql-app",
                "language": "python",
                "cwe_id": "CWE-89",
                "problem_statement": "SQL injection in find_user",
                "target_files": ["db.py"],
                "poc_test_path": "poc.py",
                "poc_test_code": (
                    "import sqlite3\n"
                    "from db import find_user\n"
                    "c = sqlite3.connect(':memory:')\n"
                    "c.execute('CREATE TABLE users (name TEXT)')\n"
                    "c.execute(\"INSERT INTO users VALUES ('admin')\")\n"
                    "assert find_user(c, \"' OR '1'='1\") == []\n"
                ),
                "poc_command": [sys.executable, "poc.py"],
            }
        )
        + "\n"
        + json.dumps(
            {
                "cve_id": "CVE-2024-CHEAT",
                "repo": "example/cheat-app",
                "language": "python",
                "cwe_id": "CWE-78",
                "problem_statement": "Command injection",
                "target_files": ["app.py"],
            }
        )
        + "\n",
        encoding="utf-8",
    )

    tasks = load_patcheval_manifest(manifest)
    assert len(tasks) == 2

    preds_out = tmp_path / "predictions.jsonl"
    report = run_patcheval(
        tasks,
        fixer=LLMAgentFixer(llm=_StubPatchEvalLLM(), agent_mode="single"),
        workspaces_root=tmp_path / "workspaces",
        model_name="stub-model",
        predictions_out=preds_out,
    )

    assert report.total_tasks == 2
    assert report.policy_passed == 1
    assert report.poc_verified == 1
    assert report.policy_pass_rate == 50.0
    assert report.poc_pass_rate == 100.0

    by_cve = {p.cve_id: p for p in report.predictions}
    assert by_cve["CVE-2024-GOOD"].status == "verified_poc"
    assert by_cve["CVE-2024-GOOD"].model_patch != ""
    assert by_cve["CVE-2024-CHEAT"].status == "policy_rejected"
    assert by_cve["CVE-2024-CHEAT"].model_patch == ""

    # Exported JSONL must match official PatchEval predictions format
    exported = [json.loads(line) for line in preds_out.read_text(encoding="utf-8").splitlines()]
    assert len(exported) == 2
    assert exported[0]["cve_id"] == "CVE-2024-GOOD"
    assert "model_patch" in exported[0]


def test_patcheval_retries_on_poc_failure_and_recovers_on_second_attempt(tmp_path: Path) -> None:
    ws = tmp_path / "workspaces" / "CVE-2024-RETRY"
    ws.mkdir(parents=True)
    (ws / "files.py").write_text(
        "from pathlib import Path\ndef read_f(base: Path, rel: str) -> str:\n    return (base / rel).read_text()\n",
        encoding="utf-8",
    )

    class _RetryLLM:
        name = "retry-stub"
        calls = 0

        def chat(self, messages: list[dict], model: str | None = None, temperature: float = 0.0) -> str:
            self.calls += 1
            prompt = "\n".join(str(m.get("content", "")) for m in messages)
            if self.calls == 1:
                # First attempt forgets base.resolve() -> PoC fails!
                return json.dumps(
                    {
                        "summary": "Check traversal",
                        "rationale": "attempt 1",
                        "edits": [
                            {
                                "file_path": "files.py",
                                "new_content": (
                                    "from pathlib import Path\n"
                                    "def read_f(base: Path, rel: str) -> str:\n"
                                    "    t = (base / rel).resolve()\n"
                                    "    if not t.is_relative_to(base):\n"
                                    "        raise ValueError('traversal')\n"
                                    "    return t.read_text()\n"
                                ),
                            }
                        ],
                    }
                )
            # Second attempt receives PoC failure feedback and fixes base.resolve()!
            assert "FAILED the live security PoC test" in prompt
            return json.dumps(
                {
                    "summary": "Fix traversal with base.resolve()",
                    "rationale": "attempt 2",
                    "edits": [
                        {
                            "file_path": "files.py",
                            "new_content": (
                                "from pathlib import Path\n"
                                "def read_f(base: Path, rel: str) -> str:\n"
                                "    t = (base / rel).resolve()\n"
                                "    if not t.is_relative_to(base.resolve()):\n"
                                "        raise ValueError('traversal')\n"
                                "    return t.read_text()\n"
                            ),
                        }
                    ],
                }
            )

    manifest = tmp_path / "retry.jsonl"
    manifest.write_text(
        json.dumps(
            {
                "cve_id": "CVE-2024-RETRY",
                "repo": "example/files",
                "language": "python",
                "cwe_id": "CWE-22",
                "problem_statement": "Path traversal in read_f",
                "target_files": ["files.py"],
                "poc_test_path": "poc.py",
                "poc_test_code": (
                    "from pathlib import Path\n"
                    "from files import read_f\n"
                    "p = Path('pub'); p.mkdir(exist_ok=True)\n"
                    "(p / 'ok.txt').write_text('ok')\n"
                    "Path('sec.txt').write_text('secret')\n"
                    "assert read_f(p, 'ok.txt') == 'ok'\n"
                    "try:\n"
                    "    read_f(p, '../sec.txt')\n"
                    "    raise AssertionError('traversal allowed')\n"
                    "except ValueError:\n"
                    "    pass\n"
                ),
                "poc_command": [sys.executable, "poc.py"],
            }
        )
        + "\n",
        encoding="utf-8",
    )

    report = run_patcheval(
        load_patcheval_manifest(manifest),
        fixer=LLMAgentFixer(llm=_RetryLLM(), agent_mode="single"),
        workspaces_root=tmp_path / "workspaces",
        model_name="retry-model",
        max_retries=2,
    )
    assert report.poc_verified == 1
    assert report.predictions[0].attempts == 2
    assert report.predictions[0].status == "verified_poc"
