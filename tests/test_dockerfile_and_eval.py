"""Tests for DockerfileFixer and the multi-language `openremedy eval` benchmark runner."""

import json
from pathlib import Path

from typer.testing import CliRunner

from openremedy.cli.main import app
from openremedy.core.evaluator import run_benchmark_suite
from openremedy.core.models import Domain, Finding, FixStrategy, FixUnit, Severity
from openremedy.plugins.fixers.deterministic import DeterministicBumpFixer
from openremedy.plugins.fixers.dockerfile import DockerfileFixer
from openremedy.plugins.fixers.iac import IaCHardeningFixer
from openremedy.plugins.fixers.llm_agent import LLMAgentFixer
from openremedy.plugins.sandboxes.local import LocalSandbox

BENCHMARKS = Path(__file__).resolve().parents[1] / "benchmarks"


def test_dockerfile_fixer_hardens_nonroot_user_and_copy(tmp_path: Path) -> None:
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(
        "FROM python:3.12-slim\n"
        "WORKDIR /app\n"
        "ADD app.py .\n"
        "ADD https://example.com/data.tar.gz /tmp/\n"
        'CMD ["python", "app.py"]\n',
        encoding="utf-8",
    )

    unit = FixUnit(
        id="FIX-DOCKER-1",
        repo_url="example/app",
        domain=Domain.CONTAINER,
        findings=[
            Finding(
                scanner="trivy",
                domain=Domain.CONTAINER,
                severity=Severity.HIGH,
                rule_id="DS002",
                title="Image user should not be root",
                manifest_path="Dockerfile",
            ),
            Finding(
                scanner="trivy",
                domain=Domain.CONTAINER,
                severity=Severity.MEDIUM,
                rule_id="DS005",
                title="Use COPY instead of ADD",
                manifest_path="Dockerfile",
            ),
        ],
        recommended_strategy=FixStrategy.DOCKERFILE_FIX,
        target_files=["Dockerfile"],
    )

    patch = DockerfileFixer().propose_fix(unit, tmp_path)
    assert patch is not None
    updated = patch.edits[0].new_content
    assert "USER appuser" in updated
    assert updated.index("USER appuser") < updated.index("CMD ")
    assert "COPY app.py ." in updated
    assert "ADD https://example.com/data.tar.gz /tmp/" in updated


def test_cli_eval_runs_all_benchmarks_and_writes_json(tmp_path: Path) -> None:
    runner = CliRunner()
    json_out = tmp_path / "eval_report.json"

    res = runner.invoke(
        app,
        [
            "eval",
            "--benchmarks-dir",
            str(BENCHMARKS),
            "--sandbox",
            "local",
            "--json-out",
            str(json_out),
        ],
    )
    assert res.exit_code == 0
    assert "OpenRemedy Eval Scorecard" in res.stdout
    assert json_out.exists()

    report = json.loads(json_out.read_text(encoding="utf-8"))
    assert report["total_benchmarks"] == 11
    # Deterministic fixers verify Java (2), Node (2), Go (1), Python pkg (2), Docker DS002 (1), Terraform (1), K8s (1) = 10 units!
    assert report["total_verified"] == 10
    assert report["total_failed"] == 0
    assert report["overall_pass_rate"] == 100.0


class _MockMultiLangSASTLLM:
    name = "mock_multilang_llm"
    default_model = "mock-coder"

    def chat(self, messages: list[dict], model: str | None = None, temperature: float = 0.0) -> str:
        prompt = messages[-1]["content"]
        if "UserRepository.java" in prompt:
            return json.dumps({
                "summary": "Use PreparedStatement in UserRepository",
                "rationale": "Parameterized JDBC query prevents CWE-89 SQL injection.",
                "edits": [{
                    "file_path": "UserRepository.java",
                    "new_content": (
                        "import java.sql.Connection;\n"
                        "import java.sql.PreparedStatement;\n"
                        "import java.sql.ResultSet;\n"
                        "import java.sql.SQLException;\n\n"
                        "public class UserRepository {\n"
                        "    public String findEmailByUsername(Connection conn, String username) throws SQLException {\n"
                        '        String query = "SELECT email FROM users WHERE username = ?";\n'
                        "        try (PreparedStatement stmt = conn.prepareStatement(query)) {\n"
                        "            stmt.setString(1, username);\n"
                        "            try (ResultSet rs = stmt.executeQuery()) {\n"
                        '                return rs.next() ? rs.getString("email") : null;\n'
                        "            }\n"
                        "        }\n"
                        "    }\n"
                        "}\n"
                    ),
                }],
            })
        if "server.js" in prompt:
            return json.dumps({
                "summary": "Escape user input in Express /greet handler",
                "rationale": "HTML-escaping req.query.name prevents CWE-79 reflected XSS.",
                "edits": [{
                    "file_path": "server.js",
                    "new_content": (
                        'const express = require("express");\n'
                        "const app = express();\n\n"
                        "function escapeHtml(str) {\n"
                        '  return String(str).replace(/[&<>"\']/g, (c) => ({"&":"&amp;","<":"&lt;",">":"&gt;","\\"":"&quot;","\'":"&#39;"}[c]));\n'
                        "}\n\n"
                        'app.get("/greet", (req, res) => {\n'
                        '  const name = escapeHtml(req.query.name || "guest");\n'
                        '  res.send(`<h1>Hello ${name}</h1>`);\n'
                        "});\n\n"
                        "module.exports = app;\n"
                    ),
                }],
            })
        if "handler.go" in prompt:
            return json.dumps({
                "summary": "Enforce baseDir containment in DownloadReport",
                "rationale": "filepath.Clean + strings.HasPrefix prevents CWE-22 path traversal.",
                "edits": [{
                    "file_path": "handler.go",
                    "new_content": (
                        "package handler\n\n"
                        "import (\n"
                        '\t"net/http"\n'
                        '\t"os"\n'
                        '\t"path/filepath"\n'
                        '\t"strings"\n'
                        ")\n\n"
                        'const baseDir = "/var/data/reports"\n\n'
                        "func DownloadReport(w http.ResponseWriter, r *http.Request) {\n"
                        '\tfilename := r.URL.Query().Get("file")\n'
                        "\ttarget := filepath.Clean(filepath.Join(baseDir, filename))\n"
                        "\tif !strings.HasPrefix(target, filepath.Clean(baseDir)+string(os.PathSeparator)) {\n"
                        '\t\thttp.Error(w, "forbidden", http.StatusForbidden)\n'
                        "\t\treturn\n"
                        "\t}\n"
                        "\tdata, err := os.ReadFile(target)\n"
                        "\tif err != nil {\n"
                        '\t\thttp.Error(w, "not found", http.StatusNotFound)\n'
                        "\t\treturn\n"
                        "\t}\n"
                        "\t_, _ = w.Write(data)\n"
                        "}\n"
                    ),
                }],
            })
        # Python SQLi benchmark
        return json.dumps({
            "summary": "Parameterize SQLite query",
            "rationale": "Bound placeholder prevents CWE-89 SQL injection.",
            "edits": [{
                "file_path": "app.py",
                "new_content": (
                    "import sqlite3\n\n"
                    "def get_user_by_name(conn: sqlite3.Connection, username: str) -> tuple | None:\n"
                    "    cursor = conn.cursor()\n"
                    '    cursor.execute("SELECT id, username FROM users WHERE username = ?", (username,))\n'
                    "    return cursor.fetchone()\n"
                ),
            }],
        })


def test_eval_suite_with_llm_verifies_all_four_languages() -> None:
    report = run_benchmark_suite(
        benchmarks_dir=BENCHMARKS,
        fixers={
            "deterministic_bump": DeterministicBumpFixer(),
            "dockerfile_fix": DockerfileFixer(),
            "iac_fix": IaCHardeningFixer(),
            "llm_agent": LLMAgentFixer(llm=_MockMultiLangSASTLLM()),
        },
        sandbox=LocalSandbox(),
        model_name="mock-coder",
    )
    assert report.total_benchmarks == 11
    # 10 deterministic (SCA + Docker + Terraform + K8s) + 4 SAST (Python, Java, Node, Go) = 14 verified, 0 failed!
    assert report.total_verified == 14
    assert report.total_failed == 0
    assert report.overall_pass_rate == 100.0
