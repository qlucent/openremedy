"""Tests for DockerfileFixer and the multi-language `openremedy eval` benchmark runner."""

import json
from pathlib import Path

from typer.testing import CliRunner

from openremedy.cli.main import app
from openremedy.core.models import Domain, Finding, FixStrategy, FixUnit, Severity
from openremedy.plugins.fixers.dockerfile import DockerfileFixer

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
    assert report["total_benchmarks"] == 6
    # Deterministic fixers verify Java (2), Node (2), Go (1), Python pkg (2), and Docker DS002 (1) = 8 units!
    assert report["total_verified"] == 8
    assert report["total_failed"] == 0
    assert report["overall_pass_rate"] == 100.0
