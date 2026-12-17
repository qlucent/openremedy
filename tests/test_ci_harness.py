"""Tests for CI/CD pipeline templates, Markdown/JSON job summaries, and exit codes."""

import json
import shutil
import tomllib
from pathlib import Path

import yaml
from typer.testing import CliRunner

from openremedy.cli.main import app

ROOT = Path(__file__).resolve().parents[1]
BENCHMARKS = ROOT / "benchmarks"


def test_pyproject_metadata_structure_is_valid() -> None:
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    proj = data["project"]
    assert isinstance(proj["keywords"], list) and len(proj["keywords"]) > 0
    assert isinstance(proj["dependencies"], list) and len(proj["dependencies"]) > 0
    assert all(isinstance(v, str) for v in proj["urls"].values())


def test_ci_templates_are_valid_yaml() -> None:
    for rel in (
        "action.yml",
        ".github/workflows/ci.yml",
        ".github/workflows/reusable-remediate.yml",
        ".github/workflows/release.yml",
        ".github/workflows/benchmark-live.yml",
        "ci/gitlab-remediate.yml",
    ):
        parsed = yaml.safe_load((ROOT / rel).read_text(encoding="utf-8"))
        assert isinstance(parsed, dict), f"{rel} did not parse as a YAML mapping"


def test_remediate_cli_writes_markdown_and_json_ci_summaries(tmp_path: Path) -> None:
    repo = tmp_path / "pkg"
    shutil.copytree(BENCHMARKS / "python-pkg-cve", repo)
    summary_md = tmp_path / "summary.md"
    out_json = tmp_path / "outcomes.json"

    runner = CliRunner()
    res = runner.invoke(
        app,
        [
            "remediate",
            "--repo",
            str(repo),
            "--trivy",
            str(repo / "trivy.json"),
            "--sandbox",
            "local",
            "--dry-run",
            "--trajectory-file",
            str(tmp_path / "runs.jsonl"),
            "--summary-out",
            str(summary_md),
            "--json-out",
            str(out_json),
        ],
    )
    assert res.exit_code == 0
    assert "OpenRemedy Remediation Summary" in summary_md.read_text(encoding="utf-8")
    outcomes = json.loads(out_json.read_text(encoding="utf-8"))
    assert len(outcomes) == 2
    assert all(o["status"] == "dry_run_verified" for o in outcomes)
