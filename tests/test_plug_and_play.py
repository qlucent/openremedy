"""Tests for Plug-and-Play DX: `openremedy init` and `--reports-dir` auto-format sniffer."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from openremedy.cli.main import app as cli_app
from openremedy.plugins.scanners.auto import detect_report_format, ingest_reports_directory


def test_auto_sniffer_detects_and_ingests_mixed_scanner_reports_directory(tmp_path: Path) -> None:
    scans = tmp_path / "scans"
    scans.mkdir()

    # 1. Trivy JSON
    (scans / "a-trivy.json").write_text(
        json.dumps(
            {
                "SchemaVersion": 2,
                "ArtifactName": ".",
                "Results": [
                    {
                        "Target": "requirements.txt",
                        "Class": "lang-pkgs",
                        "Type": "pip",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2023-45803",
                                "PkgName": "urllib3",
                                "InstalledVersion": "1.26.5",
                                "FixedVersion": "1.26.18",
                                "Severity": "HIGH",
                                "Title": "urllib3 vuln",
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    # 2. Checkov JSON
    (scans / "b-checkov.json").write_text(
        json.dumps(
            {
                "check_type": "terraform",
                "results": {
                    "failed_checks": [
                        {
                            "check_id": "CKV_AWS_20",
                            "check_name": "Public S3 ACL",
                            "file_path": "/infra/main.tf",
                            "file_line_range": [1, 4],
                        }
                    ]
                },
            }
        ),
        encoding="utf-8",
    )
    # 3. Gitleaks JSON
    (scans / "c-gitleaks.json").write_text(
        json.dumps(
            [
                {
                    "RuleID": "github-pat",
                    "Description": "GitHub PAT",
                    "File": "app.py",
                    "StartLine": 3,
                    "EndLine": 3,
                    "Match": "TOK='ghp_1234567890abcdef123456'",
                    "Secret": "ghp_1234567890abcdef123456",
                }
            ]
        ),
        encoding="utf-8",
    )

    assert detect_report_format(scans / "a-trivy.json") == "trivy"
    assert detect_report_format(scans / "b-checkov.json") == "checkov"
    assert detect_report_format(scans / "c-gitleaks.json") == "gitleaks"

    findings, counts = ingest_reports_directory(scans, repo_url="org/demo")
    assert counts == {"trivy": 1, "checkov": 1, "gitleaks": 1}
    assert len(findings) == 3


def test_openremedy_init_generates_tailored_config_and_workflow(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("flask==2.0.0\n", encoding="utf-8")
    (tmp_path / "Dockerfile").write_text("FROM python:3.12-slim\n", encoding="utf-8")
    (tmp_path / "main.tf").write_text('resource "aws_s3_bucket" "b" {}\n', encoding="utf-8")

    res = CliRunner().invoke(cli_app, ["init", "--repo", str(tmp_path)])
    assert res.exit_code == 0, res.output
    assert (tmp_path / "openremedy.yaml").exists()
    wf = tmp_path / ".github" / "workflows" / "openremedy.yml"
    assert wf.exists()
    wf_text = wf.read_text(encoding="utf-8")
    assert "--reports-dir openremedy-reports" in wf_text
    assert "checkov" in wf_text
