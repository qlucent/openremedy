"""Tests for Track B: GitHub Actions supply-chain hardening, Helm values.yaml, and OpenAPI 3.x."""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from openremedy.core.grouper import group_findings
from openremedy.core.models import CodeLocation, Domain, Finding, Severity
from openremedy.plugins.fixers.iac import IaCHardeningFixer


def test_github_actions_workflow_supply_chain_hardening(tmp_path: Path) -> None:
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    wf = wf_dir / "ci.yml"
    wf.write_text(
        "name: CI\n"
        "on:\n"
        "  pull_request_target:\n"
        "    branches: [main]\n"
        "permissions: write-all\n"
        "jobs:\n"
        "  build:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "      - run: echo ok\n",
        encoding="utf-8",
    )

    findings = [
        Finding(
            scanner="checkov", domain=Domain.IAC, severity=Severity.HIGH, rule_id="CKV2_GHA_1",
            title="Excessive top-level permissions", location=CodeLocation(file_path=".github/workflows/ci.yml", start_line=1),
        ),
        Finding(
            scanner="semgrep", domain=Domain.CODE, severity=Severity.HIGH, rule_id="yaml.github-actions.security.pull-request-target",
            title="Unsafe pull_request_target trigger", location=CodeLocation(file_path=".github/workflows/ci.yml", start_line=3),
        ),
        Finding(
            scanner="checkov", domain=Domain.IAC, severity=Severity.MEDIUM, rule_id="CKV_GHA_7",
            title="Checkout should set persist-credentials false", location=CodeLocation(file_path=".github/workflows/ci.yml", start_line=9),
        ),
    ]
    units = group_findings(findings, min_severity=Severity.LOW)
    assert len(units) == 1
    patch = IaCHardeningFixer().propose_fix(units[0], tmp_path)
    assert patch is not None
    parsed = yaml.safe_load(patch.edits[0].new_content)
    assert parsed["permissions"] == {"contents": "read"}
    on_block = parsed.get("on") if "on" in parsed else parsed[True]
    assert "pull_request" in on_block
    assert "pull_request_target" not in on_block
    assert "on:\n" in patch.edits[0].new_content
    assert parsed["jobs"]["build"]["steps"][0]["with"]["persist-credentials"] is False


def test_helm_values_yaml_security_context_hardening(tmp_path: Path) -> None:
    chart_dir = tmp_path / "charts" / "api"
    chart_dir.mkdir(parents=True)
    val_file = chart_dir / "values.yaml"
    val_file.write_text(
        "# Helm chart defaults\n"
        "replicaCount: 2\n"
        "podSecurityContext: {}\n"
        "securityContext:\n"
        "  privileged: true\n",
        encoding="utf-8",
    )
    findings = [
        Finding(
            scanner="checkov", domain=Domain.IAC, severity=Severity.HIGH, rule_id="CKV_K8S_16",
            title="Privileged container", location=CodeLocation(file_path="charts/api/values.yaml", start_line=4),
        ),
        Finding(
            scanner="checkov", domain=Domain.IAC, severity=Severity.HIGH, rule_id="CKV_K8S_22",
            title="Read-only root fs", location=CodeLocation(file_path="charts/api/values.yaml", start_line=4),
        ),
        Finding(
            scanner="trivy", domain=Domain.IAC, severity=Severity.HIGH, rule_id="KSV012",
            title="Run as non-root", location=CodeLocation(file_path="charts/api/values.yaml", start_line=3),
        ),
    ]
    unit = group_findings(findings, min_severity=Severity.LOW)[0]
    patch = IaCHardeningFixer().propose_fix(unit, tmp_path)
    assert patch is not None
    new_text = patch.edits[0].new_content
    assert "# Helm chart defaults" in new_text
    parsed = yaml.safe_load(new_text)
    assert parsed["podSecurityContext"]["runAsNonRoot"] is True
    assert parsed["securityContext"]["privileged"] is False
    assert parsed["securityContext"]["readOnlyRootFilesystem"] is True
    assert parsed["securityContext"]["allowPrivilegeEscalation"] is False


def test_openapi_spec_https_and_security_scheme_hardening(tmp_path: Path) -> None:
    spec_file = tmp_path / "openapi.json"
    spec_file.write_text(
        json.dumps(
            {
                "openapi": "3.0.3",
                "info": {"title": "Orders API", "version": "1.0.0"},
                "servers": [
                    {"url": "http://api.example.com/v1"},
                    {"url": "http://localhost:8080"},
                ],
                "paths": {"/orders": {"get": {"responses": {"200": {"description": "OK"}}}}},
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    findings = [
        Finding(
            scanner="checkov", domain=Domain.IAC, severity=Severity.HIGH, rule_id="CKV_OPENAPI_4",
            title="Insecure HTTP server URL", location=CodeLocation(file_path="openapi.json", start_line=4),
        ),
        Finding(
            scanner="checkov", domain=Domain.IAC, severity=Severity.HIGH, rule_id="CKV_OPENAPI_5",
            title="Missing global security scheme", location=CodeLocation(file_path="openapi.json", start_line=1),
        ),
    ]
    unit = group_findings(findings, min_severity=Severity.LOW)[0]
    patch = IaCHardeningFixer().propose_fix(unit, tmp_path)
    assert patch is not None
    parsed = json.loads(patch.edits[0].new_content)
    assert parsed["servers"][0]["url"] == "https://api.example.com/v1"
    assert parsed["servers"][1]["url"] == "http://localhost:8080"  # localhost untouched
    assert parsed["security"] == [{"bearerAuth": []}]
    assert parsed["components"]["securitySchemes"]["bearerAuth"]["scheme"] == "bearer"
