"""Tests for first-class Cloud (Prowler), API (Spectral), CI/CD, and Secrets domains + UI rendering."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx

from openremedy.core.grouper import group_findings
from openremedy.core.models import Domain, FixStrategy, Severity
from openremedy.plugins.fixers.iac import IaCHardeningFixer
from openremedy.plugins.scanners.auto import detect_report_format, ingest_reports_directory
from openremedy.plugins.scanners.prowler import ProwlerScanner
from openremedy.plugins.scanners.spectral import SpectralScanner
from openremedy.server.app import create_app


def test_prowler_ocsf_and_native_json_emit_first_class_cloud_domain(tmp_path: Path) -> None:
    ocsf = tmp_path / "prowler-ocsf.json"
    ocsf.write_text(
        json.dumps(
            [
                {
                    "status_code": "FAIL",
                    "severity": "Critical",
                    "finding_info": {"uid": "aws_s3_bucket_public_access", "title": "S3 bucket publicly accessible"},
                    "cloud": {"provider": "aws", "region": "us-east-1", "account": {"uid": "123456789012"}},
                    "resources": [{"uid": "arn:aws:s3:::prod-exports"}],
                    "remediation": {"desc": "Enable S3 Block Public Access"},
                },
                {
                    "status_code": "PASS",
                    "severity": "Low",
                    "finding_info": {"uid": "ok_check", "title": "Passing check"},
                    "cloud": {"provider": "aws"},
                },
            ]
        ),
        encoding="utf-8",
    )
    assert detect_report_format(ocsf) == "prowler"
    findings = ProwlerScanner().ingest(ocsf, repo_url="org/cloud-infra")
    assert len(findings) == 1
    assert findings[0].domain == Domain.CLOUD
    assert findings[0].severity == Severity.CRITICAL
    units = group_findings(findings, min_severity=Severity.LOW)
    assert len(units) == 1
    assert units[0].domain == Domain.CLOUD


def test_spectral_openapi_emits_first_class_api_domain_and_fixes_deterministically(tmp_path: Path) -> None:
    (tmp_path / "openapi.json").write_text(
        json.dumps(
            {
                "openapi": "3.0.3",
                "info": {"title": "Payments API", "version": "1.0.0"},
                "servers": [{"url": "http://payments.example.com/v1"}],
                "paths": {},
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    spec_rep = tmp_path / "spectral.json"
    spec_rep.write_text(
        json.dumps(
            [
                {
                    "code": "oas3-server-not-https",
                    "message": "Server URL must use HTTPS",
                    "path": ["servers", "0", "url"],
                    "severity": 0,
                    "source": "openapi.json",
                    "range": {"start": {"line": 3}, "end": {"line": 3}},
                }
            ]
        ),
        encoding="utf-8",
    )
    assert detect_report_format(spec_rep) == "spectral"
    findings = SpectralScanner().ingest(spec_rep, repo_url="org/payments-api")
    assert len(findings) == 1
    assert findings[0].domain == Domain.API

    units = group_findings(findings, min_severity=Severity.LOW)
    assert len(units) == 1
    assert units[0].domain == Domain.API
    assert units[0].recommended_strategy == FixStrategy.IAC_FIX

    patch = IaCHardeningFixer().propose_fix(units[0], tmp_path)
    assert patch is not None
    assert "https://payments.example.com/v1" in patch.edits[0].new_content


def test_auto_sniffer_ingests_prowler_spectral_gitleaks_and_ui_renders_all_domains(tmp_path: Path) -> None:
    scans = tmp_path / "scans"
    scans.mkdir()
    (scans / "prowler.json").write_text(
        json.dumps([{"CheckID": "s3_public", "Status": "FAIL", "Severity": "HIGH", "ServiceName": "s3", "StatusExtended": "Public bucket"}]),
        encoding="utf-8",
    )
    (scans / "spectral.json").write_text(
        json.dumps([{"code": "oas3-global-security", "message": "Missing security", "path": [], "severity": 0, "source": "openapi.yaml", "range": {"start": {"line": 0}}}]),
        encoding="utf-8",
    )
    (scans / "gitleaks.json").write_text(
        json.dumps([{"RuleID": "aws-access-token", "File": "cfg.py", "StartLine": 1, "Match": "k=AKIA1234567890ABCDEF", "Secret": "AKIA1234567890ABCDEF"}]),
        encoding="utf-8",
    )
    findings, counts = ingest_reports_directory(scans, repo_url="org/all")
    assert counts == {"prowler": 1, "spectral": 1, "gitleaks": 1}
    assert {f.domain for f in findings} == {Domain.CLOUD, Domain.API, Domain.SECRETS}

    app = create_app(db_path=tmp_path / "ui.db")

    async def _check_ui() -> str:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            return (await client.get("/ui")).text

    html_out = asyncio.run(_check_ui())
    for label in ("Cloud Posture", "API Security", "CI/CD Supply Chain", "Secrets"):
        assert label in html_out
