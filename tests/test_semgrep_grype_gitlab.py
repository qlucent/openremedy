"""Tests for Semgrep JSON, Anchore Grype JSON, and GitLab SCM plugins."""

import json
from pathlib import Path

import httpx

from openremedy.core.models import (
    Domain,
    Finding,
    FixStrategy,
    FixUnit,
    PatchProposal,
    Severity,
    VerificationResult,
)
from openremedy.plugins.scanners.grype import GrypeScanner
from openremedy.plugins.scanners.semgrep import SemgrepScanner
from openremedy.plugins.scm.gitlab import GitLabSCM


def test_semgrep_scanner_parses_json_cwes_and_autofix(tmp_path: Path) -> None:
    report = tmp_path / "semgrep.json"
    report.write_text(
        json.dumps({
            "results": [
                {
                    "check_id": "python.lang.security.audit.subprocess-shell-true",
                    "path": "runner.py",
                    "start": {"line": 14},
                    "end": {"line": 14},
                    "extra": {
                        "severity": "ERROR",
                        "message": "Found subprocess call with shell=True.",
                        "lines": "subprocess.run(cmd, shell=True)",
                        "fix": "subprocess.run(cmd, shell=False)",
                        "metadata": {
                            "impact": "HIGH",
                            "cwe": ["CWE-78: Improper Neutralization of Special Elements"],
                        },
                    },
                }
            ]
        }),
        encoding="utf-8",
    )

    findings = SemgrepScanner().ingest(report, repo_url="example/app")
    assert len(findings) == 1
    f = findings[0]
    assert f.scanner == "semgrep"
    assert f.domain == Domain.CODE
    assert f.severity == Severity.HIGH
    assert f.cwe_ids == ["CWE-78"]
    assert f.location is not None and f.location.file_path == "runner.py"
    assert f.raw_metadata["autofix_hint"] == "subprocess.run(cmd, shell=False)"


def test_grype_scanner_parses_packages_and_container_images(tmp_path: Path) -> None:
    report = tmp_path / "grype.json"
    report.write_text(
        json.dumps({
            "source": {"type": "image", "target": {"userInput": "ghcr.io/example/api:1.2.0"}},
            "matches": [
                {
                    "vulnerability": {
                        "id": "CVE-2024-5535",
                        "severity": "Critical",
                        "description": "OpenSSL buffer overread",
                        "fix": {"versions": ["3.0.13-1"]},
                        "epss": [{"epss": 0.85}],
                        "knownExploited": [{"cve": "CVE-2024-5535"}],
                    },
                    "artifact": {
                        "name": "openssl",
                        "version": "3.0.11-1",
                        "type": "deb",
                        "locations": [{"path": "/var/lib/dpkg/status"}],
                    },
                }
            ],
        }),
        encoding="utf-8",
    )

    findings = GrypeScanner().ingest(report, repo_url="example/api")
    assert len(findings) == 1
    f = findings[0]
    assert f.scanner == "grype"
    assert f.domain == Domain.CONTAINER
    assert f.severity == Severity.CRITICAL
    assert f.fixed_version == "3.0.13-1"
    assert f.image_ref == "ghcr.io/example/api:1.2.0"
    assert f.is_kev is True
    assert f.epss_score == 0.85


def test_gitlab_scm_creates_mr_and_fetches_feedback(tmp_path: Path) -> None:
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            captured["url"] = str(request.url)
            captured["body"] = json.loads(request.content.decode("utf-8"))
            return httpx.Response(201, json={"web_url": "https://gitlab.example.com/sec/api/-/merge_requests/42"})
        if request.url.path.endswith("/notes"):
            return httpx.Response(
                200,
                json=[
                    {"body": "Looks good, thanks!", "system": False},
                    {"body": "merged", "system": True},
                ],
            )
        return httpx.Response(200, json={"state": "merged"})

    scm = GitLabSCM(
        project_path="sec/api",
        token="glpat-test",
        gitlab_url="https://gitlab.example.com",
        transport=httpx.MockTransport(handler),
    )
    unit = FixUnit(
        id="FIX-GL-1",
        repo_url="sec/api",
        domain=Domain.PACKAGE,
        findings=[
            Finding(
                scanner="grype",
                domain=Domain.PACKAGE,
                severity=Severity.HIGH,
                cve_id="CVE-2024-0001",
                title="Upgrade pkg",
            )
        ],
        recommended_strategy=FixStrategy.DETERMINISTIC_BUMP,
        priority_score=65.0,
    )
    patch = PatchProposal(fix_unit_id="FIX-GL-1", fixer_name="deterministic_bump", summary="Upgrade pkg", diff="+pkg")
    verification = VerificationResult(passed=True, policy_passed=True, build_passed=True, tests_passed=True)

    mr_url = scm.create_or_update_pr(tmp_path, unit, patch, verification, draft=True, push_git=False)
    assert mr_url == "https://gitlab.example.com/sec/api/-/merge_requests/42"
    assert "/projects/sec%2Fapi/merge_requests" in captured["url"]
    assert captured["body"]["title"].startswith("Draft: [OpenRemedy]")

    fb = scm.fetch_mr_feedback(42)
    assert fb["merged"] is True
    assert fb["review_comments"] == ["Looks good, thanks!"]
