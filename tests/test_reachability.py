"""Tests for native OSS reachability analyzer (Python AST, JS/TS, Java, Go, and govulncheck JSON)."""

from pathlib import Path

from openremedy.core.grouper import group_findings
from openremedy.core.models import Domain, Finding, Severity
from openremedy.core.reachability import StaticReachabilityAnalyzer, parse_govulncheck_json


def test_python_ast_reachability_and_grouper_priority(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("import yaml\nimport requests\nprint(yaml.safe_load('a: 1'))\n", encoding="utf-8")

    findings = [
        Finding(
            scanner="trivy",
            domain=Domain.PACKAGE,
            severity=Severity.HIGH,
            cve_id="CVE-2024-0001",
            title="PyYAML vuln",
            package_name="PyYAML",
            installed_version="5.4",
            fixed_version="6.0.1",
            ecosystem="pip",
            manifest_path="requirements.txt",
        ),
        Finding(
            scanner="trivy",
            domain=Domain.PACKAGE,
            severity=Severity.HIGH,
            cve_id="CVE-2024-0002",
            title="Unused Jinja2 vuln",
            package_name="Jinja2",
            installed_version="3.0.0",
            fixed_version="3.1.4",
            ecosystem="pip",
            manifest_path="requirements.txt",
        ),
    ]

    summary = StaticReachabilityAnalyzer().analyze(findings, tmp_path)
    assert summary.reachable == 1
    assert summary.unreachable == 1

    by_pkg = {f.package_name: f for f in summary.findings}
    assert by_pkg["PyYAML"].reachable is True
    assert by_pkg["Jinja2"].reachable is False

    # Verify grouper deprioritizes unreachable and can skip it when --skip-unreachable is set
    units = group_findings(summary.findings, min_severity=Severity.HIGH)
    assert units[0].findings[0].package_name == "PyYAML"
    assert units[0].priority_score > units[1].priority_score

    filtered = group_findings(summary.findings, min_severity=Severity.HIGH, skip_unreachable=True)
    assert len(filtered) == 1
    assert filtered[0].findings[0].package_name == "PyYAML"


def test_js_java_and_govulncheck_reachability(tmp_path: Path) -> None:
    (tmp_path / "index.ts").write_text("import express from 'express';\nconsole.log(express);\n", encoding="utf-8")
    (tmp_path / "Main.java").write_text("import com.fasterxml.jackson.databind.ObjectMapper;\nclass Main {}\n", encoding="utf-8")

    govuln = tmp_path / "govulncheck.json"
    govuln.write_text(
        '{"osv": {"id": "GO-2024-1111", "aliases": ["CVE-2024-1111"]}}\n'
        '{"finding": {"osv": "GO-2024-1111", "trace": [{"module": "golang.org/x/net", "function": "Parse"}]}}\n'
        '{"osv": {"id": "GO-2024-2222", "aliases": ["CVE-2024-2222"]}}\n'
        '{"finding": {"osv": "GO-2024-2222", "trace": [{"module": "golang.org/x/text"}]}}\n',
        encoding="utf-8",
    )

    parsed = parse_govulncheck_json(govuln.read_text(encoding="utf-8"))
    assert parsed["CVE-2024-1111"] is True
    assert parsed["CVE-2024-2222"] is False

    findings = [
        Finding(scanner="trivy", domain=Domain.PACKAGE, severity=Severity.HIGH, cve_id="CVE-1", title="express", package_name="express", fixed_version="4.19.2", ecosystem="npm"),
        Finding(scanner="trivy", domain=Domain.PACKAGE, severity=Severity.HIGH, cve_id="CVE-2", title="lodash", package_name="lodash", fixed_version="4.17.21", ecosystem="npm"),
        Finding(scanner="trivy", domain=Domain.PACKAGE, severity=Severity.HIGH, cve_id="CVE-3", title="jackson", package_name="com.fasterxml.jackson.core:jackson-databind", fixed_version="2.17.1", ecosystem="maven"),
        Finding(scanner="trivy", domain=Domain.PACKAGE, severity=Severity.HIGH, cve_id="CVE-2024-1111", title="x/net", package_name="golang.org/x/net", fixed_version="0.25.0", ecosystem="gomod"),
        Finding(scanner="trivy", domain=Domain.PACKAGE, severity=Severity.HIGH, cve_id="CVE-2024-2222", title="x/text", package_name="golang.org/x/text", fixed_version="0.15.0", ecosystem="gomod"),
    ]

    summary = StaticReachabilityAnalyzer().analyze(findings, tmp_path, govulncheck_report=govuln)
    by_pkg = {f.package_name: f.reachable for f in summary.findings}
    assert by_pkg["express"] is True
    assert by_pkg["lodash"] is False
    assert by_pkg["com.fasterxml.jackson.core:jackson-databind"] is True
    assert by_pkg["golang.org/x/net"] is True
    assert by_pkg["golang.org/x/text"] is False


def test_conservative_unknown_when_no_source_files_present(tmp_path: Path) -> None:
    # Empty directory -> must leave reachable as None (never false-negative hide CVEs)
    f = Finding(
        scanner="trivy",
        domain=Domain.PACKAGE,
        severity=Severity.CRITICAL,
        cve_id="CVE-2024-9999",
        title="unknown",
        package_name="urllib3",
        fixed_version="2.2.2",
        ecosystem="pip",
    )
    summary = StaticReachabilityAnalyzer().analyze([f], tmp_path)
    assert summary.findings[0].reachable is None
    assert summary.unknown == 1
