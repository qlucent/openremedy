"""Tests for SARIF and Trivy scanner ingestion + FixUnit grouping."""

from pathlib import Path

from openremedy.core.grouper import group_findings
from openremedy.core.models import Domain, Finding, FixStrategy, Severity
from openremedy.plugins.scanners.sarif import SarifScanner
from openremedy.plugins.scanners.trivy import TrivyScanner

BENCHMARKS = Path(__file__).resolve().parents[1] / "benchmarks"


def test_sarif_scanner_extracts_codeql_dataflow_and_cwe() -> None:
    sarif_path = BENCHMARKS / "python-sast-sqli" / "codeql.sarif"
    findings = SarifScanner().ingest(sarif_path, repo_url="https://ghe.example.com/org/app")

    assert len(findings) == 1
    f = findings[0]
    assert f.scanner == "codeql"
    assert f.domain == Domain.CODE
    assert f.severity == Severity.CRITICAL
    assert f.rule_id == "py/sql-injection"
    assert "CWE-089" in f.cwe_ids
    assert f.location is not None
    assert f.location.file_path == "app.py"
    assert f.location.start_line == 9
    assert len(f.location.dataflow_steps) == 2


def test_trivy_scanner_ingests_filesystem_packages() -> None:
    trivy_path = BENCHMARKS / "python-pkg-cve" / "trivy.json"
    findings = TrivyScanner().ingest(trivy_path, repo_url="https://ghe.example.com/org/pkg")

    assert len(findings) == 2
    by_pkg = {f.package_name: f for f in findings}
    assert by_pkg["requests"].fixed_version == "2.32.0"
    assert by_pkg["urllib3"].severity == Severity.HIGH
    assert by_pkg["urllib3"].manifest_path == "requirements.txt"


def test_grouper_deduplicates_merges_enrichment_and_prioritizes() -> None:
    trivy_f = Finding(
        scanner="trivy",
        domain=Domain.PACKAGE,
        severity=Severity.HIGH,
        cve_id="CVE-2024-0001",
        title="Vuln A",
        repo_url="org/repo",
        package_name="urllib3",
        installed_version="1.26.15",
        fixed_version="1.26.18",
        manifest_path="requirements.txt",
    )
    wiz_enriched = trivy_f.model_copy(
        update={"scanner": "wiz", "is_kev": True, "runtime_exposed": True, "epss_score": 0.92}
    )
    unfixed = Finding(
        scanner="trivy",
        domain=Domain.PACKAGE,
        severity=Severity.CRITICAL,
        cve_id="CVE-2024-9999",
        title="No fix yet",
        repo_url="org/repo",
        package_name="legacy-lib",
        installed_version="0.1.0",
        fixed_version=None,
        manifest_path="requirements.txt",
    )

    units = group_findings([trivy_f, wiz_enriched, unfixed], skip_unfixed_packages=True)
    assert len(units) == 1
    assert units[0].recommended_strategy == FixStrategy.DETERMINISTIC_BUMP
    assert len(units[0].findings) == 1
    assert units[0].findings[0].is_kev is True
    assert units[0].findings[0].runtime_exposed is True
    assert units[0].priority_score > 80.0
