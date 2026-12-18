"""Tests for Track A: Gradle Version Catalogs/ext properties, NuGet CPM, OSV-Scanner, and Gitleaks."""

from __future__ import annotations

import json
from pathlib import Path

from openremedy.core.grouper import group_findings
from openremedy.core.models import Domain, Finding, Severity
from openremedy.plugins.fixers.deterministic import DeterministicBumpFixer
from openremedy.plugins.scanners.gitleaks import GitleaksScanner
from openremedy.plugins.scanners.osv import OsvScanner


def test_gradle_ext_property_and_version_catalog_bumps(tmp_path: Path) -> None:
    # 1. Gradle build.gradle with interpolated ext variable (like Online Boutique adservice)
    (tmp_path / "build.gradle").write_text(
        'ext {\n  grpcVersion = "1.58.0"\n}\n'
        'dependencies {\n  implementation "io.grpc:grpc-netty-shaded:${grpcVersion}"\n}\n',
        encoding="utf-8",
    )
    f_ext = Finding(
        scanner="osv", domain=Domain.PACKAGE, severity=Severity.HIGH, cve_id="CVE-2023-44487",
        title="HTTP/2 Rapid Reset", package_name="io.grpc:grpc-netty-shaded",
        installed_version="1.58.0", fixed_version="1.59.1", manifest_path="build.gradle",
    )
    unit_ext = group_findings([f_ext], min_severity=Severity.LOW)[0]
    patch_ext = DeterministicBumpFixer(sync_lockfiles=False).propose_fix(unit_ext, tmp_path)
    assert patch_ext is not None
    assert 'grpcVersion = "1.59.1"' in patch_ext.edits[0].new_content

    # 2. Gradle Version Catalog (gradle/libs.versions.toml) using version.ref
    (tmp_path / "gradle").mkdir()
    (tmp_path / "gradle" / "libs.versions.toml").write_text(
        '[versions]\njackson = "2.15.0"\n\n'
        '[libraries]\njackson-databind = { module = "com.fasterxml.jackson.core:jackson-databind", version.ref = "jackson" }\n',
        encoding="utf-8",
    )
    f_toml = Finding(
        scanner="trivy", domain=Domain.PACKAGE, severity=Severity.HIGH, cve_id="CVE-2024-9999",
        title="Jackson vuln", package_name="com.fasterxml.jackson.core:jackson-databind",
        installed_version="2.15.0", fixed_version="2.17.2", manifest_path="gradle/libs.versions.toml",
    )
    unit_toml = group_findings([f_toml], min_severity=Severity.LOW)[0]
    patch_toml = DeterministicBumpFixer(sync_lockfiles=False).propose_fix(unit_toml, tmp_path)
    assert patch_toml is not None
    assert 'jackson = "2.17.2"' in patch_toml.edits[0].new_content


def test_nuget_central_package_management_bump(tmp_path: Path) -> None:
    (tmp_path / "Directory.Packages.props").write_text(
        '<Project>\n  <ItemGroup>\n    <PackageVersion Include="Newtonsoft.Json" Version="12.0.3" />\n  </ItemGroup>\n</Project>\n',
        encoding="utf-8",
    )
    f = Finding(
        scanner="osv", domain=Domain.PACKAGE, severity=Severity.HIGH, cve_id="CVE-2024-21907",
        title="Newtonsoft.Json DoS", package_name="Newtonsoft.Json",
        installed_version="12.0.3", fixed_version="13.0.3", manifest_path="Directory.Packages.props",
    )
    unit = group_findings([f], min_severity=Severity.LOW)[0]
    patch = DeterministicBumpFixer(sync_lockfiles=False).propose_fix(unit, tmp_path)
    assert patch is not None
    assert 'Include="Newtonsoft.Json" Version="13.0.3"' in patch.edits[0].new_content


def test_osv_scanner_ingests_json_and_extracts_fixed_version(tmp_path: Path) -> None:
    report = tmp_path / "osv.json"
    report.write_text(
        json.dumps(
            {
                "results": [
                    {
                        "source": {"path": "./services/api/requirements.txt", "type": "lockfile"},
                        "packages": [
                            {
                                "package": {"name": "urllib3", "version": "1.26.5", "ecosystem": "PyPI"},
                                "vulnerabilities": [
                                    {
                                        "id": "GHSA-g4mx-q9vg-27p4",
                                        "aliases": ["CVE-2023-45803"],
                                        "summary": "urllib3 Cookie leakage on redirect",
                                        "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-200"]},
                                        "affected": [
                                            {
                                                "package": {"name": "urllib3"},
                                                "ranges": [
                                                    {
                                                        "type": "ECOSYSTEM",
                                                        "events": [{"introduced": "0"}, {"fixed": "1.26.18"}],
                                                    }
                                                ],
                                            }
                                        ],
                                    }
                                ],
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    findings = OsvScanner().ingest(report, repo_url="org/api")
    assert len(findings) == 1
    f = findings[0]
    assert f.scanner == "osv"
    assert f.cve_id == "CVE-2023-45803"
    assert f.fixed_version == "1.26.18"
    assert f.severity == Severity.HIGH
    assert f.manifest_path == "services/api/requirements.txt"


def test_gitleaks_scanner_strictly_redacts_raw_secrets(tmp_path: Path) -> None:
    fake_secret = "AKIAIOSFODNN7EXAMPLE9999"
    report = tmp_path / "gitleaks.json"
    report.write_text(
        json.dumps(
            [
                {
                    "RuleID": "aws-access-token",
                    "Description": "AWS Access Key ID",
                    "File": "config/settings.py",
                    "StartLine": 14,
                    "EndLine": 14,
                    "Match": f'AWS_KEY = "{fake_secret}"',
                    "Secret": fake_secret,
                    "Fingerprint": "config/settings.py:aws-access-token:14",
                }
            ]
        ),
        encoding="utf-8",
    )
    findings = GitleaksScanner().ingest(report, repo_url="org/app")
    assert len(findings) == 1
    f = findings[0]
    assert f.severity == Severity.CRITICAL
    assert f.cwe_ids == ["CWE-798"]
    serialized = f.model_dump_json()
    assert fake_secret not in serialized
    assert "[REDACTED]" in (f.location.snippet or "")
