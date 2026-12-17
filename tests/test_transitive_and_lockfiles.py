"""Tests for transitive dependency overrides and lockfile sync profile hooks."""

import json
from pathlib import Path

from openremedy.core.models import Domain, Finding, FixStrategy, FixUnit, Severity
from openremedy.ecosystems.detector import detect_ecosystem
from openremedy.plugins.fixers.deterministic import DeterministicBumpFixer


def test_transitive_dependency_overrides_across_node_java_go_python(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"name": "app", "dependencies": {"express": "^4.19.2"}}\n', encoding="utf-8")
    (tmp_path / "pom.xml").write_text("<project><dependencies></dependencies></project>\n", encoding="utf-8")
    (tmp_path / "go.mod").write_text("module example.com/app\n\ngo 1.22\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("flask==3.0.3\n", encoding="utf-8")

    fixer = DeterministicBumpFixer()

    # 1. Node transitive -> adds `overrides`
    node_unit = FixUnit(
        id="FIX-TR-NODE",
        repo_url="example/app",
        domain=Domain.PACKAGE,
        findings=[
            Finding(
                scanner="trivy",
                domain=Domain.PACKAGE,
                severity=Severity.HIGH,
                package_name="path-to-regexp",
                installed_version="0.1.7",
                fixed_version="0.1.10",
                manifest_path="package.json",
                title="Transitive ReDoS",
            )
        ],
        recommended_strategy=FixStrategy.DETERMINISTIC_BUMP,
    )
    node_patch = fixer.propose_fix(node_unit, tmp_path)
    assert node_patch is not None
    assert json.loads(node_patch.edits[0].new_content)["overrides"]["path-to-regexp"] == "0.1.10"

    # 2. Java transitive -> adds `<dependencyManagement>`
    java_unit = FixUnit(
        id="FIX-TR-JAVA",
        repo_url="example/app",
        domain=Domain.PACKAGE,
        findings=[
            Finding(
                scanner="trivy",
                domain=Domain.PACKAGE,
                severity=Severity.CRITICAL,
                package_name="com.fasterxml.jackson.core:jackson-databind",
                installed_version="2.13.3",
                fixed_version="2.15.4",
                manifest_path="pom.xml",
                title="Transitive Jackson CVE",
            )
        ],
        recommended_strategy=FixStrategy.DETERMINISTIC_BUMP,
    )
    java_patch = fixer.propose_fix(java_unit, tmp_path)
    assert java_patch is not None
    assert "<dependencyManagement>" in java_patch.edits[0].new_content
    assert "<version>2.15.4</version>" in java_patch.edits[0].new_content

    # 3. Go transitive -> appends explicit `require`
    go_unit = FixUnit(
        id="FIX-TR-GO",
        repo_url="example/app",
        domain=Domain.PACKAGE,
        findings=[
            Finding(
                scanner="trivy",
                domain=Domain.PACKAGE,
                severity=Severity.HIGH,
                package_name="golang.org/x/crypto",
                installed_version="v0.14.0",
                fixed_version="0.17.0",
                manifest_path="go.mod",
                title="Transitive Go CVE",
            )
        ],
        recommended_strategy=FixStrategy.DETERMINISTIC_BUMP,
    )
    go_patch = fixer.propose_fix(go_unit, tmp_path)
    assert go_patch is not None
    assert "require golang.org/x/crypto v0.17.0" in go_patch.edits[0].new_content

    # 4. Python transitive -> appends minimum safe pin
    py_unit = FixUnit(
        id="FIX-TR-PY",
        repo_url="example/app",
        domain=Domain.PACKAGE,
        findings=[
            Finding(
                scanner="trivy",
                domain=Domain.PACKAGE,
                severity=Severity.HIGH,
                package_name="werkzeug",
                installed_version="3.0.1",
                fixed_version="3.0.3",
                manifest_path="requirements.txt",
                title="Transitive Werkzeug CVE",
            )
        ],
        recommended_strategy=FixStrategy.DETERMINISTIC_BUMP,
    )
    py_patch = fixer.propose_fix(py_unit, tmp_path)
    assert py_patch is not None
    assert "werkzeug>=3.0.3" in py_patch.edits[0].new_content


def test_ecosystem_profiles_expose_lockfile_sync_commands(tmp_path: Path) -> None:
    (tmp_path / "go.mod").write_text("module demo\n", encoding="utf-8")
    assert detect_ecosystem(tmp_path)["lockfile_sync_cmd"] == "go mod tidy"
