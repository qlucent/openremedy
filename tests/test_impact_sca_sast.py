"""Unit tests for SCA and Code/SAST Blast Radius & Dependency Impact Analysis."""

from pathlib import Path

from openremedy.core.impact import ImpactAnalyzer, render_impact_markdown
from openremedy.core.models import (
    CodeLocation,
    Domain,
    FileEdit,
    Finding,
    FixStrategy,
    FixUnit,
    ImpactRisk,
    PatchProposal,
    Severity,
    VerificationResult,
)


def test_sca_impact_detects_peer_conflict_call_sites_downstream_and_siblings(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("urllib3==1.26.5\nrequests==2.28.0\n", encoding="utf-8")
    (tmp_path / "services" / "billing").mkdir(parents=True)
    (tmp_path / "services" / "billing" / "requirements.txt").write_text("urllib3==1.26.5\n", encoding="utf-8")
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "http_client.py").write_text("import urllib3\n\ndef fetch():\n    return urllib3.PoolManager()\n", encoding="utf-8")
    (tmp_path / "app" / "worker.py").write_text("from app.http_client import fetch\n\ndef run():\n    return fetch()\n", encoding="utf-8")

    unit = FixUnit(
        id="FIX-URLLIB3",
        repo_url="acme/demo",
        domain=Domain.PACKAGE,
        findings=[
            Finding(
                scanner="trivy",
                domain=Domain.PACKAGE,
                severity=Severity.HIGH,
                cve_id="CVE-2023-43804",
                title="urllib3 vulnerability",
                package_name="urllib3",
                installed_version="1.26.5",
                fixed_version="2.8.0",
                manifest_path="requirements.txt",
            )
        ],
        recommended_strategy=FixStrategy.DETERMINISTIC_BUMP,
        target_files=["requirements.txt"],
    )
    patch = PatchProposal(
        fix_unit_id="FIX-URLLIB3",
        fixer_name="deterministic_bump",
        summary="Upgrade urllib3 to 2.8.0",
        diff="--- a/requirements.txt\n+++ b/requirements.txt\n-urllib3==1.26.5\n+urllib3==2.8.0\n",
        edits=[
            FileEdit(
                file_path="requirements.txt",
                original_content="urllib3==1.26.5\nrequests==2.28.0\n",
                new_content="urllib3==2.8.0\nrequests==2.28.0\n",
            )
        ],
    )
    ver = VerificationResult(passed=True, policy_passed=True, build_passed=True, tests_passed=True, rescan_cleared=True)

    report = ImpactAnalyzer().analyze(tmp_path, unit, patch, ver)
    assert report.risk_level == ImpactRisk.CRITICAL
    assert report.dependency_type == "direct"
    assert report.semver_bump == "major"
    assert any("requests==2.28.0" in c for c in report.peer_conflicts)
    assert any("app/http_client.py:1" in s for s in report.code_call_sites)
    assert any("app/worker.py:1" in d for d in report.downstream_modules)
    assert "services/billing/requirements.txt" in report.sibling_manifests
    assert report.review_checklist

    md = render_impact_markdown(report, draft=True)
    assert "CRITICAL" in md
    assert "Opened as Draft PR" in md
    assert "Pre-Merge Review Checklist" in md


def test_sca_impact_detects_npm_lockfile_parent_dependency_conflict(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"dependencies": {"react": "^17.0.2", "react-dom": "^17.0.2"}}', encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(
        '{"packages": {"": {"dependencies": {"react": "^17.0.2"}}, "node_modules/my-ui": {"peerDependencies": {"react": "^17.0.0"}}}}',
        encoding="utf-8",
    )
    unit = FixUnit(
        id="FIX-REACT",
        repo_url="acme/web",
        domain=Domain.PACKAGE,
        findings=[
            Finding(
                scanner="trivy",
                domain=Domain.PACKAGE,
                severity=Severity.HIGH,
                cve_id="CVE-2025-0001",
                title="react vuln",
                package_name="react",
                installed_version="17.0.2",
                fixed_version="18.3.1",
                manifest_path="package.json",
            )
        ],
        recommended_strategy=FixStrategy.DETERMINISTIC_BUMP,
        target_files=["package.json"],
    )
    report = ImpactAnalyzer().analyze(tmp_path, unit)
    assert report.risk_level == ImpactRisk.CRITICAL
    assert any("my-ui" in p for p in report.parent_dependencies)
    assert any("my-ui" in c or "react-dom" in c for c in report.peer_conflicts)


def test_code_impact_detects_modified_symbol_signature_change_callers_and_missing_tests(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir()
    orig = "def load_cfg(raw):\n    return eval(raw)\n"
    new = "def load_cfg(raw, safe=True):\n    return str(raw)\n"
    (tmp_path / "app" / "loader.py").write_text(orig, encoding="utf-8")
    (tmp_path / "app" / "api.py").write_text("from app.loader import load_cfg\n\ndef handle(x):\n    return load_cfg(x)\n", encoding="utf-8")

    unit = FixUnit(
        id="FIX-CODE",
        repo_url="acme/demo",
        domain=Domain.CODE,
        findings=[
            Finding(
                scanner="semgrep",
                domain=Domain.CODE,
                severity=Severity.HIGH,
                rule_id="python.eval",
                title="avoid eval",
                location=CodeLocation(file_path="app/loader.py", start_line=2),
            )
        ],
        recommended_strategy=FixStrategy.LLM_AGENT,
        target_files=["app/loader.py"],
    )
    patch = PatchProposal(
        fix_unit_id="FIX-CODE",
        fixer_name="llm_agent",
        summary="Replace eval",
        diff="--- a/app/loader.py\n+++ b/app/loader.py\n-def load_cfg(raw):\n+def load_cfg(raw, safe=True):\n",
        edits=[FileEdit(file_path="app/loader.py", original_content=orig, new_content=new)],
    )
    report = ImpactAnalyzer().analyze(tmp_path, unit, patch)
    assert report.risk_level == ImpactRisk.CRITICAL
    assert "load_cfg" in report.modified_symbols
    assert any("app/api.py:4" in c for c in report.code_call_sites)
    assert any("signature changed" in w.lower() for w in report.runtime_warnings)
    assert any("no direct unit test reference" in w.lower() for w in report.runtime_warnings)
