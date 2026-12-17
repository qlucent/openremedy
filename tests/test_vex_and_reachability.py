"""Tests for OpenVEX, CycloneDX VEX suppression, reachability prioritization, and CLI --vex."""

import json
import shutil
from pathlib import Path

from typer.testing import CliRunner

from openremedy.cli.main import app
from openremedy.core.grouper import compute_priority, group_findings
from openremedy.core.models import Domain, Finding, Severity
from openremedy.core.orchestrator import OrchestratorConfig, RemediationOrchestrator
from openremedy.core.vex import VexStatus, apply_vex_filter, load_vex_statements
from openremedy.plugins.fixers.deterministic import DeterministicBumpFixer
from openremedy.plugins.sandboxes.local import LocalSandbox
from openremedy.plugins.scanners.trivy import TrivyScanner
from openremedy.plugins.scm.local_git import LocalGitSCM

BENCHMARKS = Path(__file__).resolve().parents[1] / "benchmarks"


def test_openvex_suppresses_matching_product_and_keeps_others() -> None:
    bench = BENCHMARKS / "python-pkg-cve"
    findings = TrivyScanner().ingest(bench / "trivy.json", repo_url="example/pkg")
    statements = load_vex_statements(bench / "vex.openvex.json")

    assert len(statements) == 1
    assert statements[0].vuln_id == "CVE-2024-35195"
    assert statements[0].status == VexStatus.NOT_AFFECTED

    result = apply_vex_filter(findings, statements)
    assert len(result.suppressed) == 1
    assert result.suppressed[0].finding.cve_id == "CVE-2024-35195"
    assert "vulnerable_code_not_in_execute_path" in result.suppressed[0].reason_summary
    assert len(result.active_findings) == 1
    assert result.active_findings[0].cve_id == "CVE-2023-45803"


def test_cyclonedx_vex_handles_false_positive_resolved_and_exploitable(tmp_path: Path) -> None:
    cdx_path = tmp_path / "vex.cdx.json"
    cdx_path.write_text(
        json.dumps({
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "vulnerabilities": [
                {
                    "id": "CVE-2024-1111",
                    "analysis": {
                        "state": "false_positive",
                        "justification": "code_not_reachable",
                        "detail": "Dead code path.",
                    },
                    "affects": [{"ref": "pkg:npm/express@4.18.2"}],
                },
                {
                    "id": "CVE-2024-2222",
                    "analysis": {"state": "exploitable"},
                    "affects": [{"ref": "pkg:npm/axios@1.5.1"}],
                },
                {
                    "id": "CVE-2024-3333",
                    "analysis": {"state": "resolved"},
                },
            ],
        }),
        encoding="utf-8",
    )

    statements = load_vex_statements(cdx_path)
    assert len(statements) == 3

    findings = [
        Finding(scanner="trivy", domain=Domain.PACKAGE, severity=Severity.HIGH, cve_id="CVE-2024-1111", package_name="express", fixed_version="4.19.2", title="A"),
        Finding(scanner="trivy", domain=Domain.PACKAGE, severity=Severity.HIGH, cve_id="CVE-2024-2222", package_name="axios", fixed_version="1.6.0", title="B"),
        Finding(scanner="trivy", domain=Domain.PACKAGE, severity=Severity.MEDIUM, cve_id="CVE-2024-3333", package_name="lodash", fixed_version="4.17.21", title="C"),
    ]
    res = apply_vex_filter(findings, statements)
    assert [f.cve_id for f in res.active_findings] == ["CVE-2024-2222"]
    assert {s.finding.cve_id for s in res.suppressed} == {"CVE-2024-1111", "CVE-2024-3333"}


def test_reachability_adjusts_priority_and_skip_unreachable_filters() -> None:
    reachable = Finding(
        scanner="trivy",
        domain=Domain.PACKAGE,
        severity=Severity.HIGH,
        cve_id="CVE-2024-0001",
        package_name="pkg-a",
        fixed_version="2.0.0",
        reachable=True,
        title="Reachable",
    )
    unknown = Finding(
        scanner="trivy",
        domain=Domain.PACKAGE,
        severity=Severity.HIGH,
        cve_id="CVE-2024-0002",
        package_name="pkg-b",
        fixed_version="2.0.0",
        reachable=None,
        title="Unknown",
    )
    unreachable = Finding(
        scanner="trivy",
        domain=Domain.PACKAGE,
        severity=Severity.HIGH,
        cve_id="CVE-2024-0003",
        package_name="pkg-c",
        fixed_version="2.0.0",
        reachable=False,
        title="Unreachable",
    )

    assert compute_priority([reachable]) > compute_priority([unknown]) > compute_priority([unreachable])

    units_all = group_findings([unreachable, unknown, reachable], skip_unreachable=False)
    assert [u.findings[0].package_name for u in units_all] == ["pkg-a", "pkg-b", "pkg-c"]

    units_filtered = group_findings([unreachable, unknown, reachable], skip_unreachable=True)
    assert [u.findings[0].package_name for u in units_filtered] == ["pkg-a", "pkg-b"]


def test_orchestrator_emits_vex_suppressed_audit_outcome_and_cli_plan(tmp_path: Path) -> None:
    repo = tmp_path / "pkg-repo"
    shutil.copytree(BENCHMARKS / "python-pkg-cve", repo)
    findings = TrivyScanner().ingest(repo / "trivy.json", repo_url="example/pkg")
    vex = load_vex_statements(repo / "vex.openvex.json")

    orch = RemediationOrchestrator(
        fixers={"deterministic_bump": DeterministicBumpFixer()},
        sandbox=LocalSandbox(),
        scm=LocalGitSCM(output_dir=tmp_path / "patches"),
        vex_statements=vex,
        config=OrchestratorConfig(dry_run=True),
    )
    outcomes = orch.run(findings, workspace_dir=repo)
    statuses = {o.status for o in outcomes}
    assert statuses == {"suppressed_vex", "dry_run_verified"}

    runner = CliRunner()
    res = runner.invoke(
        app,
        [
            "plan",
            "--trivy",
            str(repo / "trivy.json"),
            "--vex",
            str(repo / "vex.openvex.json"),
        ],
    )
    assert res.exit_code == 0
    assert "1 VEX-suppressed" in res.stdout
    assert "1 FixUnits" in res.stdout
