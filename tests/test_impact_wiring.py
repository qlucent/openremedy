"""Integration tests for Blast Radius policy gating (CRITICAL/HIGH/MEDIUM auto-draft) and PR body rendering."""

from pathlib import Path

from typer.testing import CliRunner

from openremedy.cli.main import app
from openremedy.core.config import OpenRemedyConfig, load_config
from openremedy.core.models import (
    Domain,
    Finding,
    FixUnit,
    ImpactRisk,
    PatchProposal,
    Severity,
    VerificationResult,
)
from openremedy.core.orchestrator import OrchestratorConfig, RemediationOrchestrator
from openremedy.plugins.fixers.deterministic import DeterministicBumpFixer
from openremedy.plugins.sandboxes.local import LocalSandbox
from openremedy.plugins.scm.github import render_pr_body


class _CaptureSCM:
    name = "capture"

    def __init__(self) -> None:
        self.calls: list[dict] = []

    def create_or_update_pr(
        self,
        workspace_dir: Path,
        fix_unit: FixUnit,
        patch: PatchProposal,
        verification: VerificationResult,
        draft: bool = False,
    ) -> str:
        body = render_pr_body(fix_unit, patch, verification, draft=draft)
        self.calls.append({"fix_unit": fix_unit, "patch": patch, "draft": draft, "body": body})
        return f"https://github.com/acme/demo/pull/{len(self.calls)}"


def test_default_auto_draft_policy_drafts_critical_high_medium_and_allows_low() -> None:
    cfg = OpenRemedyConfig()
    assert cfg.auto_draft_min_risk == ImpactRisk.MEDIUM
    assert cfg.should_draft_for_impact(ImpactRisk.CRITICAL) is True
    assert cfg.should_draft_for_impact(ImpactRisk.HIGH) is True
    assert cfg.should_draft_for_impact(ImpactRisk.MEDIUM) is True
    assert cfg.should_draft_for_impact(ImpactRisk.LOW) is False

    cfg_none = OpenRemedyConfig(auto_draft_min_risk=None)
    assert cfg_none.should_draft_for_impact(ImpactRisk.CRITICAL) is False


def test_orchestrator_embeds_impact_report_and_drafts_critical_peer_conflict_pr(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("urllib3==1.26.5\nrequests==2.28.0\njinja2==3.1.2\n", encoding="utf-8")
    (tmp_path / "openremedy.yaml").write_text("min_severity: high\nauto_draft_min_risk: medium\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("import urllib3\n", encoding="utf-8")

    scm = _CaptureSCM()
    orch = RemediationOrchestrator(
        fixers={"deterministic_bump": DeterministicBumpFixer()},
        sandbox=LocalSandbox(run_commands=False),
        scm=scm,
        policy_config=load_config(workspace_dir=tmp_path),
        config=OrchestratorConfig(min_severity=Severity.HIGH, dry_run=False),
    )

    findings = [
        Finding(
            scanner="trivy",
            domain=Domain.PACKAGE,
            severity=Severity.HIGH,
            cve_id="CVE-2023-43804",
            title="urllib3 vuln",
            package_name="urllib3",
            installed_version="1.26.5",
            fixed_version="2.8.0",
            manifest_path="requirements.txt",
        ),
        Finding(
            scanner="trivy",
            domain=Domain.PACKAGE,
            severity=Severity.HIGH,
            cve_id="CVE-2024-22195",
            title="jinja2 patch vuln",
            package_name="jinja2",
            installed_version="3.1.2",
            fixed_version="3.1.3",
            manifest_path="requirements.txt",
        ),
    ]

    outcomes = orch.run(findings, workspace_dir=tmp_path)
    assert len(outcomes) == 2
    by_pkg = {o.fix_unit.findings[0].package_name: o for o in outcomes}

    # urllib3 1.26.5 -> 2.8.0 has peer conflict with untouched requests==2.28.0 -> CRITICAL -> Draft PR
    assert by_pkg["urllib3"].impact is not None
    assert by_pkg["urllib3"].impact.risk_level == ImpactRisk.CRITICAL
    assert by_pkg["urllib3"].draft is True

    # jinja2 3.1.2 -> 3.1.3 is a patch bump with no call-sites -> LOW -> Ready PR
    assert by_pkg["jinja2"].impact is not None
    assert by_pkg["jinja2"].impact.risk_level == ImpactRisk.LOW
    assert by_pkg["jinja2"].draft is False

    urllib_call = next(c for c in scm.calls if c["fix_unit"].findings[0].package_name == "urllib3")
    assert urllib_call["draft"] is True
    assert "### Blast Radius & Dependency Impact — `CRITICAL`" in urllib_call["body"]
    assert "requests==2.28.0" in urllib_call["body"]
    assert "Pre-Merge Review Checklist" in urllib_call["body"]


def test_cli_plan_shows_blast_risk_column() -> None:
    runner = CliRunner()
    bench = Path(__file__).resolve().parent.parent / "benchmarks" / "python-pkg-cve"
    res = runner.invoke(app, ["plan", "--repo", str(bench), "--trivy", str(bench / "trivy.json")])
    assert res.exit_code == 0
    assert "Risk" in res.stdout
    assert "LOW" in res.stdout or "MEDIUM" in res.stdout
