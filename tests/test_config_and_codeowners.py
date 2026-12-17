"""Tests for Policy-as-Code (openremedy.yaml), Semver upgrade rules, and CODEOWNERS routing."""

from pathlib import Path

from openremedy.core.codeowners import CodeOwnersMatcher
from openremedy.core.config import OpenRemedyConfig, SemverAction, SemverPolicy, classify_semver_bump, load_config
from openremedy.core.models import Domain, Finding, FixUnit, PatchProposal, Severity, VerificationResult
from openremedy.core.orchestrator import OrchestratorConfig, RemediationOrchestrator
from openremedy.plugins.fixers.deterministic import DeterministicBumpFixer
from openremedy.plugins.sandboxes.local import LocalSandbox


def test_semver_bump_classification() -> None:
    assert classify_semver_bump("1.2.3", "1.2.4") == "patch"
    assert classify_semver_bump("^4.18.2", "4.19.2") == "minor"
    assert classify_semver_bump("v1.26.15", "2.0.0") == "major"
    assert classify_semver_bump("unknown", "1.0.0") == "unknown"


def test_codeowners_last_match_wins_and_resolves_reviewers(tmp_path: Path) -> None:
    gh_dir = tmp_path / ".github"
    gh_dir.mkdir()
    (gh_dir / "CODEOWNERS").write_text(
        "# Global default\n"
        "* @org/platform\n"
        "*.py @org/python-sec\n"
        "services/payments/ @org/payments-team @alice\n",
        encoding="utf-8",
    )

    matcher = CodeOwnersMatcher.from_repo(tmp_path)
    assert matcher.match_file("README.md") == ["@org/platform"]
    assert matcher.match_file("app.py") == ["@org/python-sec"]
    assert matcher.match_file("services/payments/api.py") == ["@org/payments-team", "@alice"]
    assert matcher.resolve_reviewers(["app.py", "services/payments/api.py"]) == [
        "@org/python-sec",
        "@org/payments-team",
        "@alice",
    ]


def test_openremedy_yaml_policy_enforces_blocked_paths_and_major_draft_pr(tmp_path: Path) -> None:
    (tmp_path / "openremedy.yaml").write_text(
        "min_severity: high\n"
        "max_prs_per_run: 5\n"
        "blocked_paths:\n"
        "  - 'infra/prod/**'\n"
        "semver:\n"
        "  patch: open_pr\n"
        "  minor: open_pr\n"
        "  major: draft_pr\n",
        encoding="utf-8",
    )
    cfg = load_config(workspace_dir=tmp_path)
    assert cfg.min_severity == Severity.HIGH
    assert cfg.is_path_blocked("infra/prod/main.tf") is True
    assert cfg.is_path_blocked("infra/dev/main.tf") is False

    # Verify orchestrator forces draft=True on major bump and assigns CODEOWNERS
    (tmp_path / "requirements.txt").write_text("urllib3==1.26.15\n", encoding="utf-8")
    (tmp_path / ".remediate.yaml").write_text(
        'name: python\nbuild_cmd: "python -c \\"assert True\\""\ntest_cmd: "python -c \\"assert True\\""\n',
        encoding="utf-8",
    )
    (tmp_path / "CODEOWNERS").write_text("requirements.txt @org/appsec\n", encoding="utf-8")

    captured: dict = {}

    class _SpySCM:
        name = "spy_scm"

        def create_or_update_pr(
            self,
            workspace_dir: Path,
            fix_unit: FixUnit,
            patch: PatchProposal,
            verification: VerificationResult,
            draft: bool = False,
        ) -> str:
            captured["draft"] = draft
            captured["reviewers"] = list(fix_unit.reviewers)
            return "https://github.com/example/repo/pull/99"

    finding = Finding(
        scanner="trivy",
        domain=Domain.PACKAGE,
        severity=Severity.HIGH,
        cve_id="CVE-2024-9000",
        package_name="urllib3",
        installed_version="1.26.15",
        fixed_version="2.0.7",
        manifest_path="requirements.txt",
        title="Major bump CVE",
    )

    orch = RemediationOrchestrator(
        fixers={"deterministic_bump": DeterministicBumpFixer()},
        sandbox=LocalSandbox(),
        scm=_SpySCM(),
        policy_config=OpenRemedyConfig(semver=SemverPolicy(major=SemverAction.DRAFT_PR)),
        config=OrchestratorConfig(dry_run=False),
    )
    outcomes = orch.run([finding], workspace_dir=tmp_path)
    assert outcomes[0].status == "pr_opened"
    assert captured["draft"] is True
    assert captured["reviewers"] == ["@org/appsec"]
