"""Tests for Pillar #6: Zero-Touch Org Discovery (`openremedy discover`) and Shadow / Audit-Only Mode (`--shadow-mode`)."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
from typer.testing import CliRunner

from openremedy.cli.main import app
from openremedy.core.campaigns import assign_waves, load_campaign_manifest
from openremedy.core.discovery import (
    build_fleet_campaign_from_repos,
    discover_github_org_repos,
    discover_gitlab_group_repos,
    render_shadow_readiness_markdown,
    summarize_shadow_outcomes,
    write_fleet_campaign_yaml,
)
from openremedy.core.models import Domain, Finding, Severity
from openremedy.core.orchestrator import OrchestratorConfig, RemediationOrchestrator
from openremedy.plugins.fixers.deterministic import DeterministicBumpFixer
from openremedy.plugins.sandboxes.local import LocalSandbox


class _ExplodingSCM:
    """SCM spy that fails the test immediately if Shadow Mode ever attempts to push or open a PR."""

    name = "exploding_scm"

    def create_or_update_pr(self, **kwargs):  # type: ignore[no-untyped-def]
        raise AssertionError("Shadow Mode MUST NEVER invoke SCM create_or_update_pr!")


def test_github_and_gitlab_org_discovery_builds_valid_canary_fleet_campaign(tmp_path: Path) -> None:
    def _gh_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/orgs/acme-sec/repos"
        return httpx.Response(
            200,
            json=[
                {
                    "full_name": "acme-sec/payments-prod",
                    "html_url": "https://github.com/acme-sec/payments-prod",
                    "default_branch": "main",
                    "language": "Python",
                    "topics": ["prod", "pci"],
                    "archived": False,
                    "fork": False,
                },
                {
                    "full_name": "acme-sec/payments-staging",
                    "html_url": "https://github.com/acme-sec/payments-staging",
                    "default_branch": "main",
                    "language": "Python",
                    "topics": ["staging"],
                    "archived": False,
                    "fork": False,
                },
                {
                    "full_name": "acme-sec/legacy-archived",
                    "html_url": "https://github.com/acme-sec/legacy-archived",
                    "language": "Python",
                    "archived": True,
                    "fork": False,
                },
                {
                    "full_name": "acme-sec/forked-lib",
                    "html_url": "https://github.com/acme-sec/forked-lib",
                    "language": "Python",
                    "archived": False,
                    "fork": True,
                },
            ],
        )

    gh_repos = discover_github_org_repos("acme-sec", token="gh-tok", transport=httpx.MockTransport(_gh_handler))
    assert [r.full_name for r in gh_repos] == ["acme-sec/payments-prod", "acme-sec/payments-staging"]
    assert gh_repos[1].suggested_tier == "canary"

    manifest_dict = build_fleet_campaign_from_repos("acme-sec", gh_repos, canary_count=1, wave_size=5)
    out_yaml = write_fleet_campaign_yaml(manifest_dict, tmp_path / "fleet-campaign.yaml")

    # Generated YAML must be 100% compatible with existing Fleet Campaign orchestrator
    spec = load_campaign_manifest(out_yaml)
    waves = assign_waves(spec)
    assert len(waves) == 2
    assert waves[0]["repo_url"] == "https://github.com/acme-sec/payments-staging"
    assert waves[0]["wave"] == 0
    assert waves[1]["repo_url"] == "https://github.com/acme-sec/payments-prod"
    assert waves[1]["wave"] == 1

    # Also test GitLab Group discovery
    def _gl_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v4/groups/acme-platform/projects"
        return httpx.Response(
            200,
            json=[
                {
                    "path_with_namespace": "acme-platform/demo-sandbox",
                    "web_url": "https://gitlab.corp.local/acme-platform/demo-sandbox",
                    "default_branch": "main",
                    "topics": ["sandbox"],
                    "archived": False,
                }
            ],
        )

    gl_repos = discover_gitlab_group_repos(
        "acme-platform",
        token="gl-tok",
        gitlab_url="https://gitlab.corp.local",
        transport=httpx.MockTransport(_gl_handler),
    )
    assert len(gl_repos) == 1
    assert gl_repos[0].suggested_tier == "canary"


def test_shadow_mode_verifies_in_sandbox_with_zero_prs_and_generates_executive_report(tmp_path: Path) -> None:
    repo = tmp_path / "demo-py"
    repo.mkdir()
    (repo / "requirements.txt").write_text("requests==2.28.0\n", encoding="utf-8")

    finding = Finding(
        scanner="trivy",
        domain=Domain.PACKAGE,
        severity=Severity.HIGH,
        cve_id="CVE-2023-32681",
        title="Proxy-Authorization header leak in requests",
        package_name="requests",
        installed_version="2.28.0",
        fixed_version="2.31.0",
        file_path="requirements.txt",
    )

    orch = RemediationOrchestrator(
        fixers={"deterministic_bump": DeterministicBumpFixer(sync_lockfiles=False)},
        sandbox=LocalSandbox(run_commands=False),
        scm=_ExplodingSCM(),  # type: ignore[arg-type]
        config=OrchestratorConfig(dry_run=False, shadow_mode=True, min_severity=Severity.MEDIUM),
    )
    outcomes = orch.run([finding], workspace_dir=repo)
    assert len(outcomes) == 1
    assert outcomes[0].status == "shadow_verified"
    assert outcomes[0].pr_url is None
    assert outcomes[0].patch is not None
    assert "requests==2.31.0" in outcomes[0].patch.diff
    # Workspace itself remains completely untouched!
    assert (repo / "requirements.txt").read_text(encoding="utf-8") == "requests==2.28.0\n"

    summary = summarize_shadow_outcomes(outcomes, "https://github.com/acme/demo-py")
    assert summary["remote_prs_opened"] == 0
    assert summary["shadow_verified"] == 1
    assert "CVE-2023-32681" in summary["unique_cves_cleared"]

    md = render_shadow_readiness_markdown(outcomes, "https://github.com/acme/demo-py")
    assert "0 PRs opened" in md
    assert "shadow_verified" in md

    # CLI end-to-end check with --shadow-mode + --shadow-report
    trivy_report = tmp_path / "trivy.json"
    trivy_report.write_text(
        json.dumps(
            {
                "SchemaVersion": 2,
                "Results": [
                    {
                        "Target": "requirements.txt",
                        "Class": "lang-pkgs",
                        "Type": "pip",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2023-32681",
                                "PkgName": "requests",
                                "InstalledVersion": "2.28.0",
                                "FixedVersion": "2.31.0",
                                "Severity": "HIGH",
                                "Title": "Requests header leak",
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    shadow_md = tmp_path / "shadow-readiness.md"
    runner = CliRunner()
    cli_res = runner.invoke(
        app,
        [
            "remediate",
            "--repo",
            str(repo),
            "--trivy",
            str(trivy_report),
            "--shadow-mode",
            "--shadow-report",
            str(shadow_md),
            "--no-sync-lockfiles",
        ],
    )
    assert cli_res.exit_code == 0, cli_res.output
    assert shadow_md.exists()
    assert "OpenRemedy Shadow Rollout Readiness Report" in shadow_md.read_text(encoding="utf-8")
