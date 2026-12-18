"""Tests for end-to-end CLI/worker wiring of Ownership, Jira/Slack notifications, VEX export, and CI self-heal."""

import json
from pathlib import Path

import httpx

from openremedy.core.config import load_config
from openremedy.core.models import Domain, Finding, FixStrategy, FixUnit, RemediationOutcome, Severity
from openremedy.core.orchestrator import OrchestratorConfig, RemediationOrchestrator
from openremedy.core.ownership import OwnershipResolver
from openremedy.plugins.fixers.deterministic import DeterministicBumpFixer
from openremedy.plugins.notifications import dispatch_notifications
from openremedy.plugins.sandboxes.local import LocalSandbox
from openremedy.plugins.scm.local_git import LocalGitSCM


def test_config_ownership_and_notifications_dispatch_end_to_end(tmp_path: Path) -> None:
    asset_map = tmp_path / "asset-map.yaml"
    asset_map.write_text(
        "assets:\n"
        "  - pattern: 'acme/payments*'\n"
        "    repo_url: 'acme/payments-api'\n"
        "    team: 'payments-sec'\n"
        "    reviewers: ['@acme/payments-sec']\n"
        "    jira_project: 'PAY'\n"
        "    slack_channel: '#payments-sec'\n",
        encoding="utf-8",
    )
    cfg_file = tmp_path / "openremedy.yaml"
    cfg_file.write_text(
        "min_severity: high\n"
        "ownership:\n"
        f"  asset_map: '{asset_map.as_posix()}'\n"
        "notifications:\n"
        "  jira_url: 'https://jira.example.com'\n"
        "  slack_channel: '#fallback'\n",
        encoding="utf-8",
    )
    cfg = load_config(cfg_file)
    assert cfg.ownership.asset_map == asset_map.as_posix()
    assert cfg.notifications.jira_url == "https://jira.example.com"

    # Prepare workspace and verify orchestrator injects ownership reviewers
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text("urllib3==1.26.5\n", encoding="utf-8")
    (repo / "test_ok.py").write_text("def test_ok(): assert True\n", encoding="utf-8")

    resolver = OwnershipResolver.from_files(asset_map_path=asset_map)
    orch = RemediationOrchestrator(
        fixers={"deterministic_bump": DeterministicBumpFixer()},
        sandbox=LocalSandbox(run_commands=False),
        scm=LocalGitSCM(output_dir=tmp_path / "patches"),
        ownership_resolver=resolver,
        config=OrchestratorConfig(min_severity=Severity.HIGH, dry_run=True),
    )
    findings = [
        Finding(
            scanner="trivy",
            domain=Domain.PACKAGE,
            severity=Severity.HIGH,
            cve_id="CVE-2024-37891",
            title="urllib3 vuln",
            repo_url="acme/payments-api",
            package_name="urllib3",
            installed_version="1.26.5",
            fixed_version="2.2.2",
            ecosystem="pip",
            manifest_path="requirements.txt",
        )
    ]
    outcomes = orch.run(findings, workspace_dir=repo)
    assert len(outcomes) == 1
    assert outcomes[0].status == "dry_run_verified"
    assert outcomes[0].fix_unit.reviewers == ["@acme/payments-sec"]

    # Dispatch Jira + Slack notifications using resolved AssetOwner defaults
    calls: list[tuple[str, dict]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((str(request.url), json.loads(request.content.decode("utf-8"))))
        if "jira.example.com" in str(request.url):
            return httpx.Response(201, json={"key": "PAY-101"})
        return httpx.Response(200, text="ok")

    owner = resolver.resolve(repo_url="acme/payments-api")
    res = dispatch_notifications(
        outcomes,
        repo_url="acme/payments-api",
        owner=owner,
        slack_webhook="https://hooks.slack.com/services/T0/B0/X",
        jira_url=cfg.notifications.jira_url,
        jira_token="tok",
        transport=httpx.MockTransport(handler),
    )
    assert res["jira_issues"] == ["PAY-101"]
    assert res["slack_sent"] is True
    assert any(body.get("channel") == "#payments-sec" for _, body in calls)
    assert any(body.get("fields", {}).get("project", {}).get("key") == "PAY" for _, body in calls)


def test_dispatch_notifications_noop_when_unconfigured() -> None:
    unit = FixUnit(
        id="FU-NOOP",
        repo_url="acme/app",
        domain=Domain.PACKAGE,
        findings=[],
        recommended_strategy=FixStrategy.DETERMINISTIC_BUMP,
    )
    res = dispatch_notifications([RemediationOutcome(fix_unit=unit, status="dry_run_verified")], repo_url="acme/app")
    assert res == {
        "jira_issues": [],
        "servicenow_tickets": [],
        "slack_sent": False,
        "teams_sent": False,
        "pagerduty_alerts": [],
    }


def test_sync_feedback_writes_openvex_for_rejected_prs(tmp_path: Path) -> None:
    from openremedy.core.models import TrajectoryRecord
    from openremedy.core.vex import load_vex_statements
    from openremedy.telemetry.feedback import sync_pr_feedback
    from openremedy.telemetry.trajectory import TrajectoryStore

    store = TrajectoryStore(tmp_path / "runs.jsonl")
    store.record(
        TrajectoryRecord(
            trajectory_id="TRJ-REJ-1",
            fix_unit_id="FU-CVE-2024-9876",
            domain=Domain.PACKAGE,
            ecosystem="urllib3",
            fixer_used="deterministic_bump",
            pr_url="https://github.com/acme/api/pull/77",
        )
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/pulls/77"):
            return httpx.Response(200, json={"state": "closed", "merged": False})
        if request.url.path.endswith("/issues/77/comments"):
            return httpx.Response(
                200,
                json=[{"body": "Closing CVE-2024-9876: vulnerable code is unreachable in our service."}],
            )
        if request.url.path.endswith("/pulls/77/comments"):
            return httpx.Response(200, json=[])
        return httpx.Response(404)

    vex_path = tmp_path / "rejected.openvex.json"
    summary = sync_pr_feedback(
        store,
        github_token="ghs_test",
        transport=httpx.MockTransport(handler),
        vex_out=vex_path,
    )
    assert summary.closed_rejected == 1
    assert summary.vex_statements_generated == 1
    assert vex_path.exists()

    stmts = load_vex_statements(vex_path)
    assert len(stmts) == 1
    assert stmts[0].vuln_id == "CVE-2024-9876"
    assert stmts[0].justification == "vulnerable_code_not_in_execute_path"
