"""Tests for RemoteCIWatcher (GitHub/GHE & GitLab CI check inspection, redaction, and rebase)."""

import httpx

from openremedy.core.ci_watcher import CIState, RemoteCIWatcher


def test_github_ci_watcher_detects_failure_and_redacts_secrets_in_logs() -> None:
    leaked_key = "AKIA" + "IOSFODNN7EXAMPLE"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/pulls/12"):
            return httpx.Response(
                200,
                json={
                    "html_url": "https://github.com/example/api/pull/12",
                    "mergeable_state": "unstable",
                    "head": {"sha": "abc123456789", "ref": "openremedy/fix-1"},
                },
            )
        if request.url.path.endswith("/check-runs"):
            return httpx.Response(
                200,
                json={
                    "check_runs": [
                        {
                            "name": "pytest",
                            "status": "completed",
                            "conclusion": "failure",
                            "output": {
                                "title": "1 failed",
                                "summary": f"AssertionError while using key {leaked_key}",
                            },
                        }
                    ]
                },
            )
        return httpx.Response(404)

    watcher = RemoteCIWatcher(transport=httpx.MockTransport(handler))
    status = watcher.inspect_github_pr("example/api", 12, token="ghs_test")

    assert status.state == CIState.FAILED
    assert status.failed_checks == ["pytest"]
    assert leaked_key not in status.failure_log_snippet
    assert "[REDACTED:AWS_ACCESS_KEY]" in status.failure_log_snippet

    feedback = watcher.build_self_heal_feedback(status)
    assert "REMOTE CI CHECKS FAILED (pytest)" in feedback
    assert leaked_key not in feedback


def test_github_behind_base_and_gitlab_pipeline_inspection() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if "/pulls/15" in request.url.path:
            return httpx.Response(
                200,
                json={"mergeable_state": "behind", "head": {"sha": "111", "ref": "openremedy/fix-2"}},
            )
        if "/check-runs" in request.url.path:
            return httpx.Response(200, json={"check_runs": []})
        if "/merge_requests/9" in request.url.path:
            return httpx.Response(
                200,
                json={
                    "web_url": "https://gitlab.example.com/sec/app/-/merge_requests/9",
                    "sha": "222",
                    "source_branch": "openremedy/fix-gl",
                    "has_conflicts": False,
                    "head_pipeline": {"status": "failed"},
                },
            )
        return httpx.Response(404)

    watcher = RemoteCIWatcher(transport=httpx.MockTransport(handler))
    gh_status = watcher.inspect_github_pr("example/api", 15, token="ghs_test")
    assert gh_status.state == CIState.BEHIND_BASE

    gl_status = watcher.inspect_gitlab_mr("sec/app", 9, token="glpat-test", gitlab_url="https://gitlab.example.com")
    assert gl_status.state == CIState.FAILED
    assert gl_status.failed_checks == ["gitlab-pipeline"]

    # Auto-detection via inspect_pr_url (GHE + GitLab)
    ghe_status = watcher.inspect_pr_url(
        "https://ghe.example.com/example/api/pull/15",
        github_token="ghs_test",
    )
    assert ghe_status is not None
    assert ghe_status.state == CIState.BEHIND_BASE

    gl_auto = watcher.inspect_pr_url(
        "https://gitlab.example.com/sec/app/-/merge_requests/9",
        gitlab_token="glpat-test",
    )
    assert gl_auto is not None
    assert gl_auto.state == CIState.FAILED


def test_watch_prs_cli_handles_empty_trajectory(tmp_path) -> None:
    from typer.testing import CliRunner

    from openremedy.cli.main import app

    runner = CliRunner()
    res = runner.invoke(app, ["watch-prs", "--trajectory-file", str(tmp_path / "empty.jsonl")])
    assert res.exit_code == 0
    assert "No remote PR/MR URLs found" in res.stdout
