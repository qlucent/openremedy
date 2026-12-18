"""Regression tests for GitHubSCM branch isolation, idempotent PR updates, and highest-version PR summaries."""

import subprocess
from pathlib import Path

import httpx

import openremedy.plugins.scm.github as github_mod
from openremedy.core.grouper import group_findings
from openremedy.core.models import (
    Domain,
    FileEdit,
    Finding,
    FixStrategy,
    FixUnit,
    PatchProposal,
    Severity,
    VerificationResult,
)
from openremedy.plugins.scm.github import GitHubSCM


def _git(args: list[str], cwd: Path) -> str:
    proc = subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True)
    return proc.stdout.strip()


def test_github_scm_isolates_sequential_pr_branches_and_updates_idempotently(tmp_path: Path, monkeypatch) -> None:
    ws = tmp_path / "repo"
    ws.mkdir()
    _git(["init", "-b", "main"], ws)
    _git(["config", "core.fsmonitor", "false"], ws)
    _git(["config", "user.name", "qlucent"], ws)
    _git(["config", "user.email", "228989554+qlucent@users.noreply.github.com"], ws)
    (ws / "a.txt").write_text("old-a\n", encoding="utf-8")
    (ws / "b.txt").write_text("old-b\n", encoding="utf-8")
    _git(["add", "."], ws)
    _git(["commit", "-m", "init"], ws)

    pushed_cmds: list[list[str]] = []
    real_git = github_mod._git

    def fake_git(args: list[str], cwd: Path) -> str:
        if args and args[0] == "push":
            pushed_cmds.append(list(args))
            return ""
        return real_git(args, cwd)

    monkeypatch.setattr(github_mod, "_git", fake_git)

    created_prs: dict[str, int] = {}
    patched_prs: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path.endswith("/pulls"):
            import json

            body = json.loads(request.content.decode("utf-8"))
            head = body["head"]
            if head in created_prs:
                return httpx.Response(422, json={"message": "Validation Failed"})
            num = len(created_prs) + 1
            created_prs[head] = num
            return httpx.Response(201, json={"number": num, "html_url": f"https://github.com/acme/demo/pull/{num}"})
        if request.method == "GET" and request.url.path.endswith("/pulls"):
            head_param = request.url.params.get("head", "").split(":", 1)[-1]
            num = created_prs[head_param]
            return httpx.Response(200, json=[{"number": num, "html_url": f"https://github.com/acme/demo/pull/{num}"}])
        if request.method == "PATCH" and "/pulls/" in request.url.path:
            num = int(request.url.path.rsplit("/", 1)[-1])
            patched_prs.append(num)
            return httpx.Response(200, json={"number": num})
        return httpx.Response(404)

    scm = GitHubSCM(repo="acme/demo", token="ghs_test", transport=httpx.MockTransport(handler))
    ver = VerificationResult(passed=True, build_passed=True, tests_passed=True)

    u1 = FixUnit(id="FIX-A", repo_url="acme/demo", domain=Domain.IAC, findings=[], recommended_strategy=FixStrategy.IAC_FIX)
    p1 = PatchProposal(
        fix_unit_id="FIX-A",
        fixer_name="iac_fix",
        summary="Fix A",
        diff="--- a/a.txt\n+++ b/a.txt\n",
        edits=[FileEdit(file_path="a.txt", original_content="old-a\n", new_content="new-a\n")],
    )
    u2 = FixUnit(id="FIX-B", repo_url="acme/demo", domain=Domain.IAC, findings=[], recommended_strategy=FixStrategy.IAC_FIX)
    p2 = PatchProposal(
        fix_unit_id="FIX-B",
        fixer_name="iac_fix",
        summary="Fix B",
        diff="--- a/b.txt\n+++ b/b.txt\n",
        edits=[FileEdit(file_path="b.txt", original_content="old-b\n", new_content="new-b\n")],
    )

    url1 = scm.create_or_update_pr(ws, u1, p1, ver)
    url2 = scm.create_or_update_pr(ws, u2, p2, ver)
    assert url1.endswith("/pull/1")
    assert url2.endswith("/pull/2")
    assert _git(["rev-parse", "--abbrev-ref", "HEAD"], ws) == "main"

    # Branch for FIX-B must ONLY touch b.txt (zero bleed-through from FIX-A!)
    changed_b = _git(["diff", "--name-only", "main..openremedy/fix-b"], ws).splitlines()
    assert changed_b == ["b.txt"]

    # Re-running FIX-A idempotently updates existing PR #1 via PATCH instead of failing with 422
    url1_again = scm.create_or_update_pr(ws, u1, p1, ver)
    assert url1_again == url1
    assert patched_prs == [1]
    assert pushed_cmds == [
        ["push", "--force", "-u", "origin", "openremedy/fix-a"],
        ["push", "--force", "-u", "origin", "openremedy/fix-b"],
        ["push", "--force", "-u", "origin", "openremedy/fix-a"],
    ]


def test_grouper_summary_uses_highest_fixed_version() -> None:
    units = group_findings(
        [
            Finding(
                scanner="trivy",
                domain=Domain.PACKAGE,
                severity=Severity.HIGH,
                cve_id="CVE-2020-8203",
                title="old lodash cve",
                package_name="lodash",
                installed_version="4.17.15",
                fixed_version="4.17.19",
                manifest_path="package-lock.json",
            ),
            Finding(
                scanner="trivy",
                domain=Domain.PACKAGE,
                severity=Severity.HIGH,
                cve_id="CVE-2021-23337",
                title="newer lodash cve",
                package_name="lodash",
                installed_version="4.17.15",
                fixed_version="4.17.21",
                manifest_path="package-lock.json",
            ),
        ],
        min_severity=Severity.HIGH,
    )
    assert len(units) == 1
    assert "Upgrade lodash to 4.17.21" in units[0].summary


def test_normalize_unified_diff_ignores_git_header_lines() -> None:
    from openremedy.telemetry.feedback import _normalize_unified_diff

    candidate = "--- a/infra/main.tf\n+++ b/infra/main.tf\n@@ -1 +1 @@\n-old\n+new\n"
    gh_diff = "diff --git a/infra/main.tf b/infra/main.tf\nindex 1111111..2222222 100644\n" + candidate
    assert _normalize_unified_diff(gh_diff) == _normalize_unified_diff(candidate)
