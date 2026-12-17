"""Remote CI check watcher, sanitized failure log extraction, self-healing feedback, and safe rebase."""

from __future__ import annotations

import re
import subprocess
from enum import StrEnum
from pathlib import Path
from urllib.parse import quote, urlparse

import httpx
from pydantic import BaseModel, Field

from openremedy.core.redactor import SecretRedactor


class CIState(StrEnum):
    PASSED = "passed"
    PENDING = "pending"
    FAILED = "failed"
    BEHIND_BASE = "behind_base"


class PRCheckStatus(BaseModel):
    pr_url: str
    head_sha: str = ""
    branch: str = ""
    state: CIState
    mergeable_state: str = "clean"
    failed_checks: list[str] = Field(default_factory=list)
    failure_log_snippet: str = ""


class RemoteCIWatcher:
    """Monitors remote GitHub/GHE & GitLab CI checks on OpenRemedy PRs for self-healing & rebasing."""

    def __init__(
        self,
        redactor: SecretRedactor | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.redactor = redactor or SecretRedactor(redact_pii=True)
        self._transport = transport

    def inspect_github_pr(
        self,
        repo: str,
        pr_number: int,
        token: str,
        api_base_url: str = "https://api.github.com",
    ) -> PRCheckStatus:
        base = api_base_url.rstrip("/")
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        with httpx.Client(timeout=30.0, transport=self._transport) as client:
            pr_resp = client.get(f"{base}/repos/{repo}/pulls/{pr_number}", headers=headers)
            pr_resp.raise_for_status()
            pr_data = pr_resp.json()

            head_sha = str(pr_data.get("head", {}).get("sha") or "")
            branch = str(pr_data.get("head", {}).get("ref") or "")
            pr_url = str(pr_data.get("html_url") or f"https://github.com/{repo}/pull/{pr_number}")
            mergeable_state = str(pr_data.get("mergeable_state") or "clean").lower()

            checks_resp = client.get(
                f"{base}/repos/{repo}/commits/{head_sha}/check-runs",
                headers=headers,
            )
            checks_resp.raise_for_status()
            check_runs = checks_resp.json().get("check_runs") or []

        failed_checks: list[str] = []
        log_parts: list[str] = []
        has_pending = False

        for run in check_runs:
            name = str(run.get("name") or "check")
            status = str(run.get("status") or "").lower()
            conclusion = str(run.get("conclusion") or "").lower()
            if status != "completed":
                has_pending = True
            elif conclusion in {"failure", "timed_out", "action_required"}:
                failed_checks.append(name)
                output = run.get("output") or {}
                snippet = "\n".join(
                    filter(None, [output.get("title"), output.get("summary"), output.get("text")])
                )
                if snippet:
                    log_parts.append(f"[{name}]\n{snippet[:1500]}")

        if mergeable_state in {"behind", "dirty"}:
            state = CIState.BEHIND_BASE
        elif failed_checks:
            state = CIState.FAILED
        elif has_pending:
            state = CIState.PENDING
        else:
            state = CIState.PASSED

        safe_log = self.redactor.redact("\n\n".join(log_parts)).redacted_text
        return PRCheckStatus(
            pr_url=pr_url,
            head_sha=head_sha,
            branch=branch,
            state=state,
            mergeable_state=mergeable_state,
            failed_checks=failed_checks,
            failure_log_snippet=safe_log,
        )

    def inspect_gitlab_mr(
        self,
        project_path: str,
        mr_iid: int,
        token: str,
        gitlab_url: str = "https://gitlab.com",
    ) -> PRCheckStatus:
        base = gitlab_url.rstrip("/")
        api_base = base if base.endswith("/api/v4") else f"{base}/api/v4"
        encoded = quote(project_path, safe="")
        headers = {"PRIVATE-TOKEN": token}

        with httpx.Client(timeout=30.0, transport=self._transport) as client:
            mr_resp = client.get(f"{api_base}/projects/{encoded}/merge_requests/{mr_iid}", headers=headers)
            mr_resp.raise_for_status()
            mr = mr_resp.json()

        pipeline = mr.get("head_pipeline") or {}
        p_status = str(pipeline.get("status") or "").lower()
        has_conflicts = bool(mr.get("has_conflicts"))

        if has_conflicts:
            state = CIState.BEHIND_BASE
        elif p_status in {"failed", "canceled"}:
            state = CIState.FAILED
        elif p_status in {"running", "pending", "created"}:
            state = CIState.PENDING
        else:
            state = CIState.PASSED

        return PRCheckStatus(
            pr_url=str(mr.get("web_url") or ""),
            head_sha=str(mr.get("sha") or ""),
            branch=str(mr.get("source_branch") or ""),
            state=state,
            mergeable_state="dirty" if has_conflicts else "clean",
            failed_checks=["gitlab-pipeline"] if state == CIState.FAILED else [],
            failure_log_snippet=f"GitLab pipeline status: {p_status}" if p_status else "",
        )

    def inspect_pr_url(
        self,
        pr_url: str,
        github_token: str = "",
        gitlab_token: str = "",
    ) -> PRCheckStatus | None:
        """Auto-detect GitHub/GHE PR or GitLab MR URL and inspect its remote CI checks."""
        parsed = urlparse(pr_url)
        if not parsed.scheme or not parsed.netloc:
            return None

        gh_match = re.match(r"^/([^/]+/[^/]+)/pull/(\d+)", parsed.path)
        if gh_match:
            if not github_token:
                return None
            repo, pr_num = gh_match.group(1), int(gh_match.group(2))
            api_base = (
                "https://api.github.com"
                if parsed.netloc.lower() == "github.com"
                else f"{parsed.scheme}://{parsed.netloc}/api/v3"
            )
            return self.inspect_github_pr(repo, pr_num, token=github_token, api_base_url=api_base)

        gl_match = re.match(r"^/(.+)/-/merge_requests/(\d+)", parsed.path)
        if gl_match:
            if not gitlab_token:
                return None
            project_path, mr_iid = gl_match.group(1), int(gl_match.group(2))
            gl_url = f"{parsed.scheme}://{parsed.netloc}"
            return self.inspect_gitlab_mr(project_path, mr_iid, token=gitlab_token, gitlab_url=gl_url)

        return None

    @staticmethod
    def build_self_heal_feedback(status: PRCheckStatus) -> str:
        checks = ", ".join(status.failed_checks) or "remote CI"
        return (
            f"REMOTE CI CHECKS FAILED ({checks}) on branch `{status.branch}` ({status.head_sha[:8]}).\n"
            "Fix the build/test regression cleanly without adding suppressions or deleting tests:\n\n"
            f"{status.failure_log_snippet}"
        )

    @staticmethod
    def safe_rebase_branch(
        workspace_dir: Path,
        branch: str,
        base_branch: str = "main",
    ) -> tuple[bool, str]:
        """Attempt a clean git rebase onto origin/<base_branch>; aborts cleanly on conflicts."""
        fetch = subprocess.run(
            ["git", "fetch", "origin", base_branch],
            cwd=workspace_dir,
            capture_output=True,
            text=True,
            check=False,
        )
        if fetch.returncode != 0:
            return False, f"git fetch failed: {fetch.stderr.strip()}"

        checkout = subprocess.run(
            ["git", "checkout", branch],
            cwd=workspace_dir,
            capture_output=True,
            text=True,
            check=False,
        )
        if checkout.returncode != 0:
            return False, f"git checkout failed: {checkout.stderr.strip()}"

        rebase = subprocess.run(
            ["git", "rebase", f"origin/{base_branch}"],
            cwd=workspace_dir,
            capture_output=True,
            text=True,
            check=False,
        )
        if rebase.returncode != 0:
            subprocess.run(["git", "rebase", "--abort"], cwd=workspace_dir, capture_output=True, check=False)
            return False, "Rebase conflicts detected; aborted cleanly for manual resolution."
        return True, f"Rebased {branch} cleanly onto origin/{base_branch}."
