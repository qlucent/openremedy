"""GitLab.com and self-hosted GitLab Merge Request creation & feedback sync plugin."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

from openremedy.core.models import FixUnit, PatchProposal, VerificationResult
from openremedy.plugins.sandboxes.local import apply_edits
from openremedy.plugins.scm.github import render_pr_body


class GitLabSCM:
    """Opens verified Merge Requests on GitLab.com or self-hosted GitLab instances."""

    name = "gitlab"

    def __init__(
        self,
        project_path: str,
        token: str | None = None,
        gitlab_url: str | None = None,
        target_branch: str = "main",
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.project_path = project_path  # e.g., "group/subgroup/repo"
        self.token = token or os.getenv("GITLAB_TOKEN") or os.getenv("OPENREMEDY_GL_TOKEN") or ""
        base = (gitlab_url or os.getenv("GITLAB_URL") or "https://gitlab.com").rstrip("/")
        self.api_base_url = base if base.endswith("/api/v4") else f"{base}/api/v4"
        self.target_branch = target_branch
        self._transport = transport

    def create_or_update_pr(
        self,
        workspace_dir: Path,
        fix_unit: FixUnit,
        patch: PatchProposal,
        verification: VerificationResult,
        draft: bool = False,
        push_git: bool = True,
    ) -> str:
        if not self.token:
            raise ValueError("GitLab token is required (set GITLAB_TOKEN or OPENREMEDY_GL_TOKEN).")

        branch_name = f"openremedy/{fix_unit.id.lower()}"
        if push_git:
            try:
                _git(["checkout", "-B", branch_name, self.target_branch], workspace_dir)
                apply_edits(workspace_dir, patch)
                _git(["add", "-A"], workspace_dir)
                _git(["commit", "-m", f"fix(security): {patch.summary} [{fix_unit.id}]"], workspace_dir)
                _git(["push", "--force", "-u", "origin", branch_name], workspace_dir)
            finally:
                _git(["checkout", self.target_branch], workspace_dir)

        encoded_project = quote(self.project_path, safe="")
        title_prefix = "Draft: " if draft else ""
        payload = {
            "source_branch": branch_name,
            "target_branch": self.target_branch,
            "title": f"{title_prefix}[OpenRemedy] {patch.summary}",
            "description": render_pr_body(fix_unit, patch, verification, draft=draft),
            "remove_source_branch": True,
        }
        headers = {"PRIVATE-TOKEN": self.token}
        with httpx.Client(timeout=30.0, transport=self._transport) as client:
            resp = client.post(
                f"{self.api_base_url}/projects/{encoded_project}/merge_requests",
                headers=headers,
                json=payload,
            )
            resp.raise_for_status()
            return str(resp.json()["web_url"])

    def fetch_mr_feedback(self, mr_iid: int) -> dict[str, Any]:
        """Fetch MR merge state and review notes for trajectory fine-tuning feedback."""
        encoded_project = quote(self.project_path, safe="")
        headers = {"PRIVATE-TOKEN": self.token}
        with httpx.Client(timeout=30.0, transport=self._transport) as client:
            mr_resp = client.get(
                f"{self.api_base_url}/projects/{encoded_project}/merge_requests/{mr_iid}",
                headers=headers,
            )
            mr_resp.raise_for_status()
            mr_data = mr_resp.json()

            notes_resp = client.get(
                f"{self.api_base_url}/projects/{encoded_project}/merge_requests/{mr_iid}/notes",
                headers=headers,
            )
            notes_resp.raise_for_status()
            comments = [n.get("body", "") for n in notes_resp.json() if not n.get("system")]

        return {
            "state": mr_data.get("state"),
            "merged": mr_data.get("state") == "merged",
            "review_comments": comments,
        }


def _git(args: list[str], cwd: Path) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True)
