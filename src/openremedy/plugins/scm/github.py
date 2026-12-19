"""GitHub.com and GitHub Enterprise Server (GHE) PR creation & feedback sync plugin."""

from __future__ import annotations

import os
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx

from openremedy.core.impact import render_impact_markdown
from openremedy.core.models import FixUnit, PatchProposal, VerificationResult
from openremedy.plugins.sandboxes.local import apply_edits


class GitHubSCM:
    """Opens verified Pull Requests on GitHub.com or on-prem GitHub Enterprise Server."""

    name = "github"

    def __init__(
        self,
        repo: str,
        token: str | None = None,
        api_base_url: str | None = None,
        base_branch: str = "main",
        token_provider: Callable[[], str] | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.repo = repo  # "owner/name"
        self._static_token = token or os.getenv("GITHUB_TOKEN") or os.getenv("OPENREMEDY_GH_TOKEN") or ""
        self._token_provider = token_provider
        # For GitHub Enterprise Server: https://ghe.example.com/api/v3
        self.api_base_url = (
            api_base_url
            or os.getenv("GITHUB_API_URL")
            or "https://api.github.com"
        ).rstrip("/")
        self.base_branch = base_branch
        self._transport = transport

    @property
    def token(self) -> str:
        if self._token_provider is not None:
            return self._token_provider()
        return self._static_token

    def create_or_update_pr(
        self,
        workspace_dir: Path,
        fix_unit: FixUnit,
        patch: PatchProposal,
        verification: VerificationResult,
        draft: bool = False,
    ) -> str:
        if not self.token:
            raise ValueError("GitHub token is required (set GITHUB_TOKEN or OPENREMEDY_GH_TOKEN).")

        branch_name = f"openremedy/{fix_unit.id.lower()}"
        try:
            _git(["checkout", "-B", branch_name, self.base_branch], workspace_dir)
            apply_edits(workspace_dir, patch)
            _git(["add", "-A"], workspace_dir)
            _git(["commit", "-m", f"fix(security): {patch.summary} [{fix_unit.id}]"], workspace_dir)
            _git(["push", "--force", "-u", "origin", branch_name], workspace_dir)
        finally:
            _git(["checkout", self.base_branch], workspace_dir)

        body = render_pr_body(fix_unit, patch, verification, draft=draft)
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        payload = {
            "title": f"[OpenRemedy] {patch.summary}",
            "head": branch_name,
            "base": self.base_branch,
            "body": body,
            "draft": draft,
        }
        with httpx.Client(timeout=30.0, transport=self._transport) as client:
            resp = client.post(
                f"{self.api_base_url}/repos/{self.repo}/pulls",
                headers=headers,
                json=payload,
            )
            if resp.status_code == 422:
                # PR already exists for this branch: update it idempotently
                owner = self.repo.split("/")[0]
                existing = client.get(
                    f"{self.api_base_url}/repos/{self.repo}/pulls",
                    headers=headers,
                    params={"head": f"{owner}:{branch_name}", "state": "open"},
                )
                existing.raise_for_status()
                items = existing.json()
                if isinstance(items, list) and items:
                    pr_num = items[0]["number"]
                    upd = client.patch(
                        f"{self.api_base_url}/repos/{self.repo}/pulls/{pr_num}",
                        headers=headers,
                        json={"title": payload["title"], "body": payload["body"]},
                    )
                    upd.raise_for_status()
                    return str(items[0]["html_url"])
            resp.raise_for_status()
            return str(resp.json()["html_url"])

    def fetch_pr_feedback(self, pr_number: int) -> dict[str, Any]:
        """Fetch PR merge status, final diff, and review comments for fine-tuning feedback loops."""
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/vnd.github+json",
        }
        with httpx.Client(timeout=30.0, transport=self._transport) as client:
            pr_resp = client.get(f"{self.api_base_url}/repos/{self.repo}/pulls/{pr_number}", headers=headers)
            pr_resp.raise_for_status()
            pr_data = pr_resp.json()

            comments_resp = client.get(
                f"{self.api_base_url}/repos/{self.repo}/pulls/{pr_number}/comments",
                headers=headers,
            )
            comments_resp.raise_for_status()
            comments = [c.get("body", "") for c in comments_resp.json()]

            issue_comments_resp = client.get(
                f"{self.api_base_url}/repos/{self.repo}/issues/{pr_number}/comments",
                headers=headers,
            )
            if issue_comments_resp.status_code == 200:
                comments.extend(c.get("body", "") for c in issue_comments_resp.json())

            final_diff: str | None = None
            if pr_data.get("merged"):
                diff_resp = client.get(
                    f"{self.api_base_url}/repos/{self.repo}/pulls/{pr_number}",
                    headers={
                        "Authorization": f"Bearer {self.token}",
                        "Accept": "application/vnd.github.v3.diff",
                    },
                )
                if diff_resp.status_code == 200:
                    final_diff = diff_resp.text

        return {
            "state": pr_data.get("state"),
            "merged": bool(pr_data.get("merged")),
            "final_diff": final_diff,
            "review_comments": comments,
        }


def render_pr_body(
    fix_unit: FixUnit,
    patch: PatchProposal,
    verification: VerificationResult,
    draft: bool = False,
) -> str:
    rows = "\n".join(
        f"| `{f.cve_id or f.rule_id or f.id}` | **{f.severity.value.upper()}** | `{f.scanner}` | {f.title} |"
        for f in fix_unit.findings
    )
    reviewers_line = (
        f"\n**Suggested Reviewers (CODEOWNERS):** {', '.join(f'`{r}`' for r in fix_unit.reviewers)}"
        if fix_unit.reviewers
        else ""
    )
    impact_section = render_impact_markdown(patch.impact, draft=draft)
    impact_block = f"\n\n{impact_section}" if impact_section else ""
    graph_block = ""
    if patch.impact is not None or patch.diff:
        from openremedy.core.dep_graph import build_pr_blast_graph

        blast_graph = build_pr_blast_graph(
            {
                "fix_unit_id": fix_unit.id,
                "repo_url": fix_unit.repo_url,
                "severity": fix_unit.max_severity.value,
                "domain": fix_unit.domain.value,
                "risk_level": patch.impact.risk_level.value if patch.impact else "low",
                "draft": draft,
                "impact": patch.impact.model_dump() if patch.impact else {},
                "patch_diff": patch.diff,
            }
        )
        if len(blast_graph.nodes) >= 2:
            graph_block = (
                "\n\n### Dependency & Blast-Radius Graph\n"
                "```mermaid\n"
                f"{blast_graph.to_mermaid()}\n"
                "```"
            )
    return f"""## Security Remediation Summary (`{fix_unit.id}`)

**Strategy / Fixer:** `{patch.fixer_name}`{f' (`{patch.model_name}`)' if patch.model_name else ''}
**Priority Score:** `{fix_unit.priority_score}/100`{reviewers_line}

### Findings Addressed
| Identifier | Severity | Scanner | Title |
| :--- | :--- | :--- | :--- |
{rows}{impact_block}{graph_block}

### Rationale
{patch.rationale or "Automated verified security patch generated by OpenRemedy."}

### Verification Evidence
- Policy & Anti-Cheat Guard: `{"PASS" if verification.policy_passed else "FAIL"}`
- Build Check: `{"PASS" if verification.build_passed else "FAIL"}`
- Test Suite: `{"PASS" if verification.tests_passed else "FAIL"}`
- Rescan Cleared: `{"PASS" if verification.rescan_cleared else "PENDING"}`
- Duration: `{verification.duration_seconds}s`

### Rollback
{patch.rollback_notes}

---
*Generated by [OpenRemedy](https://github.com/qlucent/openremedy) — never auto-merged; requires standard human review & branch protection.*
"""


def _git(args: list[str], cwd: Path) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True)
