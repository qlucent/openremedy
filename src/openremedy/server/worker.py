"""Background remediation worker daemon processing queued control-plane jobs."""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from openremedy.core.config import load_config
from openremedy.core.models import Finding
from openremedy.core.orchestrator import OrchestratorConfig, RemediationOrchestrator
from openremedy.core.ownership import OwnershipResolver
from openremedy.core.policy import PatchPolicyGuard
from openremedy.core.redactor import SecretRedactor
from openremedy.plugins.fixers.deterministic import DeterministicBumpFixer
from openremedy.plugins.fixers.dockerfile import DockerfileFixer
from openremedy.plugins.fixers.iac import IaCHardeningFixer
from openremedy.plugins.fixers.semgrep_autofix import SemgrepAutofixFixer
from openremedy.plugins.notifications import dispatch_notifications
from openremedy.plugins.sandboxes.local import LocalSandbox
from openremedy.plugins.scanners.checkov import CheckovScanner
from openremedy.plugins.scanners.grype import GrypeScanner
from openremedy.plugins.scanners.sarif import SarifScanner
from openremedy.plugins.scanners.semgrep import SemgrepScanner
from openremedy.plugins.scanners.trivy import TrivyScanner
from openremedy.plugins.scm.local_git import LocalGitSCM
from openremedy.server.store import JobStore

JobExecutor = Callable[[dict[str, Any]], dict[str, Any]]


def default_job_executor(job: dict[str, Any]) -> dict[str, Any]:
    """Execute a queued job using OpenRemedy's deterministic-first orchestrator."""
    payload = job.get("payload") or {}
    workspace = Path(str(payload.get("workspace_dir") or "."))
    repo_url = str(job.get("repo_url") or str(workspace))

    findings: list[Finding] = []
    for p in payload.get("trivy_reports") or []:
        findings.extend(TrivyScanner().ingest(Path(p), repo_url=repo_url))
    for p in payload.get("sarif_reports") or []:
        findings.extend(SarifScanner().ingest(Path(p), repo_url=repo_url))
    for p in payload.get("semgrep_reports") or []:
        findings.extend(SemgrepScanner().ingest(Path(p), repo_url=repo_url))
    for p in payload.get("grype_reports") or []:
        findings.extend(GrypeScanner().ingest(Path(p), repo_url=repo_url))
    for p in payload.get("checkov_reports") or []:
        findings.extend(CheckovScanner().ingest(Path(p), repo_url=repo_url))

    policy_cfg = load_config(workspace_dir=workspace if workspace.exists() else None)
    patch_out = Path(payload["output_dir"]) if payload.get("output_dir") else None
    backstage_paths = [Path(p) for p in (payload.get("backstage_catalogs") or policy_cfg.ownership.backstage_catalogs)]
    asset_map_raw = payload.get("asset_map") or policy_cfg.ownership.asset_map
    ownership_resolver = (
        OwnershipResolver.from_files(
            backstage_paths=backstage_paths,
            asset_map_path=Path(asset_map_raw) if asset_map_raw else None,
        )
        if (backstage_paths or asset_map_raw)
        else None
    )

    orch = RemediationOrchestrator(
        fixers={
            "deterministic_bump": DeterministicBumpFixer(),
            "dockerfile_fix": DockerfileFixer(),
            "iac_fix": IaCHardeningFixer(),
            "semgrep_autofix": SemgrepAutofixFixer(),
        },
        sandbox=LocalSandbox(policy_guard=PatchPolicyGuard(policy_cfg.to_policy_config())),
        scm=LocalGitSCM(output_dir=patch_out),
        policy_config=policy_cfg,
        ownership_resolver=ownership_resolver,
        config=OrchestratorConfig(
            min_severity=policy_cfg.min_severity,
            max_prs_per_run=policy_cfg.max_prs_per_run,
            dry_run=bool(payload.get("dry_run", True)),
        ),
    )

    outcomes = orch.run(findings, workspace_dir=workspace)
    owner = ownership_resolver.resolve(repo_url=repo_url) if ownership_resolver else None
    notif_result = dispatch_notifications(
        outcomes,
        repo_url=repo_url,
        owner=owner,
        slack_webhook=payload.get("slack_webhook") or os.environ.get(policy_cfg.notifications.slack_webhook_env),
        slack_channel=payload.get("slack_channel") or policy_cfg.notifications.slack_channel,
        jira_url=payload.get("jira_url") or policy_cfg.notifications.jira_url,
        jira_token=payload.get("jira_token") or os.environ.get(policy_cfg.notifications.jira_token_env),
        jira_project=payload.get("jira_project") or policy_cfg.notifications.jira_project,
        jira_email=payload.get("jira_email") or policy_cfg.notifications.jira_email,
    )
    opened_prs = [
        {
            "pr_url": o.pr_url,
            "fix_unit_id": o.fix_unit.id,
            "severity": o.fix_unit.max_severity.value,
            "domain": o.fix_unit.domain.value,
            "risk_level": o.impact.risk_level.value if o.impact else "low",
            "draft": o.draft,
            "impact": o.impact.model_dump() if o.impact else {},
            "patch_diff": o.patch.diff if o.patch else "",
        }
        for o in outcomes
        if o.status in {"pr_opened", "dry_run_verified"} and o.pr_url
    ]
    vex_suppressed = sum(1 for o in outcomes if o.status == "suppressed_vex")
    return {
        "opened_prs": opened_prs,
        "vex_suppressed": vex_suppressed,
        "notifications": notif_result,
        "outcomes": [
            {"fix_unit_id": o.fix_unit.id, "status": o.status, "message": o.message}
            for o in outcomes
        ],
    }


class RemediationWorker:
    """Claims queued jobs from JobStore, executes remediation, and persists telemetry safely."""

    def __init__(
        self,
        store: JobStore,
        executor: JobExecutor | None = None,
        poll_interval: float = 5.0,
        redactor: SecretRedactor | None = None,
    ) -> None:
        self.store = store
        self.executor = executor or default_job_executor
        self.poll_interval = poll_interval
        self.redactor = redactor or SecretRedactor(redact_pii=True)

    def run_once(self) -> dict[str, Any] | None:
        job = self.store.claim_next_job()
        if job is None:
            return None

        job_id = str(job["id"])
        repo_url = str(job["repo_url"])
        try:
            result = self.executor(job)
            opened_prs = result.get("opened_prs") or []
            for pr in opened_prs:
                self.store.record_open_pr(
                    pr_url=str(pr["pr_url"]),
                    repo_url=repo_url,
                    fix_unit_id=str(pr["fix_unit_id"]),
                    severity=str(pr.get("severity", "medium")),
                    domain=str(pr.get("domain", "unknown")),
                    risk_level=str(pr.get("risk_level", "low")),
                    draft=bool(pr.get("draft", False)),
                    impact=pr.get("impact") if isinstance(pr.get("impact"), dict) else None,
                    patch_diff=str(pr.get("patch_diff") or ""),
                )
            self.store.update_job(
                job_id=job_id,
                status="completed",
                prs_opened=len(opened_prs),
                vex_suppressed=int(result.get("vex_suppressed", 0)),
                result=result,
            )
        except Exception as exc:
            safe_err = self.redactor.redact(f"{type(exc).__name__}: {exc}").redacted_text
            self.store.update_job(
                job_id=job_id,
                status="failed",
                result={"error": safe_err},
            )
        return self.store.get_job(job_id)

    def run_forever(self, max_jobs: int | None = None) -> int:
        processed = 0
        while max_jobs is None or processed < max_jobs:
            res = self.run_once()
            if res is not None:
                processed += 1
            else:
                if max_jobs is not None:
                    break
                time.sleep(self.poll_interval)
        return processed
