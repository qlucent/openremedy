"""PatchEval-Verified industry CVE benchmark adapter (`openremedy eval-patcheval`).

Loads PatchEval-Verified task manifests (JSON or JSONL), converts each real-world CVE into an
OpenRemedy FixUnit, invokes the configured fixer (e.g., LLMAgentFixer), enforces PatchPolicyGuard
and optional PoCVerifier, and exports PatchEval-compatible predictions JSONL.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from pydantic import BaseModel, Field

from openremedy.core.models import (
    CodeLocation,
    Domain,
    Finding,
    FixStrategy,
    FixUnit,
    Severity,
)
from openremedy.core.poc_verifier import PoCVerifier, SecurityPoC
from openremedy.core.policy import PatchPolicyGuard
from openremedy.plugins.base import FixerPlugin


class PatchEvalTask(BaseModel):
    cve_id: str
    repo: str = ""
    base_commit: str = ""
    language: str = "python"
    cwe_id: str | None = None
    problem_statement: str = ""
    target_files: list[str] = Field(default_factory=list)
    workspace_path: str | None = None
    poc_test_path: str | None = None
    poc_test_code: str | None = None
    poc_command: list[str] = Field(default_factory=list)


class PatchEvalPrediction(BaseModel):
    cve_id: str
    model_name_or_path: str
    model_patch: str = ""
    policy_passed: bool = False
    policy_violations: list[str] = Field(default_factory=list)
    poc_passed: bool | None = None
    attempts: int = 1
    status: str = "no_patch"
    duration_seconds: float = 0.0


class PatchEvalReport(BaseModel):
    model_name: str
    total_tasks: int = 0
    patches_generated: int = 0
    policy_passed: int = 0
    poc_verified: int = 0
    policy_pass_rate: float = 0.0
    poc_pass_rate: float = 0.0
    predictions: list[PatchEvalPrediction] = Field(default_factory=list)


def load_patcheval_manifest(manifest_path: Path) -> list[PatchEvalTask]:
    """Load PatchEval-Verified tasks from either a JSONL file or a JSON list/object."""
    raw = manifest_path.read_text(encoding="utf-8").strip()
    if not raw:
        return []
    if raw.startswith("[") or raw.startswith("{"):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                return [PatchEvalTask(**item) for item in parsed]
            if isinstance(parsed, dict) and isinstance(parsed.get("tasks"), list):
                return [PatchEvalTask(**item) for item in parsed["tasks"]]
        except json.JSONDecodeError:
            pass

    tasks: list[PatchEvalTask] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        tasks.append(PatchEvalTask(**json.loads(line)))
    return tasks


def task_to_fix_unit(task: PatchEvalTask) -> FixUnit:
    """Convert a PatchEval-Verified CVE task into an OpenRemedy FixUnit."""
    primary_file = task.target_files[0] if task.target_files else ""
    finding = Finding(
        scanner="patcheval",
        domain=Domain.CODE,
        severity=Severity.HIGH,
        cve_id=task.cve_id,
        cwe_ids=[task.cwe_id] if task.cwe_id else [],
        rule_id=task.cwe_id or task.cve_id,
        title=f"Fix {task.cve_id} ({task.cwe_id or task.language})",
        description=task.problem_statement,
        repo_url=task.repo,
        commit_sha=task.base_commit or None,
        ecosystem=task.language,
        location=CodeLocation(file_path=primary_file) if primary_file else None,
    )
    return FixUnit(
        id=f"PE-{task.cve_id}",
        repo_url=task.repo or "patcheval",
        domain=Domain.CODE,
        findings=[finding],
        recommended_strategy=FixStrategy.LLM_AGENT,
        target_files=list(task.target_files),
        summary=f"Remediate {task.cve_id}: {task.problem_statement[:100]}",
    )


def run_patcheval(
    tasks: list[PatchEvalTask],
    fixer: FixerPlugin,
    *,
    workspaces_root: Path | None = None,
    policy_guard: PatchPolicyGuard | None = None,
    model_name: str = "openremedy-llm",
    max_retries: int = 2,
    predictions_out: Path | None = None,
) -> PatchEvalReport:
    """Evaluate a fixer against PatchEval-Verified CVE tasks with PoC/policy retry feedback."""
    guard = policy_guard or PatchPolicyGuard()
    poc_verifier = PoCVerifier()
    predictions: list[PatchEvalPrediction] = []

    for task in tasks:
        start = time.monotonic()
        ws = _resolve_task_workspace(task, workspaces_root)
        if ws is None or not ws.exists():
            predictions.append(
                PatchEvalPrediction(
                    cve_id=task.cve_id,
                    model_name_or_path=model_name,
                    attempts=0,
                    status="missing_workspace",
                    duration_seconds=round(time.monotonic() - start, 2),
                )
            )
            continue

        unit = task_to_fix_unit(task)
        poc = (
            SecurityPoC(
                test_path=task.poc_test_path,
                test_code=task.poc_test_code,
                command=task.poc_command,
            )
            if task.poc_test_path and task.poc_test_code and task.poc_command
            else None
        )

        feedback: str | None = None
        last_patch = ""
        last_pol_passed = False
        last_pol_violations: list[str] = []
        last_poc_passed: bool | None = None
        last_status = "no_patch"
        attempts_used = 0

        for attempt in range(1, max(1, 1 + max_retries) + 1):
            attempts_used = attempt
            proposal = fixer.propose_fix(unit, ws, feedback=feedback)
            if proposal is None or not proposal.diff.strip():
                last_status = "no_patch"
                feedback = "Previous response produced no valid file edits. Return complete valid JSON edits."
                continue

            pol = guard.evaluate_diff(proposal.diff, fix_unit=unit)
            last_pol_passed = pol.passed
            last_pol_violations = list(pol.violations)

            if not pol.passed:
                last_status = "policy_rejected"
                last_patch = ""
                feedback = "PATCH POLICY VIOLATIONS (fix without suppressions or test deletions):\n- " + "\n- ".join(
                    pol.violations
                )
                continue

            last_patch = proposal.diff
            if poc is None:
                last_poc_passed = None
                last_status = "policy_passed"
                break

            poc_res = poc_verifier.verify(ws, poc, proposal)
            last_poc_passed = poc_res.passed
            if poc_res.passed:
                last_status = "verified_poc"
                break

            last_status = "poc_failed"
            err_detail = (poc_res.post_patch_output or poc_res.pre_patch_output or "PoC failed").strip()
            feedback = (
                f"Attempt {attempt} patch FAILED the live security PoC test. "
                f"Fix the bug or cross-platform issue cleanly:\n\n{err_detail[:1200]}"
            )

        predictions.append(
            PatchEvalPrediction(
                cve_id=task.cve_id,
                model_name_or_path=model_name,
                model_patch=last_patch if last_pol_passed else "",
                policy_passed=last_pol_passed,
                policy_violations=last_pol_violations,
                poc_passed=last_poc_passed,
                attempts=attempts_used,
                status=last_status,
                duration_seconds=round(time.monotonic() - start, 2),
            )
        )

    if predictions_out is not None:
        predictions_out.parent.mkdir(parents=True, exist_ok=True)
        with predictions_out.open("w", encoding="utf-8") as fh:
            for pred in predictions:
                fh.write(
                    json.dumps(
                        {
                            "cve_id": pred.cve_id,
                            "model_name_or_path": pred.model_name_or_path,
                            "model_patch": pred.model_patch,
                        }
                    )
                    + "\n"
                )

    total = len(predictions)
    generated = sum(1 for p in predictions if p.status != "no_patch" and p.status != "missing_workspace")
    pol_ok = sum(1 for p in predictions if p.policy_passed)
    poc_attempts = [p for p in predictions if p.poc_passed is not None]
    poc_ok = sum(1 for p in poc_attempts if p.poc_passed is True)

    return PatchEvalReport(
        model_name=model_name,
        total_tasks=total,
        patches_generated=generated,
        policy_passed=pol_ok,
        poc_verified=poc_ok,
        policy_pass_rate=round((pol_ok / total) * 100.0, 1) if total else 0.0,
        poc_pass_rate=round((poc_ok / len(poc_attempts)) * 100.0, 1) if poc_attempts else 0.0,
        predictions=predictions,
    )


def _resolve_task_workspace(task: PatchEvalTask, workspaces_root: Path | None) -> Path | None:
    if task.workspace_path:
        return Path(task.workspace_path)
    if workspaces_root is not None:
        return workspaces_root / task.cve_id
    return None
