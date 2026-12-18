"""Local process verification sandbox (useful for dry-runs, unit tests, and non-DinD CI)."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from openremedy.core.models import FixUnit, PatchProposal, VerificationResult
from openremedy.core.policy import PatchPolicyGuard


class LocalSandbox:
    """Applies edits to an isolated temp copy, checks anti-cheat policy, and runs build/test commands."""

    name = "local"

    def __init__(
        self,
        policy_guard: PatchPolicyGuard | None = None,
        timeout_seconds: int = 300,
        run_rescan: bool = False,
        run_commands: bool = True,
        extra_env: dict[str, str] | None = None,
    ) -> None:
        self.policy_guard = policy_guard or PatchPolicyGuard()
        self.timeout_seconds = timeout_seconds
        self.run_rescan = run_rescan
        self.run_commands = run_commands
        self.extra_env = dict(extra_env or {})

    def verify(
        self,
        workspace_dir: Path,
        fix_unit: FixUnit,
        patch: PatchProposal,
        ecosystem_profile: dict[str, Any],
    ) -> VerificationResult:
        start = time.monotonic()

        # 1. Deterministic anti-cheat & diff policy check BEFORE running untrusted code
        policy_res = self.policy_guard.evaluate_diff(patch.diff, fix_unit=fix_unit)
        if not policy_res.passed:
            return VerificationResult(
                passed=False,
                policy_passed=False,
                policy_violations=policy_res.violations,
                duration_seconds=round(time.monotonic() - start, 2),
            )

        with tempfile.TemporaryDirectory(prefix="openremedy-verify-") as tmp:
            temp_ws = Path(tmp) / "repo"
            shutil.copytree(
                workspace_dir,
                temp_ws,
                ignore=shutil.ignore_patterns(".git", ".venv", "node_modules", "__pycache__"),
            )
            apply_edits(temp_ws, patch)

            if not self.run_commands:
                return VerificationResult(
                    passed=True,
                    policy_passed=True,
                    build_passed=True,
                    tests_passed=True,
                    rescan_cleared=True,
                    duration_seconds=round(time.monotonic() - start, 2),
                )

            build_cmd = ecosystem_profile.get("build_cmd")
            test_cmd = ecosystem_profile.get("test_cmd")

            build_ok, build_out = _run_cmd(build_cmd, temp_ws, self.timeout_seconds, extra_env=self.extra_env)
            if not build_ok:
                return VerificationResult(
                    passed=False,
                    policy_passed=True,
                    build_passed=False,
                    build_output=build_out,
                    duration_seconds=round(time.monotonic() - start, 2),
                )

            tests_ok, test_out = _run_cmd(test_cmd, temp_ws, self.timeout_seconds, extra_env=self.extra_env)
            if not tests_ok:
                return VerificationResult(
                    passed=False,
                    policy_passed=True,
                    build_passed=True,
                    tests_passed=False,
                    build_output=build_out,
                    test_output=test_out,
                    duration_seconds=round(time.monotonic() - start, 2),
                )

            rescan_ok = True
            rescan_out = ""
            if self.run_rescan:
                rescan_cmd = ecosystem_profile.get("rescan_commands", {}).get(fix_unit.domain.value)
                rescan_ok, rescan_out = _run_cmd(rescan_cmd, temp_ws, self.timeout_seconds, extra_env=self.extra_env)

            return VerificationResult(
                passed=build_ok and tests_ok and rescan_ok,
                policy_passed=True,
                build_passed=build_ok,
                tests_passed=tests_ok,
                rescan_cleared=rescan_ok,
                build_output=build_out,
                test_output=test_out,
                rescan_output=rescan_out,
                duration_seconds=round(time.monotonic() - start, 2),
            )


def apply_edits(workspace_dir: Path, patch: PatchProposal) -> None:
    for edit in patch.edits:
        target = workspace_dir / edit.file_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(edit.new_content, encoding="utf-8")


def _run_cmd(
    cmd: str | None,
    cwd: Path,
    timeout: int,
    extra_env: dict[str, str] | None = None,
) -> tuple[bool, str]:
    if not cmd:
        return True, "(no command configured; skipped)"
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            shell=True,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        return False, f"Command timed out after {timeout}s: {exc}"
    output = (proc.stdout + "\n" + proc.stderr).strip()
    return proc.returncode == 0, output
