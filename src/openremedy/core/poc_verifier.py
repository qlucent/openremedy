"""PoC-First Security Verification for SAST patches (reproduce-vulnerable -> blocked-after-patch)."""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from pydantic import BaseModel, Field

from openremedy.core.models import PatchProposal
from openremedy.plugins.sandboxes.local import apply_edits

UNSAFE_POC_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("destructive_rm", re.compile(r"\brm\s+-rf\b|shutil\.rmtree", re.IGNORECASE)),
    ("network_exfil_cli", re.compile(r"\b(curl|wget|nc|ncat|netcat)\b", re.IGNORECASE)),
    ("raw_socket_connect", re.compile(r"socket\.\w+\(.*\)\.connect\(", re.IGNORECASE)),
    ("http_client_egress", re.compile(r"(urllib\.request\.urlopen|requests\.(get|post)|httpx\.)", re.IGNORECASE)),
]


class SecurityPoC(BaseModel):
    """A self-contained, local security regression test proving a vulnerability and its fix."""

    test_path: str
    test_code: str
    command: list[str]
    rationale: str = ""


class PoCVerificationResult(BaseModel):
    poc_safe: bool = True
    safety_violations: list[str] = Field(default_factory=list)
    reproduced_vulnerable: bool = False
    blocked_after_patch: bool = False
    passed: bool = False
    pre_patch_output: str = ""
    post_patch_output: str = ""


class PoCVerifier:
    """Verifies a SAST patch by proving a safe PoC fails pre-patch and passes post-patch."""

    def __init__(self, timeout_seconds: int = 60) -> None:
        self.timeout_seconds = timeout_seconds

    @staticmethod
    def check_poc_safety(poc: SecurityPoC) -> list[str]:
        violations: list[str] = []
        rel = Path(poc.test_path)
        if rel.is_absolute() or ".." in rel.parts:
            violations.append(f"Unsafe PoC test_path outside workspace: {poc.test_path}")
        if not poc.command:
            violations.append("PoC command must be non-empty.")
        for name, pattern in UNSAFE_POC_PATTERNS:
            if pattern.search(poc.test_code):
                violations.append(f"Unsafe pattern detected in PoC code: {name}")
        return violations

    def verify(
        self,
        workspace_dir: Path,
        poc: SecurityPoC,
        patch: PatchProposal,
    ) -> PoCVerificationResult:
        violations = self.check_poc_safety(poc)
        if violations:
            return PoCVerificationResult(
                poc_safe=False,
                safety_violations=violations,
                passed=False,
            )

        with tempfile.TemporaryDirectory(prefix="openremedy-poc-") as tmp:
            temp_ws = Path(tmp) / "repo"
            shutil.copytree(
                workspace_dir,
                temp_ws,
                ignore=shutil.ignore_patterns(".git", ".venv", "__pycache__"),
            )
            poc_file = (temp_ws / poc.test_path).resolve()
            if not poc_file.is_relative_to(temp_ws.resolve()):
                return PoCVerificationResult(
                    poc_safe=False,
                    safety_violations=[f"PoC path escaped workspace: {poc.test_path}"],
                    passed=False,
                )
            poc_file.parent.mkdir(parents=True, exist_ok=True)
            poc_file.write_text(poc.test_code, encoding="utf-8")

            # Phase 1: Run PoC against UNPATCHED code (must FAIL -> non-zero exit code proves exploit reproduces)
            pre_ok, pre_out = self._run_cmd(poc.command, temp_ws)
            reproduced = not pre_ok

            if not reproduced:
                return PoCVerificationResult(
                    poc_safe=True,
                    reproduced_vulnerable=False,
                    blocked_after_patch=False,
                    passed=False,
                    pre_patch_output=pre_out,
                )

            # Phase 2: Apply candidate patch and re-run PoC (must PASS -> exit code 0 proves exploit is blocked)
            apply_edits(temp_ws, patch)
            post_ok, post_out = self._run_cmd(poc.command, temp_ws)

            return PoCVerificationResult(
                poc_safe=True,
                reproduced_vulnerable=True,
                blocked_after_patch=post_ok,
                passed=reproduced and post_ok,
                pre_patch_output=pre_out,
                post_patch_output=post_out,
            )

    def _run_cmd(self, command: list[str], cwd: Path) -> tuple[bool, str]:
        try:
            proc = subprocess.run(
                command,
                cwd=cwd,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return False, str(exc)
        return proc.returncode == 0, (proc.stdout + "\n" + proc.stderr).strip()
