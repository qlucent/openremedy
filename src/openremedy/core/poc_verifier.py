"""PoC-First Security Verification for SAST patches (reproduce-vulnerable -> blocked-after-patch)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from pydantic import BaseModel, Field

from openremedy.core.models import FixUnit, PatchProposal
from openremedy.core.redactor import SecretRedactor
from openremedy.plugins.base import LLMPlugin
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


POC_GEN_SYSTEM_PROMPT = """You are OpenRemedy's security PoC generator.
Write a minimal, 100% LOCAL, non-destructive security regression test that:
1. FAILS (exits non-zero / raises AssertionError) against the current vulnerable code.
2. PASSES (exits 0) once the vulnerability is fixed cleanly without breaking legitimate behavior.
3. NEVER makes network calls, NEVER deletes system files, NEVER escapes the workspace directory.

Respond ONLY with valid JSON:
{
  "test_path": "test_openremedy_poc.py",
  "test_code": "...",
  "command": ["python", "test_openremedy_poc.py"],
  "rationale": "What exploit payload this reproduces"
}
"""


class LLMPoCGenerator:
    """Generates safety-checked local SecurityPoC tests for SAST FixUnits using any LLMPlugin."""

    def __init__(
        self,
        llm: LLMPlugin,
        model: str | None = None,
        redactor: SecretRedactor | None = None,
    ) -> None:
        self.llm = llm
        self.model = model
        self.redactor = redactor or SecretRedactor(redact_pii=True)

    def __call__(self, fix_unit: FixUnit, workspace_dir: Path) -> SecurityPoC | None:
        return self.generate(fix_unit, workspace_dir)

    def generate(self, fix_unit: FixUnit, workspace_dir: Path) -> SecurityPoC | None:
        if not fix_unit.target_files:
            return None

        snippets: list[str] = []
        for rel in fix_unit.target_files[:3]:
            fp = workspace_dir / rel
            if fp.exists() and fp.is_file():
                safe_src = self.redactor.redact(fp.read_text(encoding="utf-8", errors="ignore")[:8000]).redacted_text
                snippets.append(f"### FILE: {rel}\n```\n{safe_src}\n```")
        if not snippets:
            return None

        findings_desc = "\n".join(
            f"- [{f.rule_id or f.cve_id}] {f.title}: {self.redactor.redact(f.description[:400]).redacted_text}"
            for f in fix_unit.findings[:5]
        )
        user_prompt = (
            f"FixUnit: {fix_unit.summary}\nFindings:\n{findings_desc}\n\n"
            + "\n\n".join(snippets)
        )

        try:
            raw = self.llm.chat(
                [
                    {"role": "system", "content": POC_GEN_SYSTEM_PROMPT},
                    {"role": "user", "content": user_prompt},
                ],
                model=self.model,
                temperature=0.0,
            )
        except Exception:
            return None

        parsed = _extract_json_dict(raw)
        if not parsed:
            return None

        cmd = parsed.get("command")
        if isinstance(cmd, list) and cmd and str(cmd[0]).lower() in {"python", "python3"}:
            cmd = [sys.executable, *[str(a) for a in cmd[1:]]]

        try:
            poc = SecurityPoC(
                test_path=str(parsed.get("test_path") or "test_openremedy_poc.py"),
                test_code=str(parsed.get("test_code") or ""),
                command=[str(c) for c in (cmd or [])],
                rationale=str(parsed.get("rationale") or ""),
            )
        except Exception:
            return None

        if not poc.test_code.strip() or PoCVerifier.check_poc_safety(poc):
            return None
        return poc


def _extract_json_dict(raw: str) -> dict | None:
    cleaned = re.sub(r"<think>.*?</think>", "", raw, flags=re.DOTALL | re.IGNORECASE).strip()
    fence = re.search(r"```(?:json)?\s*(\{.*\})\s*```", cleaned, flags=re.DOTALL)
    candidate = fence.group(1) if fence else cleaned
    start = candidate.find("{")
    end = candidate.rfind("}")
    if start == -1 or end == -1 or end <= start:
        return None
    try:
        obj = json.loads(candidate[start : end + 1])
    except json.JSONDecodeError:
        return None
    return obj if isinstance(obj, dict) else None
