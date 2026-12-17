"""Hardened ephemeral Docker sandbox verifier."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from openremedy.core.models import Domain, FixUnit, PatchProposal, VerificationResult
from openremedy.core.policy import PatchPolicyGuard
from openremedy.plugins.sandboxes.local import apply_edits


class DockerSandbox:
    """Runs build + unit tests inside an isolated, capability-dropped Docker container."""

    name = "docker"

    def __init__(
        self,
        policy_guard: PatchPolicyGuard | None = None,
        timeout_seconds: int = 300,
        memory_limit: str = "2g",
        cpu_limit: str = "2",
        pids_limit: int = 256,
        sync_lockfiles: bool = False,
        run_rescan: bool = False,
        ca_cert_path: Path | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> None:
        self.policy_guard = policy_guard or PatchPolicyGuard()
        self.timeout_seconds = timeout_seconds
        self.memory_limit = memory_limit
        self.cpu_limit = cpu_limit
        self.pids_limit = pids_limit
        self.sync_lockfiles = sync_lockfiles
        self.run_rescan = run_rescan
        self.ca_cert_path = ca_cert_path
        self.extra_env = dict(extra_env or {})

    def verify(
        self,
        workspace_dir: Path,
        fix_unit: FixUnit,
        patch: PatchProposal,
        ecosystem_profile: dict[str, Any],
    ) -> VerificationResult:
        start = time.monotonic()

        policy_res = self.policy_guard.evaluate_diff(patch.diff, fix_unit=fix_unit)
        if not policy_res.passed:
            return VerificationResult(
                passed=False,
                policy_passed=False,
                policy_violations=policy_res.violations,
                duration_seconds=round(time.monotonic() - start, 2),
            )

        docker_bin = shutil.which("docker")
        image = ecosystem_profile.get("image")
        if not docker_bin or not image:
            return VerificationResult(
                passed=False,
                policy_passed=True,
                build_output="Docker CLI or ecosystem container image is unavailable.",
                duration_seconds=round(time.monotonic() - start, 2),
            )

        with tempfile.TemporaryDirectory(prefix="openremedy-docker-") as tmp:
            temp_ws = Path(tmp) / "repo"
            shutil.copytree(
                workspace_dir,
                temp_ws,
                ignore=shutil.ignore_patterns(".git", ".venv", "__pycache__"),
            )
            apply_edits(temp_ws, patch)

            # Restrict network egress completely for SAST code verification
            network_mode = "none" if fix_unit.domain == Domain.CODE else "bridge"
            build_cmd = ecosystem_profile.get("build_cmd") or "true"
            test_cmd = ecosystem_profile.get("test_cmd") or "true"

            if self.sync_lockfiles and fix_unit.domain == Domain.PACKAGE:
                lock_cmd = ecosystem_profile.get("lockfile_sync_cmd")
                if lock_cmd:
                    lock_ok, lock_out = self._run_in_container(image, temp_ws, lock_cmd, "bridge")
                    if not lock_ok:
                        return VerificationResult(
                            passed=False,
                            policy_passed=True,
                            build_passed=False,
                            build_output=f"Lockfile sync failed:\n{lock_out}",
                            duration_seconds=round(time.monotonic() - start, 2),
                        )

            build_ok, build_out = self._run_in_container(image, temp_ws, build_cmd, network_mode)
            if not build_ok:
                return VerificationResult(
                    passed=False,
                    policy_passed=True,
                    build_passed=False,
                    build_output=build_out,
                    duration_seconds=round(time.monotonic() - start, 2),
                )

            tests_ok, test_out = self._run_in_container(image, temp_ws, test_cmd, "none")
            rescan_ok = True
            rescan_out = ""
            if tests_ok and self.run_rescan:
                rescan_cmd = ecosystem_profile.get("rescan_commands", {}).get(fix_unit.domain.value)
                if rescan_cmd:
                    rescan_ok, rescan_out = self._run_in_container(image, temp_ws, rescan_cmd, "none")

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

    def build_docker_cmd(
        self,
        image: str,
        mount_dir: Path,
        command: str,
        network_mode: str,
    ) -> list[str]:
        docker_cmd = [
            "docker",
            "run",
            "--rm",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            f"--memory={self.memory_limit}",
            f"--cpus={self.cpu_limit}",
            f"--pids-limit={self.pids_limit}",
            f"--network={network_mode}",
            "-v",
            f"{mount_dir.resolve()}:/workspace",
        ]
        env_vars = dict(self.extra_env)
        if self.ca_cert_path is not None:
            ca_target = "/etc/ssl/certs/openremedy-custom-ca.crt"
            docker_cmd.extend(["-v", f"{self.ca_cert_path.resolve()}:{ca_target}:ro"])
            env_vars.setdefault("SSL_CERT_FILE", ca_target)
            env_vars.setdefault("REQUESTS_CA_BUNDLE", ca_target)
            env_vars.setdefault("NODE_EXTRA_CA_CERTS", ca_target)

        for key, val in sorted(env_vars.items()):
            docker_cmd.extend(["-e", f"{key}={val}"])

        docker_cmd.extend(
            [
                "-w",
                "/workspace",
                image,
                "sh",
                "-lc",
                command,
            ]
        )
        return docker_cmd

    def _run_in_container(
        self,
        image: str,
        mount_dir: Path,
        command: str,
        network_mode: str,
    ) -> tuple[bool, str]:
        docker_cmd = self.build_docker_cmd(image, mount_dir, command, network_mode)
        try:
            proc = subprocess.run(
                docker_cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            return False, f"Docker sandbox timed out after {self.timeout_seconds}s: {exc}"
        return proc.returncode == 0, (proc.stdout + "\n" + proc.stderr).strip()
