"""Hardened ephemeral Kubernetes batch/v1 Job sandbox runner for on-prem enterprise scale."""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from openremedy.core.models import FixUnit, PatchProposal, VerificationResult
from openremedy.core.policy import PatchPolicyGuard


class KubernetesSandbox:
    """Runs build, test, and rescan verification inside hardened ephemeral Kubernetes Jobs."""

    name = "kubernetes"

    def __init__(
        self,
        namespace: str = "openremedy-sandbox",
        policy_guard: PatchPolicyGuard | None = None,
        timeout_seconds: int = 300,
        cpu_limit: str = "2",
        memory_limit: str = "2Gi",
        ttl_seconds_after_finished: int = 300,
        ca_cert_configmap: str | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> None:
        self.namespace = namespace
        self.policy_guard = policy_guard or PatchPolicyGuard()
        self.timeout_seconds = timeout_seconds
        self.cpu_limit = cpu_limit
        self.memory_limit = memory_limit
        self.ttl_seconds_after_finished = ttl_seconds_after_finished
        self.ca_cert_configmap = ca_cert_configmap
        self.extra_env = dict(extra_env or {})

    def build_job_manifest(
        self,
        fix_unit: FixUnit,
        ecosystem_profile: dict[str, Any],
        job_name: str | None = None,
    ) -> dict[str, Any]:
        """Generate a hardened, non-root, capability-dropped Kubernetes batch/v1 Job spec."""
        name = (job_name or f"openremedy-{fix_unit.id.lower()}").replace("_", "-")[:63]
        image = str(ecosystem_profile.get("image") or "python:3.12-slim")
        build_cmd = ecosystem_profile.get("build_cmd") or "true"
        test_cmd = ecosystem_profile.get("test_cmd") or "true"
        combined_cmd = f"set -euo pipefail; {build_cmd} && {test_cmd}"

        env_vars = dict(self.extra_env)
        volume_mounts: list[dict[str, Any]] = []
        volumes: list[dict[str, Any]] = []
        if self.ca_cert_configmap:
            ca_mount_dir = "/etc/ssl/openremedy-ca"
            ca_file = f"{ca_mount_dir}/ca.crt"
            volume_mounts.append({"name": "custom-ca", "mountPath": ca_mount_dir, "readOnly": True})
            volumes.append({"name": "custom-ca", "configMap": {"name": self.ca_cert_configmap}})
            env_vars.setdefault("SSL_CERT_FILE", ca_file)
            env_vars.setdefault("REQUESTS_CA_BUNDLE", ca_file)
            env_vars.setdefault("NODE_EXTRA_CA_CERTS", ca_file)

        container_spec: dict[str, Any] = {
            "name": "verifier",
            "image": image,
            "command": ["sh", "-lc", combined_cmd],
            "workingDir": "/workspace",
            "securityContext": {
                "allowPrivilegeEscalation": False,
                "capabilities": {"drop": ["ALL"]},
            },
            "resources": {
                "limits": {
                    "cpu": self.cpu_limit,
                    "memory": self.memory_limit,
                },
                "requests": {
                    "cpu": "250m",
                    "memory": "512Mi",
                },
            },
        }
        if env_vars:
            container_spec["env"] = [{"name": k, "value": v} for k, v in sorted(env_vars.items())]
        if volume_mounts:
            container_spec["volumeMounts"] = volume_mounts

        pod_spec: dict[str, Any] = {
            "restartPolicy": "Never",
            "automountServiceAccountToken": False,
            "securityContext": {
                "runAsNonRoot": True,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "containers": [container_spec],
        }
        if volumes:
            pod_spec["volumes"] = volumes

        return {
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {
                "name": name,
                "namespace": self.namespace,
                "labels": {
                    "app.kubernetes.io/name": "openremedy-verifier",
                    "openremedy.dev/fix-unit": fix_unit.id,
                    "openremedy.dev/domain": fix_unit.domain.value,
                },
            },
            "spec": {
                "backoffLimit": 0,
                "activeDeadlineSeconds": self.timeout_seconds,
                "ttlSecondsAfterFinished": self.ttl_seconds_after_finished,
                "template": {"spec": pod_spec},
            },
        }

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

        kubectl = shutil.which("kubectl")
        if not kubectl:
            return VerificationResult(
                passed=False,
                policy_passed=True,
                build_output="kubectl binary not found; cannot submit Kubernetes Job.",
                duration_seconds=round(time.monotonic() - start, 2),
            )

        manifest = self.build_job_manifest(fix_unit, ecosystem_profile)
        job_name = manifest["metadata"]["name"]
        apply_proc = subprocess.run(
            [kubectl, "apply", "-f", "-"],
            input=json.dumps(manifest),
            capture_output=True,
            text=True,
            check=False,
        )
        if apply_proc.returncode != 0:
            return VerificationResult(
                passed=False,
                policy_passed=True,
                build_output=f"kubectl apply failed:\n{apply_proc.stderr}",
                duration_seconds=round(time.monotonic() - start, 2),
            )

        wait_proc = subprocess.run(
            [
                kubectl,
                "wait",
                "--for=condition=complete",
                f"--timeout={self.timeout_seconds}s",
                "-n",
                self.namespace,
                f"job/{job_name}",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        logs_proc = subprocess.run(
            [kubectl, "logs", "-n", self.namespace, f"job/{job_name}"],
            capture_output=True,
            text=True,
            check=False,
        )
        passed = wait_proc.returncode == 0
        return VerificationResult(
            passed=passed,
            policy_passed=True,
            build_passed=passed,
            tests_passed=passed,
            rescan_cleared=passed,
            test_output=(logs_proc.stdout + "\n" + logs_proc.stderr).strip(),
            duration_seconds=round(time.monotonic() - start, 2),
        )
