"""Pre-flight environment diagnostics (`openremedy doctor`) for enterprise & local setups."""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path
from typing import Any

import httpx
from pydantic import BaseModel, Field

from openremedy.core.config import load_config
from openremedy.ecosystems.detector import detect_ecosystem

SCANNERS_TO_CHECK = ("trivy", "checkov", "semgrep", "osv-scanner", "gitleaks", "prowler", "spectral")
TOOLCHAINS_BY_ECOSYSTEM = {
    "python": ("pytest", "pip"),
    "node": ("node", "npm"),
    "go": ("go",),
    "java": ("mvn", "gradle"),
    "java-maven": ("mvn",),
    "java-gradle": ("gradle",),
    "dotnet": ("dotnet",),
    "rust": ("cargo",),
}


class DoctorCheck(BaseModel):
    category: str
    name: str
    status: str  # "ok" | "warn" | "fail"
    detail: str
    remediation: str | None = None


class DoctorReport(BaseModel):
    workspace: str
    checks: list[DoctorCheck] = Field(default_factory=list)

    @property
    def ok_count(self) -> int:
        return sum(1 for c in self.checks if c.status == "ok")

    @property
    def warn_count(self) -> int:
        return sum(1 for c in self.checks if c.status == "warn")

    @property
    def fail_count(self) -> int:
        return sum(1 for c in self.checks if c.status == "fail")

    @property
    def ready(self) -> bool:
        return self.fail_count == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "workspace": self.workspace,
            "ready": self.ready,
            "ok_count": self.ok_count,
            "warn_count": self.warn_count,
            "fail_count": self.fail_count,
            "checks": [c.model_dump() for c in self.checks],
        }


def run_doctor_checks(
    workspace_dir: Path,
    *,
    config_path: Path | None = None,
    llm_base_url: str | None = None,
    transport: httpx.BaseTransport | None = None,
) -> DoctorReport:
    """Validate runtime, config, corporate proxy/CA, SCM tokens, scanners, toolchains, and optional LLM."""
    checks: list[DoctorCheck] = []

    # 1. Python runtime
    py_ok = sys.version_info >= (3, 11)
    checks.append(
        DoctorCheck(
            category="runtime",
            name="python",
            status="ok" if py_ok else "fail",
            detail=f"Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
            remediation=None if py_ok else "Install Python 3.11+ to run OpenRemedy.",
        )
    )

    # 2. Policy config (`openremedy.yaml`)
    candidate_cfg = config_path or (workspace_dir / "openremedy.yaml")
    cfg = None
    if candidate_cfg.exists():
        try:
            cfg = load_config(candidate_cfg)
            checks.append(
                DoctorCheck(
                    category="config",
                    name="openremedy.yaml",
                    status="ok",
                    detail=f"Loaded {candidate_cfg} (min_severity={cfg.min_severity.value}, sinks={len(cfg.sinks)})",
                )
            )
        except Exception as exc:
            checks.append(
                DoctorCheck(
                    category="config",
                    name="openremedy.yaml",
                    status="fail",
                    detail=f"Invalid config: {exc}",
                    remediation="Fix YAML syntax or regenerate via `openremedy init --force`.",
                )
            )
    else:
        checks.append(
            DoctorCheck(
                category="config",
                name="openremedy.yaml",
                status="warn",
                detail=f"Not found at {candidate_cfg}; built-in defaults will be used.",
                remediation="Run `openremedy init --repo .` to bootstrap config and CI workflow.",
            )
        )

    # 3. Corporate proxy & Custom Root CA
    net_env = cfg.network.to_env_dict() if cfg is not None else {}
    ca_path = (
        (cfg.network.ca_bundle_path if cfg is not None else None)
        or os.environ.get("SSL_CERT_FILE")
        or os.environ.get("REQUESTS_CA_BUNDLE")
    )
    if ca_path:
        p = Path(ca_path)
        if p.is_file():
            checks.append(
                DoctorCheck(
                    category="network",
                    name="custom_ca_bundle",
                    status="ok",
                    detail=f"Custom Root CA readable at {p}",
                )
            )
        else:
            checks.append(
                DoctorCheck(
                    category="network",
                    name="custom_ca_bundle",
                    status="fail",
                    detail=f"Configured CA bundle does not exist: {p}",
                    remediation="Mount your corporate PEM CA bundle and update `network.ca_bundle_path` or `SSL_CERT_FILE`.",
                )
            )
    else:
        checks.append(
            DoctorCheck(
                category="network",
                name="custom_ca_bundle",
                status="ok",
                detail="Using system default trust store (no custom corporate CA configured).",
            )
        )

    https_proxy = net_env.get("HTTPS_PROXY") or os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
    checks.append(
        DoctorCheck(
            category="network",
            name="egress_proxy",
            status="ok",
            detail=f"Configured ({https_proxy})" if https_proxy else "Direct egress (no HTTPS_PROXY set)",
        )
    )

    # 4. Git & SCM auth
    git_bin = shutil.which("git")
    checks.append(
        DoctorCheck(
            category="scm",
            name="git",
            status="ok" if git_bin else "fail",
            detail=git_bin or "git executable not found on PATH",
            remediation=None if git_bin else "Install Git so OpenRemedy can branch, commit, and open PRs.",
        )
    )
    has_scm_token = bool(os.environ.get("GITHUB_TOKEN") or os.environ.get("GITLAB_TOKEN"))
    checks.append(
        DoctorCheck(
            category="scm",
            name="scm_credentials",
            status="ok" if has_scm_token else "warn",
            detail="GITHUB_TOKEN/GITLAB_TOKEN detected" if has_scm_token else "No GITHUB_TOKEN or GITLAB_TOKEN set (dry-run/shadow mode only)",
            remediation=None if has_scm_token else "Export GITHUB_TOKEN or GITLAB_TOKEN when ready to open real PRs.",
        )
    )

    # 5. Ecosystem & verification toolchain
    profile = detect_ecosystem(workspace_dir) if workspace_dir.exists() else {"ecosystem": "unknown"}
    eco = str(profile.get("ecosystem", "unknown"))
    expected_tools = TOOLCHAINS_BY_ECOSYSTEM.get(eco, ())
    found_tools = [t for t in expected_tools if shutil.which(t)]
    checks.append(
        DoctorCheck(
            category="ecosystem",
            name=f"stack:{eco}",
            status="ok" if (not expected_tools or found_tools) else "warn",
            detail=(
                f"Detected {eco}; available build/test tools: {', '.join(found_tools) or 'none'}"
                if expected_tools
                else f"Detected {eco}"
            ),
            remediation=(
                None
                if (not expected_tools or found_tools)
                else f"Install one of ({', '.join(expected_tools)}) for local sandbox verification."
            ),
        )
    )

    # 6. Installed scanners
    installed_scanners = [s for s in SCANNERS_TO_CHECK if shutil.which(s)]
    checks.append(
        DoctorCheck(
            category="scanners",
            name="cli_scanners",
            status="ok" if installed_scanners else "warn",
            detail=(
                f"Installed: {', '.join(installed_scanners)}"
                if installed_scanners
                else "No local scanner CLIs on PATH (fine if ingesting CI/commercial reports via --reports-dir, --ocsf, or --mapper)"
            ),
        )
    )

    # 7. Optional LLM endpoint connectivity
    if llm_base_url:
        endpoint = llm_base_url.rstrip("/") + "/models"
        try:
            with httpx.Client(transport=transport, timeout=5.0) as client:
                resp = client.get(endpoint)
                if resp.status_code < 400:
                    checks.append(
                        DoctorCheck(
                            category="llm",
                            name="llm_endpoint",
                            status="ok",
                            detail=f"Reachable ({resp.status_code}) at {endpoint}",
                        )
                    )
                else:
                    checks.append(
                        DoctorCheck(
                            category="llm",
                            name="llm_endpoint",
                            status="fail",
                            detail=f"HTTP {resp.status_code} from {endpoint}",
                            remediation="Verify --llm-base-url, API key, proxy, and custom CA bundle.",
                        )
                    )
        except Exception as exc:
            checks.append(
                DoctorCheck(
                    category="llm",
                    name="llm_endpoint",
                    status="fail",
                    detail=f"Connection error to {endpoint}: {exc}",
                    remediation="Ensure Ollama/vLLM/gateway is running and reachable through your proxy/CA.",
                )
            )

    return DoctorReport(workspace=str(workspace_dir), checks=checks)
