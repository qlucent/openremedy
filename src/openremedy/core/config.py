"""Policy-as-Code configuration (`openremedy.yaml`) and Semver bump classification."""

from __future__ import annotations

import fnmatch
import re
from enum import StrEnum
from pathlib import Path

import yaml
from pydantic import BaseModel, Field

from openremedy.core.models import ImpactRisk, Severity
from openremedy.core.policy import DEFAULT_FORBIDDEN_FILES, PolicyConfig
from openremedy.core.sla import SlaPolicy
from openremedy.telemetry.sinks import EventSinkConfig

_SEMVER_RE = re.compile(r"^[v^~>=<\s]*(\d+)(?:\.(\d+))?(?:\.(\d+))?")


class SemverAction(StrEnum):
    OPEN_PR = "open_pr"
    DRAFT_PR = "draft_pr"
    SUGGEST_ONLY = "suggest_only"
    SKIP = "skip"


class SemverPolicy(BaseModel):
    patch: SemverAction = SemverAction.OPEN_PR
    minor: SemverAction = SemverAction.OPEN_PR
    major: SemverAction = SemverAction.DRAFT_PR


class OwnershipConfig(BaseModel):
    backstage_catalogs: list[str] = Field(default_factory=list)
    asset_map: str | None = None


class NotificationsConfig(BaseModel):
    slack_webhook_env: str = "SLACK_WEBHOOK_URL"
    slack_channel: str | None = None
    teams_webhook_env: str = "TEAMS_WEBHOOK_URL"
    jira_url: str | None = None
    jira_project: str | None = None
    jira_email: str | None = None
    jira_token_env: str = "JIRA_API_TOKEN"
    servicenow_url: str | None = None
    servicenow_table: str = "incident"
    servicenow_group: str | None = None
    servicenow_token_env: str = "SERVICENOW_API_TOKEN"
    pagerduty_routing_key_env: str = "PAGERDUTY_ROUTING_KEY"


class NetworkConfig(BaseModel):
    """Corporate proxy, custom Root CA bundle, and private package registry settings."""

    http_proxy: str | None = None
    https_proxy: str | None = None
    no_proxy: str | None = None
    ca_bundle_path: str | None = None
    private_registries: dict[str, str] = Field(default_factory=dict)

    def to_env_dict(self) -> dict[str, str]:
        """Translate network/proxy/CA settings into standard cross-language environment variables."""
        env: dict[str, str] = {}
        if self.http_proxy:
            env["HTTP_PROXY"] = self.http_proxy
            env["http_proxy"] = self.http_proxy
        if self.https_proxy:
            env["HTTPS_PROXY"] = self.https_proxy
            env["https_proxy"] = self.https_proxy
        if self.no_proxy:
            env["NO_PROXY"] = self.no_proxy
            env["no_proxy"] = self.no_proxy
        if self.ca_bundle_path:
            env["SSL_CERT_FILE"] = self.ca_bundle_path
            env["REQUESTS_CA_BUNDLE"] = self.ca_bundle_path
            env["CURL_CA_BUNDLE"] = self.ca_bundle_path
            env["NODE_EXTRA_CA_CERTS"] = self.ca_bundle_path
        reg_map = {
            "pypi_index_url": "PIP_INDEX_URL",
            "npm_registry": "NPM_CONFIG_REGISTRY",
            "goproxy": "GOPROXY",
            "nuget_source": "NUGET_SOURCE",
        }
        for key, value in self.private_registries.items():
            if not value:
                continue
            env_name = reg_map.get(key.lower(), key.upper())
            env[env_name] = value
        return env

    def apply_to_process(self) -> dict[str, str]:
        """Apply configured network env vars into the current process (without clobbering unset keys)."""
        import os

        applied = self.to_env_dict()
        for k, v in applied.items():
            os.environ[k] = v
        return applied


class OpenRemedyConfig(BaseModel):
    """Declarative Policy-as-Code schema loaded from `openremedy.yaml`."""

    min_severity: Severity = Severity.MEDIUM
    max_prs_per_run: int = 3
    max_retries: int = 2
    max_diff_lines: int = 250
    max_changed_files: int = 10
    skip_unfixed_packages: bool = True
    skip_unreachable: bool = False
    block_hardcoded_secrets: bool = True
    blocked_paths: list[str] = Field(default_factory=list)
    allowed_file_prefixes: list[str] = Field(default_factory=list)
    semver: SemverPolicy = Field(default_factory=SemverPolicy)
    auto_draft_min_risk: ImpactRisk | None = ImpactRisk.MEDIUM
    auto_assign_codeowners: bool = True
    ownership: OwnershipConfig = Field(default_factory=OwnershipConfig)
    notifications: NotificationsConfig = Field(default_factory=NotificationsConfig)
    sla: SlaPolicy = Field(default_factory=SlaPolicy)
    waivers_file: str | None = None
    crown_jewels_file: str | None = None
    rollup_low_risk: bool = False
    rollup_max_packages: int = 15
    dedup_root_cause: bool = False
    runtime_context: str | None = None
    sinks: list[EventSinkConfig] = Field(default_factory=list)
    network: NetworkConfig = Field(default_factory=NetworkConfig)

    def should_draft_for_impact(self, risk: ImpactRisk) -> bool:
        """Return True when a PR's blast radius risk meets or exceeds `auto_draft_min_risk`."""
        if self.auto_draft_min_risk is None:
            return False
        return risk.rank >= self.auto_draft_min_risk.rank

    def to_policy_config(self) -> PolicyConfig:
        return PolicyConfig(
            max_diff_lines=self.max_diff_lines,
            max_changed_files=self.max_changed_files,
            max_open_prs_per_repo=self.max_prs_per_run,
            block_hardcoded_secrets=self.block_hardcoded_secrets,
            forbidden_files=DEFAULT_FORBIDDEN_FILES,
            allowed_file_prefixes=list(self.allowed_file_prefixes),
        )

    def is_path_blocked(self, rel_path: str) -> bool:
        norm = rel_path.replace("\\", "/")
        while norm.startswith("./"):
            norm = norm[2:]
        norm = norm.lstrip("/")
        return any(fnmatch.fnmatch(norm, pat) for pat in self.blocked_paths)


def load_config(
    config_path: Path | None = None,
    workspace_dir: Path | None = None,
) -> OpenRemedyConfig:
    """Load OpenRemedyConfig from explicit path, `<workspace>/openremedy.yaml`, or defaults."""
    candidate = config_path
    if candidate is None and workspace_dir is not None:
        default_file = workspace_dir / "openremedy.yaml"
        if default_file.exists():
            candidate = default_file

    if candidate is None or not candidate.exists():
        return OpenRemedyConfig()

    raw = yaml.safe_load(candidate.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        return OpenRemedyConfig()
    return OpenRemedyConfig.model_validate(raw)


def parse_semver_tuple(version: str | None) -> tuple[int, int, int] | None:
    if not version:
        return None
    match = _SEMVER_RE.match(version.strip())
    if not match:
        return None
    major = int(match.group(1))
    minor = int(match.group(2) or 0)
    patch = int(match.group(3) or 0)
    return (major, minor, patch)


def classify_semver_bump(installed: str | None, fixed: str | None) -> str:
    """Classify a dependency version change as 'major', 'minor', 'patch', or 'unknown'."""
    old = parse_semver_tuple(installed)
    new = parse_semver_tuple(fixed)
    if old is None or new is None:
        return "unknown"
    if new[0] > old[0]:
        return "major"
    if new[1] > old[1]:
        return "minor"
    if new[2] > old[2]:
        return "patch"
    return "patch"
