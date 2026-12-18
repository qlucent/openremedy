"""Canonical data models for OpenRemedy."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class Domain(StrEnum):
    PACKAGE = "package"
    CONTAINER = "container"
    CODE = "code"
    IAC = "iac"
    CLOUD = "cloud"
    API = "api"
    CICD = "cicd"
    SECRETS = "secrets"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.UNKNOWN: 0,
        }[self]


class FixStrategy(StrEnum):
    DETERMINISTIC_BUMP = "deterministic_bump"
    DOCKERFILE_FIX = "dockerfile_fix"
    IAC_FIX = "iac_fix"
    SEMGREP_AUTOFIX = "semgrep_autofix"
    OPENREWRITE = "openrewrite"
    RENOVATE = "renovate"
    COPACETIC = "copacetic"
    LLM_AGENT = "llm_agent"
    SUGGEST_ONLY = "suggest_only"


class ImpactRisk(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {
            ImpactRisk.LOW: 1,
            ImpactRisk.MEDIUM: 2,
            ImpactRisk.HIGH: 3,
            ImpactRisk.CRITICAL: 4,
        }[self]


class ImpactReport(BaseModel):
    """Pre-PR blast radius, dependency graph, runtime risk, and developer review checklist."""

    risk_level: ImpactRisk = ImpactRisk.LOW
    summary: str = ""
    change_type: str = ""
    dependency_type: str = ""  # "direct" | "transitive" | ""
    semver_bump: str = ""  # "patch" | "minor" | "major" | ""
    parent_dependencies: list[str] = Field(default_factory=list)
    peer_conflicts: list[str] = Field(default_factory=list)
    code_call_sites: list[str] = Field(default_factory=list)
    downstream_modules: list[str] = Field(default_factory=list)
    sibling_manifests: list[str] = Field(default_factory=list)
    modified_symbols: list[str] = Field(default_factory=list)
    runtime_warnings: list[str] = Field(default_factory=list)
    related_infra_refs: list[str] = Field(default_factory=list)
    downstream_services: list[str] = Field(default_factory=list)
    verified_checks: list[str] = Field(default_factory=list)
    blind_spots: list[str] = Field(default_factory=list)
    review_checklist: list[str] = Field(default_factory=list)


class CodeLocation(BaseModel):
    file_path: str
    start_line: int | None = None
    end_line: int | None = None
    snippet: str | None = None
    dataflow_steps: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    """Canonical normalized vulnerability finding across any scanner."""

    id: str = ""
    scanner: str
    domain: Domain
    severity: Severity = Severity.UNKNOWN
    cve_id: str | None = None
    cwe_ids: list[str] = Field(default_factory=list)
    rule_id: str | None = None
    title: str
    description: str = ""
    repo_url: str = ""
    commit_sha: str | None = None
    # Package / container fields
    package_name: str | None = None
    installed_version: str | None = None
    fixed_version: str | None = None
    ecosystem: str | None = None
    manifest_path: str | None = None
    image_ref: str | None = None
    # Code / SAST fields
    location: CodeLocation | None = None
    # Risk enrichment (e.g., Wiz, EPSS, CISA KEV, static reachability)
    is_kev: bool = False
    epss_score: float | None = None
    runtime_exposed: bool = False
    reachable: bool | None = None
    raw_metadata: dict[str, Any] = Field(default_factory=dict)

    def model_post_init(self, __context: Any) -> None:
        if not self.id:
            self.id = self.compute_fingerprint()

    def compute_fingerprint(self) -> str:
        target = (
            self.package_name
            or (self.location.file_path if self.location else "")
            or self.image_ref
            or ""
        )
        line = str(self.location.start_line) if self.location and self.location.start_line else ""
        key = "|".join(
            [
                self.domain.value,
                self.cve_id or self.rule_id or self.title,
                target,
                line,
                self.manifest_path or "",
            ]
        )
        return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


class FixUnit(BaseModel):
    """A grouped, actionable remediation unit corresponding to one PR."""

    id: str
    repo_url: str
    domain: Domain
    findings: list[Finding]
    recommended_strategy: FixStrategy
    target_files: list[str] = Field(default_factory=list)
    priority_score: float = 0.0
    summary: str = ""
    reviewers: list[str] = Field(default_factory=list)

    @property
    def max_severity(self) -> Severity:
        if not self.findings:
            return Severity.UNKNOWN
        return max(self.findings, key=lambda f: f.severity.rank).severity


class FileEdit(BaseModel):
    file_path: str
    original_content: str
    new_content: str


class PatchProposal(BaseModel):
    fix_unit_id: str
    fixer_name: str
    summary: str
    diff: str
    edits: list[FileEdit] = Field(default_factory=list)
    rationale: str = ""
    rollback_notes: str = "Revert this pull request commit."
    model_name: str | None = None
    confidence: float = 0.8
    impact: ImpactReport | None = None


class PolicyCheckResult(BaseModel):
    passed: bool
    violations: list[str] = Field(default_factory=list)
    changed_files: list[str] = Field(default_factory=list)
    added_lines: int = 0
    removed_lines: int = 0


class VerificationResult(BaseModel):
    passed: bool
    build_passed: bool = False
    tests_passed: bool = False
    rescan_cleared: bool = False
    policy_passed: bool = False
    build_output: str = ""
    test_output: str = ""
    rescan_output: str = ""
    policy_violations: list[str] = Field(default_factory=list)
    duration_seconds: float = 0.0

    @property
    def feedback_summary(self) -> str:
        parts: list[str] = []
        if not self.policy_passed and self.policy_violations:
            parts.append("POLICY VIOLATIONS:\n" + "\n".join(f"- {v}" for v in self.policy_violations))
        if not self.build_passed and self.build_output:
            parts.append(f"BUILD FAILURE:\n{self.build_output[-2000:]}")
        if not self.tests_passed and self.test_output:
            parts.append(f"TEST FAILURE:\n{self.test_output[-2000:]}")
        if not self.rescan_cleared and self.rescan_output:
            parts.append(f"RESCAN STILL DETECTED VULNERABILITY:\n{self.rescan_output[-2000:]}")
        return "\n\n".join(parts)


class TrajectoryStep(BaseModel):
    step: int
    action: str
    input_summary: str
    output_summary: str
    passed: bool
    timestamp: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())


class TrajectoryRecord(BaseModel):
    """Structured execution record for evals, RAG fix memory, and LoRA/DPO/GRPO fine-tuning."""

    trajectory_id: str
    fix_unit_id: str
    domain: Domain
    ecosystem: str
    fixer_used: str
    model_name: str | None = None
    prompt_hash: str | None = None
    attempts: int = 1
    steps: list[TrajectoryStep] = Field(default_factory=list)
    candidate_diff: str = ""
    # Verifiable automated rewards (RLVR / GRPO)
    build_passed: bool = False
    tests_passed: bool = False
    rescan_cleared: bool = False
    policy_guard_passed: bool = False
    failure_reasons: list[str] = Field(default_factory=list)
    # Human-in-the-loop PR feedback (SFT / DPO)
    pr_url: str | None = None
    pr_outcome: str | None = None
    impact_risk: str | None = None
    final_merged_diff: str | None = None
    review_comments: list[str] = Field(default_factory=list)
    created_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())


class RemediationOutcome(BaseModel):
    fix_unit: FixUnit
    status: str  # "pr_opened" | "dry_run_verified" | "suggest_only" | "failed" | "skipped"
    patch: PatchProposal | None = None
    verification: VerificationResult | None = None
    impact: ImpactReport | None = None
    draft: bool = False
    pr_url: str | None = None
    trajectory_id: str | None = None
    message: str = ""
