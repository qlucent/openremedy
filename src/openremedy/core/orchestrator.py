"""End-to-end verification-gated remediation orchestrator."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from openremedy.core.codeowners import CodeOwnersMatcher
from openremedy.core.config import OpenRemedyConfig, SemverAction, classify_semver_bump
from openremedy.core.crown_jewels import CrownJewelAsset, match_crown_jewel
from openremedy.core.grouper import group_findings
from openremedy.core.impact import ImpactAnalyzer
from openremedy.core.models import (
    Domain,
    Finding,
    FixStrategy,
    FixUnit,
    PatchProposal,
    RemediationOutcome,
    Severity,
    TrajectoryRecord,
    TrajectoryStep,
)
from openremedy.core.ownership import AssetOwner, OwnershipResolver
from openremedy.core.poc_verifier import PoCVerifier, SecurityPoC
from openremedy.core.root_cause import analyze_root_causes
from openremedy.core.vex import VexStatement, apply_vex_filter
from openremedy.ecosystems.detector import detect_ecosystem
from openremedy.plugins.base import FixerPlugin, SandboxPlugin, SCMPlugin
from openremedy.telemetry.memory import FixMemoryStore
from openremedy.telemetry.trajectory import TrajectoryStore


@dataclass(slots=True)
class OrchestratorConfig:
    min_severity: Severity = Severity.MEDIUM
    max_retries: int = 2
    max_prs_per_run: int = 3
    dry_run: bool = True
    shadow_mode: bool = False
    draft_pr: bool = False
    skip_unfixed_packages: bool = True
    skip_unreachable: bool = False
    verify_poc: bool = False
    dedup_root_cause: bool = False
    rollup_low_risk: bool = False
    rollup_max_packages: int = 15


class RemediationOrchestrator:
    """Runs the deterministic-first -> LLM-fallback -> sandbox-verify -> PR -> trajectory loop."""

    def __init__(
        self,
        fixers: dict[str, FixerPlugin],
        sandbox: SandboxPlugin,
        scm: SCMPlugin,
        trajectory_store: TrajectoryStore | None = None,
        fix_memory: FixMemoryStore | None = None,
        vex_statements: list[VexStatement] | None = None,
        policy_config: OpenRemedyConfig | None = None,
        config: OrchestratorConfig | None = None,
        poc_provider: Callable[[FixUnit, Path], SecurityPoC | None] | None = None,
        ownership_resolver: OwnershipResolver | None = None,
        crown_jewels: list[CrownJewelAsset] | None = None,
    ) -> None:
        self.fixers = fixers
        self.sandbox = sandbox
        self.scm = scm
        self.trajectory_store = trajectory_store
        self.fix_memory = fix_memory
        self.vex_statements = vex_statements or []
        self.policy_config = policy_config or OpenRemedyConfig()
        self.config = config or OrchestratorConfig()
        self.poc_provider = poc_provider
        self.poc_verifier = PoCVerifier()
        self.ownership_resolver = ownership_resolver
        self.crown_jewels = crown_jewels or []
        self.impact_analyzer = ImpactAnalyzer()

    def plan(self, findings: list[Finding]) -> list[FixUnit]:
        filtered = apply_vex_filter(findings, self.vex_statements)
        return group_findings(
            filtered.active_findings,
            min_severity=self.config.min_severity,
            skip_unfixed_packages=self.config.skip_unfixed_packages,
            skip_unreachable=self.config.skip_unreachable,
            rollup_low_risk=self.config.rollup_low_risk or self.policy_config.rollup_low_risk,
            rollup_max_packages=self.config.rollup_max_packages or self.policy_config.rollup_max_packages,
        )

    def run(self, findings: list[Finding], workspace_dir: Path) -> list[RemediationOutcome]:
        vex_result = apply_vex_filter(findings, self.vex_statements)
        outcomes: list[RemediationOutcome] = []

        for sup in vex_result.suppressed:
            sup_unit = FixUnit(
                id=f"VEX-{sup.finding.id[:8].upper()}",
                repo_url=sup.finding.repo_url,
                domain=sup.finding.domain,
                findings=[sup.finding],
                recommended_strategy=FixStrategy.SUGGEST_ONLY,
                summary=f"Suppressed: {sup.finding.cve_id or sup.finding.rule_id or sup.finding.title}",
            )
            outcomes.append(
                RemediationOutcome(
                    fix_unit=sup_unit,
                    status="suppressed_vex",
                    message=sup.reason_summary,
                )
            )

        fix_units = group_findings(
            vex_result.active_findings,
            min_severity=self.config.min_severity,
            skip_unfixed_packages=self.config.skip_unfixed_packages,
            skip_unreachable=self.config.skip_unreachable,
            rollup_low_risk=self.config.rollup_low_risk or self.policy_config.rollup_low_risk,
            rollup_max_packages=self.config.rollup_max_packages or self.policy_config.rollup_max_packages,
        )
        if self.config.dedup_root_cause or self.policy_config.dedup_root_cause:
            fix_units, _ = analyze_root_causes(fix_units, workspace_dir)
        ecosystem_profile = detect_ecosystem(workspace_dir)
        codeowners = (
            CodeOwnersMatcher.from_repo(workspace_dir)
            if self.policy_config.auto_assign_codeowners
            else CodeOwnersMatcher([])
        )
        opened_count = 0

        for unit in fix_units:
            resolved_owner: AssetOwner | None = None
            if self.ownership_resolver is not None:
                first_img = next((f.image_ref for f in unit.findings if f.image_ref), "")
                resolved_owner = self.ownership_resolver.resolve(repo_url=unit.repo_url, image_ref=first_img)
                if not unit.reviewers and resolved_owner and resolved_owner.reviewers:
                    unit.reviewers = list(resolved_owner.reviewers)
            if not unit.reviewers and unit.target_files:
                unit.reviewers = codeowners.resolve_reviewers(unit.target_files)
            if opened_count >= self.config.max_prs_per_run:
                outcomes.append(
                    RemediationOutcome(
                        fix_unit=unit,
                        status="skipped",
                        message=f"PR cap reached ({self.config.max_prs_per_run} per run).",
                    )
                )
                continue

            outcome = self.remediate_unit(unit, workspace_dir, ecosystem_profile, owner=resolved_owner)
            if outcome.status in {"pr_opened", "dry_run_verified", "shadow_verified"}:
                opened_count += 1
            outcomes.append(outcome)

        return outcomes

    def remediate_unit(
        self,
        unit: FixUnit,
        workspace_dir: Path,
        ecosystem_profile: dict,
        owner: AssetOwner | None = None,
    ) -> RemediationOutcome:
        if unit.recommended_strategy == FixStrategy.SUGGEST_ONLY:
            return RemediationOutcome(
                fix_unit=unit,
                status="suggest_only",
                message="No automated fix strategy available; flagged for manual/VEX review.",
            )

        # Enforce blocked_paths policy-as-code rules
        blocked_hits = [p for p in unit.target_files if self.policy_config.is_path_blocked(p)]
        if blocked_hits:
            return RemediationOutcome(
                fix_unit=unit,
                status="skipped",
                message=f"Target path blocked by policy: {', '.join(blocked_hits)}",
            )

        # Enforce semver upgrade policy for package upgrades (e.g., auto-draft major bumps)
        effective_draft = self.config.draft_pr
        if unit.domain == Domain.PACKAGE:
            semver_action = self._resolve_semver_action(unit)
            if semver_action == SemverAction.SKIP:
                return RemediationOutcome(
                    fix_unit=unit,
                    status="skipped",
                    message="Skipped by semver upgrade policy.",
                )
            if semver_action == SemverAction.SUGGEST_ONLY:
                return RemediationOutcome(
                    fix_unit=unit,
                    status="suggest_only",
                    message="Semver upgrade policy requires manual review (suggest_only).",
                )
            if semver_action == SemverAction.DRAFT_PR:
                effective_draft = True

        fixer_chain = self._resolve_fixer_chain(unit)
        if not fixer_chain:
            return RemediationOutcome(
                fix_unit=unit,
                status="skipped",
                message=f"No configured fixer plugin available for strategy '{unit.recommended_strategy.value}'.",
            )

        last_patch: PatchProposal | None = None
        last_verification = None
        last_trajectory_id: str | None = None

        for fixer in fixer_chain:
            feedback: str | None = None
            max_attempts = 1 if fixer.name != "llm_agent" else (1 + self.config.max_retries)

            for attempt in range(1, max_attempts + 1):
                traj_id = f"TRJ-{uuid.uuid4().hex[:12]}"
                last_trajectory_id = traj_id
                steps: list[TrajectoryStep] = []

                patch = fixer.propose_fix(unit, workspace_dir, feedback=feedback)
                if patch is None:
                    steps.append(
                        TrajectoryStep(
                            step=1,
                            action=f"propose_fix:{fixer.name}",
                            input_summary=unit.summary,
                            output_summary="Fixer returned no candidate patch.",
                            passed=False,
                        )
                    )
                    self._record_trajectory(
                        TrajectoryRecord(
                            trajectory_id=traj_id,
                            fix_unit_id=unit.id,
                            domain=unit.domain,
                            ecosystem=str(ecosystem_profile.get("name", "unknown")),
                            fixer_used=fixer.name,
                            attempts=attempt,
                            steps=steps,
                            failure_reasons=["no_patch_generated"],
                        )
                    )
                    break  # Move to next fallback fixer in chain

                last_patch = patch
                steps.append(
                    TrajectoryStep(
                        step=1,
                        action=f"propose_fix:{fixer.name}",
                        input_summary=unit.summary,
                        output_summary=f"Generated patch ({len(patch.edits)} edit(s))",
                        passed=True,
                    )
                )

                verification = self.sandbox.verify(workspace_dir, unit, patch, ecosystem_profile)
                last_verification = verification
                steps.append(
                    TrajectoryStep(
                        step=2,
                        action=f"verify:{self.sandbox.name}",
                        input_summary=str(ecosystem_profile.get("name", "unknown")),
                        output_summary="PASS" if verification.passed else verification.feedback_summary[:500],
                        passed=verification.passed,
                    )
                )

                failure_reasons: list[str] = []
                if not verification.policy_passed:
                    failure_reasons.extend(verification.policy_violations)
                if not verification.build_passed:
                    failure_reasons.append("build_failed")
                if not verification.tests_passed:
                    failure_reasons.append("tests_failed")

                if verification.passed and self.config.verify_poc and unit.domain == Domain.CODE and self.poc_provider:
                    poc = self.poc_provider(unit, workspace_dir)
                    if poc is not None:
                        poc_res = self.poc_verifier.verify(workspace_dir, poc, patch)
                        steps.append(
                            TrajectoryStep(
                                step=3,
                                action="verify_poc",
                                input_summary=poc.test_path,
                                output_summary=(
                                    "PoC reproduced & blocked"
                                    if poc_res.passed
                                    else f"PoC failed (reproduced={poc_res.reproduced_vulnerable}, blocked={poc_res.blocked_after_patch})"
                                ),
                                passed=poc_res.passed,
                            )
                        )
                        if not poc_res.passed:
                            verification = verification.model_copy(
                                update={
                                    "passed": False,
                                    "tests_passed": False,
                                    "test_output": (
                                        f"{verification.test_output}\n[PoC Verification Failed]\n"
                                        f"{poc_res.post_patch_output or poc_res.pre_patch_output}"
                                    ).strip(),
                                }
                            )
                            last_verification = verification
                            failure_reasons.append("poc_verification_failed")

                if verification.passed:
                    impact = self.impact_analyzer.analyze(
                        workspace_dir=workspace_dir,
                        fix_unit=unit,
                        patch=patch,
                        verification=verification,
                        owner=owner,
                    )
                    patch = patch.model_copy(update={"impact": impact})
                    matched_jewel = match_crown_jewel(unit.repo_url, self.crown_jewels)
                    jewel_forces_draft = bool(
                        matched_jewel and matched_jewel.tier.is_crown_jewel and matched_jewel.require_draft_pr
                    )
                    unit_draft = (
                        effective_draft
                        or jewel_forces_draft
                        or self.policy_config.should_draft_for_impact(impact.risk_level)
                    )
                    if self.config.shadow_mode:
                        pr_url = None
                    else:
                        pr_url = self.scm.create_or_update_pr(
                            workspace_dir=workspace_dir,
                            fix_unit=unit,
                            patch=patch,
                            verification=verification,
                            draft=unit_draft,
                        )
                    self._record_trajectory(
                        TrajectoryRecord(
                            trajectory_id=traj_id,
                            fix_unit_id=unit.id,
                            domain=unit.domain,
                            ecosystem=str(ecosystem_profile.get("name", "unknown")),
                            fixer_used=fixer.name,
                            model_name=patch.model_name,
                            attempts=attempt,
                            steps=steps,
                            candidate_diff=patch.diff,
                            build_passed=verification.build_passed,
                            tests_passed=verification.tests_passed,
                            rescan_cleared=verification.rescan_cleared,
                            policy_guard_passed=verification.policy_passed,
                            pr_url=pr_url,
                            impact_risk=impact.risk_level.value,
                        )
                    )
                    if self.fix_memory is not None:
                        self.fix_memory.record_verified_patch(
                            fix_unit=unit,
                            patch=patch,
                            ecosystem=str(ecosystem_profile.get("name", "unknown")),
                        )
                    draft_suffix = " [DRAFT]" if unit_draft else ""
                    if self.config.shadow_mode:
                        status_str = "shadow_verified"
                        mode_note = " [SHADOW: 0 PRs opened]"
                    elif self.config.dry_run:
                        status_str = "dry_run_verified"
                        mode_note = ""
                    else:
                        status_str = "pr_opened"
                        mode_note = ""
                    return RemediationOutcome(
                        fix_unit=unit,
                        status=status_str,
                        patch=patch,
                        verification=verification,
                        impact=impact,
                        draft=unit_draft,
                        pr_url=pr_url,
                        trajectory_id=traj_id,
                        message=(
                            f"Verified via {fixer.name} (attempt {attempt}; "
                            f"risk={impact.risk_level.value.upper()}{draft_suffix}){mode_note}."
                        ),
                    )

                # Record failed attempt for DPO/GRPO learning and feed error back for retry
                self._record_trajectory(
                    TrajectoryRecord(
                        trajectory_id=traj_id,
                        fix_unit_id=unit.id,
                        domain=unit.domain,
                        ecosystem=str(ecosystem_profile.get("name", "unknown")),
                        fixer_used=fixer.name,
                        model_name=patch.model_name,
                        attempts=attempt,
                        steps=steps,
                        candidate_diff=patch.diff,
                        build_passed=verification.build_passed,
                        tests_passed=verification.tests_passed,
                        rescan_cleared=verification.rescan_cleared,
                        policy_guard_passed=verification.policy_passed,
                        failure_reasons=failure_reasons,
                    )
                )
                feedback = verification.feedback_summary

        return RemediationOutcome(
            fix_unit=unit,
            status="failed",
            patch=last_patch,
            verification=last_verification,
            trajectory_id=last_trajectory_id,
            message="All remediation attempts failed verification.",
        )

    def _resolve_fixer_chain(self, unit: FixUnit) -> list[FixerPlugin]:
        preferred = unit.recommended_strategy.value
        ordered_names = [preferred]
        # Deterministic-first fallback chain -> LLM agent if mechanical patch breaks build/tests
        if preferred != "llm_agent" and "llm_agent" in self.fixers:
            ordered_names.append("llm_agent")

        chain: list[FixerPlugin] = []
        for name in ordered_names:
            plugin = self.fixers.get(name)
            if plugin and plugin.can_handle(unit):
                chain.append(plugin)
        return chain

    def _resolve_semver_action(self, unit: FixUnit) -> SemverAction:
        bumps = {
            classify_semver_bump(f.installed_version, f.fixed_version)
            for f in unit.findings
            if f.fixed_version
        }
        if "major" in bumps:
            return self.policy_config.semver.major
        if "minor" in bumps:
            return self.policy_config.semver.minor
        return self.policy_config.semver.patch

    def _record_trajectory(self, record: TrajectoryRecord) -> None:
        if self.trajectory_store is not None:
            self.trajectory_store.record(record)
