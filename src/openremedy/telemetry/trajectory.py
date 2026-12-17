"""JSONL trajectory logger and dataset exporter for SFT, DPO, and RLVR/GRPO fine-tuning."""

from __future__ import annotations

import json
from pathlib import Path

from openremedy.core.models import TrajectoryRecord
from openremedy.core.redactor import SecretRedactor


class TrajectoryStore:
    """Appends redacted remediation trajectories to JSONL and exports training datasets."""

    def __init__(self, path: Path, redactor: SecretRedactor | None = None) -> None:
        self.path = path
        self.redactor = redactor or SecretRedactor(redact_pii=True)

    def record(self, trajectory: TrajectoryRecord) -> None:
        sanitized = self._sanitize(trajectory)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(sanitized.model_dump_json() + "\n")

    def rewrite_all(self, records: list[TrajectoryRecord]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("w", encoding="utf-8") as fh:
            for rec in records:
                fh.write(self._sanitize(rec).model_dump_json() + "\n")

    def _sanitize(self, rec: TrajectoryRecord) -> TrajectoryRecord:
        r = self.redactor
        sanitized_steps = [
            step.model_copy(
                update={
                    "input_summary": r.redact(step.input_summary).redacted_text,
                    "output_summary": r.redact(step.output_summary).redacted_text,
                }
            )
            for step in rec.steps
        ]
        return rec.model_copy(
            update={
                "steps": sanitized_steps,
                "candidate_diff": r.redact(rec.candidate_diff).redacted_text,
                "final_merged_diff": (
                    r.redact(rec.final_merged_diff).redacted_text
                    if rec.final_merged_diff is not None
                    else None
                ),
                "failure_reasons": [r.redact(item).redacted_text for item in rec.failure_reasons],
                "review_comments": [r.redact(item).redacted_text for item in rec.review_comments],
            }
        )

    def load_all(self) -> list[TrajectoryRecord]:
        if not self.path.exists():
            return []
        records: list[TrajectoryRecord] = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                records.append(TrajectoryRecord.model_validate_json(line))
        return records

    def export_sft_jsonl(self, output_path: Path) -> int:
        """Export verified passing (or human-merged) trajectories for LoRA SFT."""
        records = self.load_all()
        output_path.parent.mkdir(parents=True, exist_ok=True)
        count = 0
        with output_path.open("w", encoding="utf-8") as fh:
            for rec in records:
                is_verified = rec.build_passed and rec.tests_passed and rec.policy_guard_passed
                diff = rec.final_merged_diff or rec.candidate_diff
                if not is_verified or not diff:
                    continue
                sample = {
                    "trajectory_id": rec.trajectory_id,
                    "fix_unit_id": rec.fix_unit_id,
                    "domain": rec.domain.value,
                    "ecosystem": rec.ecosystem,
                    "fixer_used": rec.fixer_used,
                    "accepted_diff": diff,
                    "pr_outcome": rec.pr_outcome or "verified_local",
                }
                fh.write(json.dumps(sample) + "\n")
                count += 1
        return count

    def export_dpo_pairs_jsonl(self, output_path: Path) -> int:
        """Export (chosen, rejected) diff pairs grouped by fix_unit_id for DPO/ORPO/KTO."""
        records = self.load_all()
        by_unit: dict[str, list[TrajectoryRecord]] = {}
        for rec in records:
            by_unit.setdefault(rec.fix_unit_id, []).append(rec)

        output_path.parent.mkdir(parents=True, exist_ok=True)
        count = 0
        with output_path.open("w", encoding="utf-8") as fh:
            for unit_id, runs in by_unit.items():
                # 1. Human-edited merged PRs directly form high-signal DPO pairs
                human_edited = [
                    r for r in runs
                    if r.pr_outcome == "merged_with_edits"
                    and r.final_merged_diff
                    and r.candidate_diff
                    and r.final_merged_diff.strip() != r.candidate_diff.strip()
                ]
                for rec in human_edited:
                    pair = {
                        "fix_unit_id": unit_id,
                        "domain": rec.domain.value,
                        "ecosystem": rec.ecosystem,
                        "chosen": rec.final_merged_diff,
                        "rejected": rec.candidate_diff,
                        "rejected_reasons": rec.review_comments or ["human_edited_pr"],
                    }
                    fh.write(json.dumps(pair) + "\n")
                    count += 1
                if human_edited:
                    continue

                # 2. Automated retry failure vs. verified pass
                chosen = [
                    r for r in runs
                    if r.build_passed and r.tests_passed and r.policy_guard_passed and r.candidate_diff
                ]
                rejected = [
                    r for r in runs
                    if (not (r.build_passed and r.tests_passed and r.policy_guard_passed))
                    and r.candidate_diff
                ]
                if not chosen or not rejected:
                    continue
                pair = {
                    "fix_unit_id": unit_id,
                    "domain": chosen[0].domain.value,
                    "ecosystem": chosen[0].ecosystem,
                    "chosen": chosen[-1].final_merged_diff or chosen[-1].candidate_diff,
                    "rejected": rejected[0].candidate_diff,
                    "rejected_reasons": rejected[0].failure_reasons,
                }
                fh.write(json.dumps(pair) + "\n")
                count += 1
        return count
