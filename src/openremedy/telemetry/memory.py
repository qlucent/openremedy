"""Lightweight, zero-infrastructure Fix-Memory RAG store for few-shot security remediation."""

from __future__ import annotations

import hashlib
import re
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, Field

from openremedy.core.models import Domain, FixUnit, PatchProposal
from openremedy.core.redactor import SecretRedactor
from openremedy.telemetry.trajectory import TrajectoryStore

_TOKEN_RE = re.compile(r"[a-z0-9_/-]{3,}")


class FixMemoryEntry(BaseModel):
    id: str = ""
    domain: Domain
    ecosystem: str = "unknown"
    rule_ids: list[str] = Field(default_factory=list)
    cwe_ids: list[str] = Field(default_factory=list)
    summary: str
    rationale: str = ""
    accepted_diff: str
    source: str = "verified_run"
    created_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())

    def model_post_init(self, __context: object) -> None:
        if not self.id:
            raw = f"{self.domain.value}|{self.ecosystem}|{','.join(sorted(self.rule_ids))}|{self.accepted_diff}"
            self.id = "MEM-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12].upper()


class FixMemoryStore:
    """Stores verified fixes in JSONL and retrieves top-K relevant examples for LLM prompting."""

    def __init__(self, path: Path, redactor: SecretRedactor | None = None) -> None:
        self.path = path
        self.redactor = redactor or SecretRedactor(redact_pii=True)

    def load_all(self) -> list[FixMemoryEntry]:
        if not self.path.exists():
            return []
        entries: list[FixMemoryEntry] = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                entries.append(FixMemoryEntry.model_validate_json(line))
        return entries

    def add(self, entry: FixMemoryEntry) -> bool:
        """Append a redacted verified fix entry if its content hash is not already present."""
        sanitized = entry.model_copy(
            update={
                "summary": self.redactor.redact(entry.summary).redacted_text,
                "rationale": self.redactor.redact(entry.rationale).redacted_text,
                "accepted_diff": self.redactor.redact(entry.accepted_diff).redacted_text,
            }
        )
        existing_ids = {e.id for e in self.load_all()}
        if sanitized.id in existing_ids:
            return False
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(sanitized.model_dump_json() + "\n")
        except PermissionError:
            fallback = Path(tempfile.gettempdir()) / "openremedy" / self.path.name
            fallback.parent.mkdir(parents=True, exist_ok=True)
            self.path = fallback
            with fallback.open("a", encoding="utf-8") as fh:
                fh.write(sanitized.model_dump_json() + "\n")
        return True

    def record_verified_patch(
        self,
        fix_unit: FixUnit,
        patch: PatchProposal,
        ecosystem: str,
        source: str = "verified_run",
    ) -> bool:
        rule_ids = sorted({f.rule_id for f in fix_unit.findings if f.rule_id})
        cwe_ids = sorted({c for f in fix_unit.findings for c in f.cwe_ids})
        entry = FixMemoryEntry(
            domain=fix_unit.domain,
            ecosystem=ecosystem,
            rule_ids=rule_ids,
            cwe_ids=cwe_ids,
            summary=patch.summary or fix_unit.summary,
            rationale=patch.rationale,
            accepted_diff=patch.diff,
            source=source,
        )
        return self.add(entry)

    def sync_from_trajectories(self, trajectory_store: TrajectoryStore) -> int:
        """Import all verified passing trajectories into Fix-Memory."""
        added = 0
        for rec in trajectory_store.load_all():
            is_verified = rec.build_passed and rec.tests_passed and rec.policy_guard_passed
            diff = rec.final_merged_diff or rec.candidate_diff
            if not is_verified or not diff:
                continue
            entry = FixMemoryEntry(
                domain=rec.domain,
                ecosystem=rec.ecosystem,
                summary=f"Verified fix for {rec.fix_unit_id} ({rec.fixer_used})",
                accepted_diff=diff,
                source=rec.pr_outcome or "verified_trajectory",
            )
            if self.add(entry):
                added += 1
        return added

    def search_for_unit(
        self,
        fix_unit: FixUnit,
        ecosystem: str | None = None,
        top_k: int = 3,
    ) -> list[FixMemoryEntry]:
        rule_ids = {f.rule_id.lower() for f in fix_unit.findings if f.rule_id}
        cwe_ids = {c.upper() for f in fix_unit.findings for c in f.cwe_ids}
        query_text = " ".join(
            [fix_unit.summary, *(f.title for f in fix_unit.findings), *fix_unit.target_files]
        )
        return self.search(
            domain=fix_unit.domain,
            ecosystem=ecosystem,
            rule_ids=rule_ids,
            cwe_ids=cwe_ids,
            query_text=query_text,
            top_k=top_k,
        )

    def search(
        self,
        domain: Domain | None = None,
        ecosystem: str | None = None,
        rule_ids: set[str] | None = None,
        cwe_ids: set[str] | None = None,
        query_text: str = "",
        top_k: int = 3,
    ) -> list[FixMemoryEntry]:
        entries = self.load_all()
        if not entries:
            return []

        norm_rules = {r.lower() for r in (rule_ids or set())}
        norm_cwes = {c.upper() for c in (cwe_ids or set())}
        query_tokens = _tokenize(query_text)
        eco_lower = (ecosystem or "").lower()

        scored: list[tuple[float, FixMemoryEntry]] = []
        for entry in entries:
            score = 0.0
            entry_rules = {r.lower() for r in entry.rule_ids}
            entry_cwes = {c.upper() for c in entry.cwe_ids}

            if norm_rules and (norm_rules & entry_rules):
                score += 6.0 * len(norm_rules & entry_rules)
            if norm_cwes and (norm_cwes & entry_cwes):
                score += 3.5 * len(norm_cwes & entry_cwes)
            if eco_lower and entry.ecosystem.lower() == eco_lower:
                score += 2.0
            if domain and entry.domain == domain:
                score += 1.0

            if query_tokens:
                entry_tokens = _tokenize(f"{entry.summary} {entry.rationale} {entry.accepted_diff[:400]}")
                overlap = len(query_tokens & entry_tokens)
                if overlap:
                    score += min(overlap * 0.4, 2.5)

            if score > 0.0:
                scored.append((score, entry))

        scored.sort(key=lambda pair: (-pair[0], pair[1].id))
        return [entry for _, entry in scored[:top_k]]

    @staticmethod
    def format_for_prompt(entries: list[FixMemoryEntry], max_diff_chars: int = 1200) -> str:
        if not entries:
            return ""
        blocks: list[str] = []
        for idx, entry in enumerate(entries, start=1):
            meta = ", ".join(filter(None, [entry.ecosystem, *entry.rule_ids, *entry.cwe_ids]))
            diff_preview = entry.accepted_diff[:max_diff_chars]
            blocks.append(
                f"--- Reference Fix #{idx} ({meta or entry.domain.value}) ---\n"
                f"Summary: {entry.summary}\n"
                f"Rationale: {entry.rationale or 'Verified patch'}\n"
                f"Diff:\n{diff_preview}"
            )
        return (
            "\nVERIFIED REFERENCE FIXES FROM PAST REMEDIATIONS "
            "(follow similar secure patterns where applicable):\n"
            + "\n\n".join(blocks)
            + "\n"
        )


def _tokenize(text: str) -> set[str]:
    return set(_TOKEN_RE.findall(text.lower()))
