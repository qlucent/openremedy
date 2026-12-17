"""Deterministic Semgrep Autofix plugin (applies Semgrep autofix hints before LLM fallback)."""

from __future__ import annotations

from pathlib import Path

from openremedy.core.models import Domain, FileEdit, FixUnit, PatchProposal
from openremedy.plugins.fixers.deterministic import make_unified_diff


class SemgrepAutofixFixer:
    """Applies verified Semgrep `extra.fix` suggestions deterministically with zero LLM tokens."""

    name = "semgrep_autofix"

    def can_handle(self, fix_unit: FixUnit) -> bool:
        return fix_unit.domain == Domain.CODE and any(
            bool(f.raw_metadata.get("autofix_hint")) and f.location is not None
            for f in fix_unit.findings
        )

    def propose_fix(
        self,
        fix_unit: FixUnit,
        workspace_dir: Path,
        feedback: str | None = None,
    ) -> PatchProposal | None:
        by_file: dict[str, list[tuple[str, str]]] = {}
        for f in fix_unit.findings:
            hint = f.raw_metadata.get("autofix_hint")
            if not hint or not f.location or not f.location.file_path or not f.location.snippet:
                continue
            by_file.setdefault(f.location.file_path, []).append(
                (f.location.snippet.strip(), str(hint).strip())
            )

        edits: list[FileEdit] = []
        diffs: list[str] = []
        for rel_path, replacements in by_file.items():
            full_path = workspace_dir / rel_path
            if not full_path.exists() or not full_path.is_file():
                continue
            original = full_path.read_text(encoding="utf-8")
            updated = original
            for old_snippet, new_snippet in replacements:
                if old_snippet and old_snippet in updated:
                    updated = updated.replace(old_snippet, new_snippet, 1)

            if updated != original:
                rel_posix = Path(rel_path).as_posix()
                edits.append(
                    FileEdit(
                        file_path=rel_posix,
                        original_content=original,
                        new_content=updated,
                    )
                )
                diffs.append(make_unified_diff(rel_posix, original, updated))

        if not edits:
            return None

        return PatchProposal(
            fix_unit_id=fix_unit.id,
            fixer_name=self.name,
            summary=f"Apply Semgrep deterministic autofix for {fix_unit.summary}",
            diff="\n".join(diffs),
            edits=edits,
            rationale="Applied Semgrep rule-provided deterministic autofix without LLM inference.",
            confidence=0.93,
        )
