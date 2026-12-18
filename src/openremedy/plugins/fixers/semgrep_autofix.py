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
        by_file_offsets: dict[str, list[tuple[int, int, str]]] = {}
        by_file_snippets: dict[str, list[tuple[str, str]]] = {}

        for f in fix_unit.findings:
            hint = f.raw_metadata.get("autofix_hint")
            if not hint or not f.location or not f.location.file_path:
                continue
            start_off = f.raw_metadata.get("start_offset")
            end_off = f.raw_metadata.get("end_offset")
            if isinstance(start_off, int) and isinstance(end_off, int) and end_off > start_off >= 0:
                by_file_offsets.setdefault(f.location.file_path, []).append((start_off, end_off, str(hint)))
            elif f.location.snippet and f.location.snippet.strip().lower() != "requires login":
                by_file_snippets.setdefault(f.location.file_path, []).append(
                    (f.location.snippet.strip(), str(hint).strip())
                )

        edits: list[FileEdit] = []
        diffs: list[str] = []
        target_paths = sorted(set(by_file_offsets) | set(by_file_snippets))

        for rel_path in target_paths:
            full_path = workspace_dir / rel_path
            if not full_path.exists() or not full_path.is_file():
                continue
            original = full_path.read_text(encoding="utf-8", errors="ignore")
            updated = original

            # Prefer exact character/byte offsets (sorted high-to-low so earlier offsets stay valid)
            if rel_path in by_file_offsets:
                raw_bytes = original.encode("utf-8")
                spans = sorted(by_file_offsets[rel_path], key=lambda x: x[0], reverse=True)
                for s_off, e_off, replacement in spans:
                    if 0 <= s_off < e_off <= len(raw_bytes):
                        raw_bytes = raw_bytes[:s_off] + replacement.encode("utf-8") + raw_bytes[e_off:]
                updated = raw_bytes.decode("utf-8", errors="ignore")

            for old_snippet, new_snippet in by_file_snippets.get(rel_path, []):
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
