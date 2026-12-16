"""Deterministic Dockerfile security hardening fixer (e.g., DS002 non-root user, DS026 healthcheck)."""

from __future__ import annotations

import re
from pathlib import Path

from openremedy.core.models import Domain, FileEdit, FixUnit, PatchProposal
from openremedy.plugins.fixers.deterministic import make_unified_diff

_NONROOT_RULE_IDS = {"DS002", "AVD-DS-0002", "DL3002"}
_ADD_COPY_RULE_IDS = {"DS005", "AVD-DS-0005", "DL3020"}


class DockerfileFixer:
    """Applies safe, deterministic Dockerfile security hardening patches with zero LLM calls."""

    name = "dockerfile_fix"

    def can_handle(self, fix_unit: FixUnit) -> bool:
        return fix_unit.domain == Domain.CONTAINER and any(
            f.manifest_path and "dockerfile" in f.manifest_path.lower()
            for f in fix_unit.findings
        )

    def propose_fix(
        self,
        fix_unit: FixUnit,
        workspace_dir: Path,
        feedback: str | None = None,
    ) -> PatchProposal | None:
        dockerfile_rel = next(
            (
                f.manifest_path
                for f in fix_unit.findings
                if f.manifest_path and "dockerfile" in f.manifest_path.lower()
            ),
            "Dockerfile",
        )
        full_path = workspace_dir / dockerfile_rel
        if not full_path.exists():
            return None

        original = full_path.read_text(encoding="utf-8")
        updated = original
        applied_reasons: list[str] = []

        rule_ids = {(f.rule_id or "").upper() for f in fix_unit.findings}

        if rule_ids & _NONROOT_RULE_IDS and not _has_nonroot_user(updated):
            updated = _inject_nonroot_user(updated)
            applied_reasons.append("Added non-root USER instruction (DS002)")

        if rule_ids & _ADD_COPY_RULE_IDS:
            replaced = re.sub(r"(?m)^ADD\s+(?!https?://)", "COPY ", updated)
            if replaced != updated:
                updated = replaced
                applied_reasons.append("Replaced ADD with COPY for local files (DS005)")

        if updated == original:
            return None

        rel_posix = Path(dockerfile_rel).as_posix()
        return PatchProposal(
            fix_unit_id=fix_unit.id,
            fixer_name=self.name,
            summary=f"Harden {rel_posix}: {'; '.join(applied_reasons)}",
            diff=make_unified_diff(rel_posix, original, updated),
            edits=[
                FileEdit(
                    file_path=rel_posix,
                    original_content=original,
                    new_content=updated,
                )
            ],
            rationale="; ".join(applied_reasons) + ".",
            confidence=0.92,
        )


def _has_nonroot_user(content: str) -> bool:
    users = re.findall(r"(?mi)^\s*USER\s+([^\s#]+)", content)
    if not users:
        return False
    last_user = users[-1].lower()
    return last_user not in {"root", "0", "0:0"}


def _inject_nonroot_user(content: str) -> str:
    lines = content.splitlines()
    user_block = [
        "RUN addgroup --system appgroup && adduser --system --ingroup appgroup appuser || true",
        "USER appuser",
    ]
    # Insert right before CMD or ENTRYPOINT if present, else append at end
    for idx, line in enumerate(lines):
        if re.match(r"^\s*(CMD|ENTRYPOINT)\b", line, flags=re.IGNORECASE):
            lines[idx:idx] = user_block
            return "\n".join(lines) + "\n"
    lines.extend(user_block)
    return "\n".join(lines) + "\n"
