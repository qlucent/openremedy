"""Deterministic Dockerfile security hardening fixer (Trivy DS* & Checkov CKV_DOCKER_* rules)."""

from __future__ import annotations

import re
from pathlib import Path

from openremedy.core.models import Domain, FileEdit, FixUnit, PatchProposal
from openremedy.plugins.fixers.deterministic import make_unified_diff

_NONROOT_RULE_IDS = {"DS002", "DS-0002", "AVD-DS-0002", "DL3002", "CKV_DOCKER_3", "CKV_DOCKER_8"}
_ADD_COPY_RULE_IDS = {"DS005", "DS-0005", "AVD-DS-0005", "DL3020", "CKV_DOCKER_4"}
_HEALTHCHECK_RULE_IDS = {"DS026", "DS-0026", "AVD-DS-0026", "CKV_DOCKER_2"}
_APT_RECOMMENDS_RULE_IDS = {"DS029", "DS-0029", "AVD-DS-0029", "DL3015"}
_SUDO_RULE_IDS = {"DS010", "DS-0010", "AVD-DS-0010", "DL3004"}


class DockerfileFixer:
    """Applies safe, deterministic Dockerfile security hardening patches with zero LLM calls."""

    name = "dockerfile_fix"

    def can_handle(self, fix_unit: FixUnit) -> bool:
        return fix_unit.domain in {Domain.CONTAINER, Domain.IAC} and any(
            "dockerfile" in ((f.manifest_path or (f.location.file_path if f.location else "")).lower())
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
                (f.manifest_path or (f.location.file_path if f.location else ""))
                for f in fix_unit.findings
                if "dockerfile" in ((f.manifest_path or (f.location.file_path if f.location else "")).lower())
            ),
            "Dockerfile",
        )
        full_path = workspace_dir / dockerfile_rel
        if not full_path.exists():
            return None

        original = full_path.read_text(encoding="utf-8", errors="ignore")
        updated = original
        applied_reasons: list[str] = []

        rule_ids = {(f.rule_id or "").upper() for f in fix_unit.findings}
        raw_rules_low = " ".join((f.rule_id or "").lower() for f in fix_unit.findings)

        if rule_ids & _ADD_COPY_RULE_IDS or "add-instead-of-copy" in raw_rules_low:
            replaced = re.sub(r"(?m)^ADD\s+(?!https?://)", "COPY ", updated)
            if replaced != updated:
                updated = replaced
                applied_reasons.append("Replaced ADD with COPY for local files (DS005)")

        if rule_ids & _SUDO_RULE_IDS or "no-sudo" in raw_rules_low:
            replaced = re.sub(r"(?m)^(RUN\s+.*)\bsudo\s+", r"\1", updated)
            if replaced != updated:
                updated = replaced
                applied_reasons.append("Removed redundant sudo from RUN instruction (DS010)")

        if rule_ids & _APT_RECOMMENDS_RULE_IDS or "no-install-recommends" in raw_rules_low:
            replaced = re.sub(
                r"(apt-get\s+install\b(?![^\n]*--no-install-recommends))",
                r"\1 --no-install-recommends",
                updated,
            )
            if replaced != updated:
                updated = replaced
                applied_reasons.append("Added --no-install-recommends to apt-get install (DS029)")

        if (rule_ids & _HEALTHCHECK_RULE_IDS or "healthcheck" in raw_rules_low) and not re.search(
            r"(?mi)^\s*HEALTHCHECK\b", updated
        ):
            updated = _inject_before_entrypoint(
                updated,
                ["HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD exit 0"],
            )
            applied_reasons.append("Added HEALTHCHECK instruction (DS026)")

        if (rule_ids & _NONROOT_RULE_IDS or "missing-user" in raw_rules_low) and not _has_nonroot_user(updated):
            updated = _inject_nonroot_user(updated)
            applied_reasons.append("Added non-root USER instruction (DS002)")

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


def _inject_before_entrypoint(content: str, block: list[str]) -> str:
    lines = content.splitlines()
    for idx, line in enumerate(lines):
        if re.match(r"^\s*(CMD|ENTRYPOINT)\b", line, flags=re.IGNORECASE):
            lines[idx:idx] = block
            return "\n".join(lines) + "\n"
    lines.extend(block)
    return "\n".join(lines) + "\n"


def _inject_nonroot_user(content: str) -> str:
    user_block = [
        "RUN addgroup --system appgroup && adduser --system --ingroup appgroup appuser || true",
        "USER appuser",
    ]
    return _inject_before_entrypoint(content, user_block)
