"""Local dry-run SCM plugin that exports verified patches without pushing to a remote."""

from __future__ import annotations

from pathlib import Path

from openremedy.core.models import FixUnit, PatchProposal, VerificationResult
from openremedy.plugins.scm.github import render_pr_body
from openremedy.telemetry.attestation import write_attestation


class LocalGitSCM:
    name = "local_git"

    def __init__(self, output_dir: Path | None = None) -> None:
        self.output_dir = output_dir

    def create_or_update_pr(
        self,
        workspace_dir: Path,
        fix_unit: FixUnit,
        patch: PatchProposal,
        verification: VerificationResult,
        draft: bool = False,
    ) -> str:
        out_dir = self.output_dir or (workspace_dir / ".openremedy-patches")
        out_dir.mkdir(parents=True, exist_ok=True)
        patch_file = out_dir / f"{fix_unit.id}.patch"
        pr_md = out_dir / f"{fix_unit.id}.pr.md"
        patch_file.write_text(patch.diff, encoding="utf-8")
        pr_md.write_text(render_pr_body(fix_unit, patch, verification), encoding="utf-8")
        write_attestation(out_dir, fix_unit, patch, verification, pr_url=str(patch_file))
        return str(patch_file)
