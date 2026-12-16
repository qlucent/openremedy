"""Self-hosted Renovate adapter for enterprise SCA and Dockerfile base-image remediation."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from openremedy.core.models import Domain, FixUnit, PatchProposal


class RenovateFixer:
    """Invokes self-hosted Renovate in local mode to generate verified dependency/Dockerfile diffs."""

    name = "renovate"

    def can_handle(self, fix_unit: FixUnit) -> bool:
        return shutil.which("renovate") is not None and fix_unit.domain in {
            Domain.PACKAGE,
            Domain.CONTAINER,
        }

    def propose_fix(
        self,
        fix_unit: FixUnit,
        workspace_dir: Path,
        feedback: str | None = None,
    ) -> PatchProposal | None:
        renovate_bin = shutil.which("renovate")
        if not renovate_bin:
            return None

        cmd = [renovate_bin, "--platform=local", "--dry-run=full"]
        proc = subprocess.run(
            cmd,
            cwd=workspace_dir,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            return None

        diff_proc = subprocess.run(
            ["git", "diff"],
            cwd=workspace_dir,
            capture_output=True,
            text=True,
            check=False,
        )
        diff = diff_proc.stdout
        if not diff.strip():
            return None

        return PatchProposal(
            fix_unit_id=fix_unit.id,
            fixer_name=self.name,
            summary=fix_unit.summary or "Renovate security update",
            diff=diff,
            rationale="Generated via self-hosted Renovate local run.",
            confidence=0.9,
        )
