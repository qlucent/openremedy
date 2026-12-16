"""Project Copacetic (copa) adapter for OS-layer container image patching from Trivy reports."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from openremedy.core.models import Domain, FixUnit, PatchProposal


class CopaceticFixer:
    """Patches vulnerable OS packages directly onto container images in OCI registries via `copa patch`."""

    name = "copacetic"

    def __init__(self, trivy_report_path: Path | None = None, patched_tag_suffix: str = "-patched") -> None:
        self.trivy_report_path = trivy_report_path
        self.patched_tag_suffix = patched_tag_suffix

    def can_handle(self, fix_unit: FixUnit) -> bool:
        return (
            shutil.which("copa") is not None
            and self.trivy_report_path is not None
            and fix_unit.domain == Domain.CONTAINER
            and any(f.image_ref for f in fix_unit.findings)
        )

    def propose_fix(
        self,
        fix_unit: FixUnit,
        workspace_dir: Path,
        feedback: str | None = None,
    ) -> PatchProposal | None:
        copa_bin = shutil.which("copa")
        image_ref = next((f.image_ref for f in fix_unit.findings if f.image_ref), None)
        if not copa_bin or not image_ref or not self.trivy_report_path:
            return None

        patched_tag = f"{image_ref.split(':')[-1]}{self.patched_tag_suffix}"
        cmd = [
            copa_bin,
            "patch",
            "-i",
            image_ref,
            "-r",
            str(self.trivy_report_path),
            "-t",
            patched_tag,
        ]
        proc = subprocess.run(
            cmd,
            cwd=workspace_dir,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            return None

        return PatchProposal(
            fix_unit_id=fix_unit.id,
            fixer_name=self.name,
            summary=f"Copacetic OS-layer patch for {image_ref} -> :{patched_tag}",
            diff=f"# Container image patched via copa\n# Source: {image_ref}\n# Patched tag: {patched_tag}\n",
            rationale="Patched OS packages directly via Project Copacetic using Trivy report.",
            rollback_notes=f"Roll back deployment image tag to original {image_ref}.",
            confidence=0.92,
        )
