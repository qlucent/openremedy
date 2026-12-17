"""OpenRewrite deterministic AST codemod adapter for Java / Maven security migrations."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from openremedy.core.models import Domain, FixUnit, PatchProposal

DEFAULT_JAVA_SECURITY_RECIPE = "org.openrewrite.java.security.FindAndFixVulnerabilities"


class OpenRewriteFixer:
    """Executes OpenRewrite Maven security recipes for zero-hallucination Java AST fixes."""

    name = "openrewrite"

    def __init__(self, recipe: str = DEFAULT_JAVA_SECURITY_RECIPE) -> None:
        self.recipe = recipe

    def can_handle(self, fix_unit: FixUnit) -> bool:
        return (
            shutil.which("mvn") is not None
            and fix_unit.domain in {Domain.CODE, Domain.PACKAGE}
            and any(p.endswith((".java", "pom.xml")) for p in fix_unit.target_files)
        )

    def build_maven_command(self) -> list[str]:
        return [
            "mvn",
            "-B",
            "-U",
            "org.openrewrite.maven:rewrite-maven-plugin:run",
            f"-Drewrite.activeRecipes={self.recipe}",
        ]

    def propose_fix(
        self,
        fix_unit: FixUnit,
        workspace_dir: Path,
        feedback: str | None = None,
    ) -> PatchProposal | None:
        if not (workspace_dir / "pom.xml").exists() or shutil.which("mvn") is None:
            return None

        proc = subprocess.run(
            self.build_maven_command(),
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
            summary=f"OpenRewrite AST security recipe ({self.recipe})",
            diff=diff,
            rationale=f"Applied deterministic OpenRewrite AST recipe `{self.recipe}`.",
            confidence=0.95,
        )
