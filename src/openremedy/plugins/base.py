"""Plugin Protocol contracts for OpenRemedy."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from openremedy.core.models import (
    Finding,
    FixUnit,
    PatchProposal,
    VerificationResult,
)


@runtime_checkable
class ScannerPlugin(Protocol):
    name: str

    def ingest(self, source: Path, repo_url: str = "") -> list[Finding]:
        """Parse scanner output into canonical Finding objects."""
        ...


@runtime_checkable
class FixerPlugin(Protocol):
    name: str

    def can_handle(self, fix_unit: FixUnit) -> bool:
        """Return True if this fixer supports the given FixUnit."""
        ...

    def propose_fix(
        self,
        fix_unit: FixUnit,
        workspace_dir: Path,
        feedback: str | None = None,
    ) -> PatchProposal | None:
        """Generate a candidate patch for the FixUnit without mutating remote state."""
        ...


@runtime_checkable
class SandboxPlugin(Protocol):
    name: str

    def verify(
        self,
        workspace_dir: Path,
        fix_unit: FixUnit,
        patch: PatchProposal,
        ecosystem_profile: dict[str, Any],
    ) -> VerificationResult:
        """Run build, tests, rescan, and policy checks inside an isolated environment."""
        ...


@runtime_checkable
class SCMPlugin(Protocol):
    name: str

    def create_or_update_pr(
        self,
        workspace_dir: Path,
        fix_unit: FixUnit,
        patch: PatchProposal,
        verification: VerificationResult,
        draft: bool = False,
    ) -> str:
        """Create a branch, commit verified patch, push, and open/update a PR."""
        ...


@runtime_checkable
class LLMPlugin(Protocol):
    name: str

    def chat(
        self,
        messages: list[dict[str, Any]],
        model: str | None = None,
        temperature: float = 0.0,
    ) -> str:
        """Send chat messages to a local (vLLM/Ollama) or remote OpenAI-compatible model."""
        ...
