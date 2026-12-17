"""GitHub / GitLab CODEOWNERS parser and reviewer resolver."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass
from pathlib import Path

_CODEOWNERS_CANDIDATES = (
    ".github/CODEOWNERS",
    "CODEOWNERS",
    "docs/CODEOWNERS",
    ".gitlab/CODEOWNERS",
)


@dataclass(slots=True)
class CodeOwnersRule:
    pattern: str
    owners: list[str]


class CodeOwnersMatcher:
    """Resolves PR/MR reviewers from repository CODEOWNERS using last-match-wins semantics."""

    def __init__(self, rules: list[CodeOwnersRule] | None = None) -> None:
        self.rules = rules or []

    @classmethod
    def from_repo(cls, workspace_dir: Path) -> CodeOwnersMatcher:
        for rel in _CODEOWNERS_CANDIDATES:
            candidate = workspace_dir / rel
            if candidate.exists() and candidate.is_file():
                return cls.from_text(candidate.read_text(encoding="utf-8", errors="replace"))
        return cls([])

    @classmethod
    def from_text(cls, text: str) -> CodeOwnersMatcher:
        rules: list[CodeOwnersRule] = []
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            rules.append(CodeOwnersRule(pattern=parts[0], owners=parts[1:]))
        return cls(rules)

    def match_file(self, rel_path: str) -> list[str]:
        norm = rel_path.replace("\\", "/").lstrip("./")
        matched: list[str] = []
        for rule in self.rules:
            if _pattern_matches(rule.pattern, norm):
                matched = list(rule.owners)
        return matched

    def resolve_reviewers(self, target_files: list[str]) -> list[str]:
        reviewers: list[str] = []
        for f in target_files:
            for owner in self.match_file(f):
                if owner not in reviewers:
                    reviewers.append(owner)
        return reviewers


def _pattern_matches(pattern: str, norm_path: str) -> bool:
    pat = pattern.lstrip("/")
    if pat == "*":
        return True
    if pat.endswith("/"):
        return norm_path.startswith(pat) or f"/{pat}" in f"/{norm_path}"
    if "/" not in pat:
        # Unanchored pattern matches basename or full path
        basename = norm_path.rsplit("/", 1)[-1]
        return fnmatch.fnmatch(basename, pat) or fnmatch.fnmatch(norm_path, pat)
    return fnmatch.fnmatch(norm_path, pat)
