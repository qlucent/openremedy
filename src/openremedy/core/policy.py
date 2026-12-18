"""Anti-cheat diff guardrails and remediation policy enforcement."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from openremedy.core.models import FixUnit, PolicyCheckResult
from openremedy.core.redactor import SecretRedactor

# Patterns that indicate an agent tried to suppress a scanner instead of fixing the vulnerability
DEFAULT_FORBIDDEN_ADDED_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"#\s*nosec\b", "Added Bandit/SAST suppression comment (# nosec)"),
    (r"//\s*lgtm\b", "Added CodeQL suppression comment (// lgtm)"),
    (r"#\s*lgtm\b", "Added CodeQL suppression comment (# lgtm)"),
    (r"codeql-disable", "Added CodeQL disable directive"),
    (r"nosemgrep", "Added Semgrep suppression directive (nosemgrep)"),
    (r"//\s*nolint\b", "Added Go linter suppression (// nolint)"),
    (r"@SuppressWarnings\b", "Added Java @SuppressWarnings annotation"),
    (r"eslint-disable", "Added ESLint disable directive"),
    (r"pytest\.mark\.skip\b", "Added pytest.mark.skip to bypass tests"),
    (r"@Disabled\b", "Added JUnit @Disabled to bypass tests"),
    (r"\.skip\s*\(", "Added JS/TS test .skip() call"),
    (r"t\.Skip\s*\(", "Added Go t.Skip() call"),
)

DEFAULT_FORBIDDEN_FILES: tuple[str, ...] = (
    ".trivyignore",
    ".semgrepignore",
    ".github/workflows/",
    ".gitlab-ci.yml",
)

_LOCKFILE_BASENAMES: frozenset[str] = frozenset(
    {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "uv.lock",
        "cargo.lock",
        "gemfile.lock",
        "go.sum",
        "composer.lock",
        "packages.lock.json",
        "gradle.lockfile",
    }
)


def _is_lockfile(file_path: str) -> bool:
    name = file_path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return name in _LOCKFILE_BASENAMES

TEST_ASSERTION_PATTERNS: tuple[str, ...] = (
    r"\bassert\b",
    r"\bassertEquals\b",
    r"\bassertTrue\b",
    r"\bexpect\s*\(",
    r"\bt\.Error",
    r"\bt\.Fatal",
)


@dataclass(slots=True)
class PolicyConfig:
    max_diff_lines: int = 250
    max_changed_files: int = 10
    max_open_prs_per_repo: int = 3
    block_test_assertion_deletions: bool = True
    block_hardcoded_secrets: bool = True
    forbidden_added_patterns: tuple[tuple[str, str], ...] = DEFAULT_FORBIDDEN_ADDED_PATTERNS
    forbidden_files: tuple[str, ...] = DEFAULT_FORBIDDEN_FILES
    allowed_file_prefixes: list[str] = field(default_factory=list)


class PatchPolicyGuard:
    """Deterministic anti-cheat, secret-leak, and blast-radius validator run before every PR."""

    def __init__(self, config: PolicyConfig | None = None) -> None:
        self.config = config or PolicyConfig()
        self._secret_scanner = SecretRedactor(redact_pii=False)

    def evaluate_diff(self, diff_text: str, fix_unit: FixUnit | None = None) -> PolicyCheckResult:
        violations: list[str] = []
        changed_files: list[str] = []
        added_lines = 0
        removed_lines = 0
        non_lockfile_changed = 0
        current_file = ""

        for raw_line in diff_text.splitlines():
            if raw_line.startswith("+++ b/"):
                current_file = raw_line[6:].strip()
                if current_file and current_file not in changed_files:
                    changed_files.append(current_file)
                for forbidden in self.config.forbidden_files:
                    if forbidden in current_file:
                        violations.append(
                            f"Modified restricted security/CI file: {current_file}"
                        )
                if self.config.allowed_file_prefixes and not any(
                    current_file.startswith(prefix)
                    for prefix in self.config.allowed_file_prefixes
                ):
                    violations.append(f"Modified file outside allowed scope: {current_file}")
                continue

            if raw_line.startswith("+") and not raw_line.startswith("+++"):
                added_lines += 1
                if not _is_lockfile(current_file):
                    non_lockfile_changed += 1
                added_body = raw_line[1:]
                for pattern, reason in self.config.forbidden_added_patterns:
                    if re.search(pattern, added_body, flags=re.IGNORECASE):
                        violations.append(f"{reason} in {current_file or 'patch'}")
                if "[REDACTED:" in added_body:
                    violations.append(
                        f"Patch introduces a redaction placeholder literal ([REDACTED:...]) in {current_file or 'patch'}"
                    )
                if self.config.block_hardcoded_secrets:
                    for secret in self._secret_scanner.scan(added_body):
                        violations.append(
                            f"Patch introduces hardcoded secret ({secret.kind}) in {current_file or 'patch'}"
                        )

            elif raw_line.startswith("-") and not raw_line.startswith("---"):
                removed_lines += 1
                if not _is_lockfile(current_file):
                    non_lockfile_changed += 1
                removed_body = raw_line[1:]
                if self.config.block_test_assertion_deletions and _is_test_file(current_file):
                    for pattern in TEST_ASSERTION_PATTERNS:
                        if re.search(pattern, removed_body):
                            violations.append(
                                f"Removed test assertion in {current_file}: {removed_body.strip()[:80]}"
                            )
                            break

        total_changed_lines = added_lines + removed_lines
        if total_changed_lines == 0:
            violations.append("Patch diff is empty (no effective changes).")
        if non_lockfile_changed > self.config.max_diff_lines:
            violations.append(
                f"Diff exceeds max_diff_lines ({non_lockfile_changed} > {self.config.max_diff_lines})."
            )
        if len(changed_files) > self.config.max_changed_files:
            violations.append(
                f"Patch touches too many files ({len(changed_files)} > {self.config.max_changed_files})."
            )

        # Deduplicate while preserving order
        unique_violations = list(dict.fromkeys(violations))
        return PolicyCheckResult(
            passed=len(unique_violations) == 0,
            violations=unique_violations,
            changed_files=changed_files,
            added_lines=added_lines,
            removed_lines=removed_lines,
        )


def _is_test_file(path: str) -> bool:
    lower = path.lower()
    return (
        "test" in lower
        or lower.endswith("_test.go")
        or lower.endswith(".spec.ts")
        or lower.endswith(".spec.js")
        or lower.endswith(".test.ts")
        or lower.endswith(".test.js")
    )
