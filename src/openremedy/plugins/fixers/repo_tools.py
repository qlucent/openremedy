"""Workspace-jailed repository inspection and targeted editing tools for multi-turn LLM remediation."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from openremedy.core.models import FileEdit
from openremedy.core.redactor import SecretRedactor
from openremedy.plugins.fixers.deterministic import make_unified_diff

_IGNORED_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".pytest_cache", ".ruff_cache"}


class WorkspaceToolBelt:
    """Provides safe, secret-redacted repo inspection and in-memory targeted edits."""

    def __init__(self, workspace_dir: Path, redactor: SecretRedactor | None = None) -> None:
        self.workspace_dir = workspace_dir.resolve()
        self.redactor = redactor or SecretRedactor(redact_pii=True)
        self._originals: dict[str, str] = {}
        self._staged: dict[str, str] = {}

    def _safe_resolve(self, rel_path: str) -> tuple[str, Path]:
        cleaned = rel_path.replace("\\", "/").strip() or "."
        while cleaned.startswith("./"):
            cleaned = cleaned[2:]
        if not cleaned:
            cleaned = "."
        raw_path = Path(cleaned)
        if raw_path.is_absolute():
            raise ValueError(f"Absolute paths are disallowed in workspace jail: {rel_path}")
        candidate = (self.workspace_dir / raw_path).resolve()
        if not candidate.is_relative_to(self.workspace_dir):
            raise ValueError(f"Path escapes workspace jail: {rel_path}")
        rel_posix = "." if candidate == self.workspace_dir else candidate.relative_to(self.workspace_dir).as_posix()
        return rel_posix, candidate

    def list_files(self, path: str = ".", max_entries: int = 80) -> str:
        _, target = self._safe_resolve(path)
        if not target.exists() or not target.is_dir():
            return f"Directory not found: {path}"
        entries: list[str] = []
        for item in sorted(target.rglob("*")):
            if any(part in _IGNORED_DIRS for part in item.parts):
                continue
            if item.is_file():
                entries.append(item.relative_to(self.workspace_dir).as_posix())
                if len(entries) >= max_entries:
                    break
        return "\n".join(entries) if entries else "(no files found)"

    def read_file(self, path: str, start_line: int = 1, end_line: int = 200) -> str:
        rel_posix, target = self._safe_resolve(path)
        if rel_posix in self._staged:
            content = self._staged[rel_posix]
        elif target.exists() and target.is_file():
            content = target.read_text(encoding="utf-8", errors="replace")
        else:
            return f"File not found: {path}"

        lines = content.splitlines()
        start = max(1, int(start_line))
        end = min(len(lines), max(start, int(end_line)))
        numbered = [f"{idx}: {lines[idx - 1]}" for idx in range(start, end + 1)]
        redacted = self.redactor.redact("\n".join(numbered)).redacted_text
        return f"=== {rel_posix} (lines {start}-{end} of {len(lines)}) ===\n{redacted}"

    def grep_search(self, pattern: str, path: str = ".", max_matches: int = 30) -> str:
        _, target = self._safe_resolve(path)
        try:
            regex = re.compile(pattern)
        except re.error as exc:
            return f"Invalid regex pattern: {exc}"

        matches: list[str] = []
        files = [target] if target.is_file() else sorted(target.rglob("*"))
        for file_path in files:
            if not file_path.is_file() or any(part in _IGNORED_DIRS for part in file_path.parts):
                continue
            rel = file_path.relative_to(self.workspace_dir).as_posix()
            text = self._staged.get(rel) or file_path.read_text(encoding="utf-8", errors="replace")
            for idx, line in enumerate(text.splitlines(), start=1):
                if regex.search(line):
                    safe_line = self.redactor.redact(line.strip()).redacted_text
                    matches.append(f"{rel}:{idx}: {safe_line}")
                    if len(matches) >= max_matches:
                        return "\n".join(matches)
        return "\n".join(matches) if matches else "(no matches)"

    def replace_in_file(self, path: str, old_str: str, new_str: str) -> str:
        rel_posix, target = self._safe_resolve(path)
        if rel_posix not in self._originals:
            if not target.exists() or not target.is_file():
                return f"File not found: {path}"
            self._originals[rel_posix] = target.read_text(encoding="utf-8")
            self._staged[rel_posix] = self._originals[rel_posix]

        current = self._staged[rel_posix]
        count = current.count(old_str)
        if count == 0:
            return f"Error: old_str not found in {rel_posix}. Use read_file to inspect exact lines."
        if count > 1:
            return f"Error: old_str matched {count} times in {rel_posix}. Provide more surrounding context."

        self._staged[rel_posix] = current.replace(old_str, new_str, 1)
        return f"Updated {rel_posix} successfully."

    def dispatch(self, tool_name: str, args: dict[str, Any]) -> str:
        try:
            if tool_name == "list_files":
                return self.list_files(str(args.get("path", ".")))
            if tool_name == "read_file":
                return self.read_file(
                    str(args.get("path", "")),
                    start_line=int(args.get("start_line", 1)),
                    end_line=int(args.get("end_line", 200)),
                )
            if tool_name == "grep_search":
                return self.grep_search(str(args.get("pattern", "")), str(args.get("path", ".")))
            if tool_name == "replace_in_file":
                return self.replace_in_file(
                    str(args.get("path", "")),
                    str(args.get("old_str", "")),
                    str(args.get("new_str", "")),
                )
            return f"Unknown tool: {tool_name}"
        except Exception as exc:
            return f"Tool error ({tool_name}): {exc}"

    def build_edits_and_diff(self) -> tuple[list[FileEdit], str]:
        edits: list[FileEdit] = []
        diffs: list[str] = []
        for rel_posix, new_content in self._staged.items():
            original = self._originals[rel_posix]
            if new_content == original:
                continue
            edits.append(
                FileEdit(
                    file_path=rel_posix,
                    original_content=original,
                    new_content=new_content,
                )
            )
            diffs.append(make_unified_diff(rel_posix, original, new_content))
        return edits, "\n".join(diffs)
