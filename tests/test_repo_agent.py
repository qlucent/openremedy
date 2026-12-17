"""Tests for WorkspaceToolBelt safety jail and multi-turn repo-aware LLMAgentFixer."""

import json
from pathlib import Path
from typing import Any

import pytest

from openremedy.core.models import CodeLocation, Domain, Finding, FixStrategy, FixUnit, Severity
from openremedy.plugins.fixers.llm_agent import LLMAgentFixer
from openremedy.plugins.fixers.repo_tools import WorkspaceToolBelt


def test_workspace_tool_belt_blocks_path_traversal_and_redacts_secrets(tmp_path: Path) -> None:
    aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
    (tmp_path / "config.py").write_text(f'AWS_KEY = "{aws_key}"\n', encoding="utf-8")
    belt = WorkspaceToolBelt(tmp_path)

    with pytest.raises(ValueError, match="escapes workspace"):
        belt.read_file("../../etc/passwd")

    read_out = belt.read_file("config.py")
    assert aws_key not in read_out
    assert "[REDACTED:AWS_ACCESS_KEY]" in read_out

    grep_out = belt.grep_search("AWS_KEY")
    assert aws_key not in grep_out
    assert "[REDACTED:AWS_ACCESS_KEY]" in grep_out


def test_multi_turn_tool_agent_inspects_repo_and_applies_targeted_edit(tmp_path: Path) -> None:
    (tmp_path / "go.mod").write_text("module example.com/app\n\ngo 1.22\n", encoding="utf-8")
    (tmp_path / "handler.go").write_text(
        'package handler\n\nimport (\n\t"os"\n\t"path/filepath"\n)\n\n'
        'func read(base, name string) ([]byte, error) {\n'
        "\treturn os.ReadFile(filepath.Join(base, name))\n"
        "}\n",
        encoding="utf-8",
    )

    scripted_turns = [
        {"tool": "list_files", "args": {"path": "."}},
        {"tool": "read_file", "args": {"path": "handler.go", "start_line": 1, "end_line": 50}},
        {
            "tool": "replace_in_file",
            "args": {
                "path": "handler.go",
                "old_str": '\t"os"\n\t"path/filepath"',
                "new_str": '\t"os"\n\t"path/filepath"\n\t"strings"',
            },
        },
        {
            "tool": "replace_in_file",
            "args": {
                "path": "handler.go",
                "old_str": "\treturn os.ReadFile(filepath.Join(base, name))",
                "new_str": (
                    "\ttarget := filepath.Clean(filepath.Join(base, name))\n"
                    "\tif !strings.HasPrefix(target, filepath.Clean(base)) {\n"
                    "\t\treturn nil, os.ErrPermission\n"
                    "\t}\n"
                    "\treturn os.ReadFile(target)"
                ),
            },
        },
        {
            "tool": "finish",
            "args": {
                "summary": "Enforce path containment with strings.HasPrefix",
                "rationale": "Added strings import and filepath.Clean prefix check.",
            },
        },
    ]

    class _ScriptedToolLLM:
        name = "scripted"
        default_model = "tool-coder"

        def __init__(self) -> None:
            self.idx = 0

        def chat(self, messages: list[dict[str, Any]], model: str | None = None, temperature: float = 0.0) -> str:
            reply = json.dumps(scripted_turns[self.idx])
            self.idx += 1
            return reply

    unit = FixUnit(
        id="FIX-GO-TOOL",
        repo_url="example/go",
        domain=Domain.CODE,
        findings=[
            Finding(
                scanner="codeql",
                domain=Domain.CODE,
                severity=Severity.HIGH,
                rule_id="go/path-injection",
                title="Path traversal",
                location=CodeLocation(file_path="handler.go", start_line=9),
            )
        ],
        recommended_strategy=FixStrategy.LLM_AGENT,
        target_files=["handler.go"],
    )

    patch = LLMAgentFixer(llm=_ScriptedToolLLM(), agent_mode="tools").propose_fix(unit, tmp_path)
    assert patch is not None
    assert len(patch.edits) == 1
    assert '"strings"' in patch.edits[0].new_content
    assert "strings.HasPrefix" in patch.edits[0].new_content
    # Ensure original workspace file was NOT mutated during proposal
    assert '"strings"' not in (tmp_path / "handler.go").read_text(encoding="utf-8")
