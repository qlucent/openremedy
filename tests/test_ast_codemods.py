"""Tests for deterministic AST/codemod fixers (SemgrepAutofixFixer & OpenRewriteFixer)."""

import json
from pathlib import Path

from openremedy.core.grouper import group_findings
from openremedy.core.models import FixStrategy
from openremedy.plugins.fixers.openrewrite import OpenRewriteFixer
from openremedy.plugins.fixers.semgrep_autofix import SemgrepAutofixFixer
from openremedy.plugins.scanners.semgrep import SemgrepScanner


def test_semgrep_autofix_remediates_sast_finding_deterministically(tmp_path: Path) -> None:
    (tmp_path / "runner.py").write_text(
        "import subprocess\n\ndef run(cmd: list[str]) -> None:\n    subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    report = tmp_path / "semgrep.json"
    report.write_text(
        json.dumps({
            "results": [
                {
                    "check_id": "python.lang.security.audit.subprocess-shell-true",
                    "path": "runner.py",
                    "start": {"line": 4},
                    "end": {"line": 4},
                    "extra": {
                        "severity": "ERROR",
                        "message": "Avoid shell=True",
                        "lines": "subprocess.run(cmd, shell=True)",
                        "fix": "subprocess.run(cmd, shell=False)",
                        "metadata": {"impact": "HIGH", "cwe": ["CWE-78"]},
                    },
                }
            ]
        }),
        encoding="utf-8",
    )

    findings = SemgrepScanner().ingest(report, repo_url="example/app")
    units = group_findings(findings)
    assert len(units) == 1
    assert units[0].recommended_strategy == FixStrategy.SEMGREP_AUTOFIX

    patch = SemgrepAutofixFixer().propose_fix(units[0], tmp_path)
    assert patch is not None
    assert "subprocess.run(cmd, shell=False)" in patch.edits[0].new_content
    assert "-    subprocess.run(cmd, shell=True)" in patch.diff


def test_openrewrite_builds_deterministic_maven_recipe_command() -> None:
    fixer = OpenRewriteFixer(recipe="org.openrewrite.java.security.XmlParserXXEVulnerability")
    cmd = fixer.build_maven_command()
    assert "org.openrewrite.maven:rewrite-maven-plugin:run" in cmd
    assert "-Drewrite.activeRecipes=org.openrewrite.java.security.XmlParserXXEVulnerability" in cmd
