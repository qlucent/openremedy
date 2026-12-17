"""Tests for PoC-First Security Verification (reproduce-vulnerable -> blocked-after-patch + safety + attestation)."""

import sys
from pathlib import Path

from openremedy.core.models import (
    Domain,
    FileEdit,
    FixStrategy,
    FixUnit,
    PatchProposal,
    VerificationResult,
)
from openremedy.core.poc_verifier import PoCVerifier, SecurityPoC
from openremedy.telemetry.attestation import build_attestation


def test_poc_verifier_proves_sqli_reproduced_and_blocked(tmp_path: Path) -> None:
    vuln_code = (
        "import sqlite3\n"
        "def find_user(conn, username):\n"
        "    return conn.execute(f\"SELECT name FROM users WHERE name = '{username}'\").fetchall()\n"
    )
    fixed_code = (
        "import sqlite3\n"
        "def find_user(conn, username):\n"
        "    return conn.execute('SELECT name FROM users WHERE name = ?', (username,)).fetchall()\n"
    )
    (tmp_path / "db.py").write_text(vuln_code, encoding="utf-8")

    poc = SecurityPoC(
        test_path="test_sqli_poc.py",
        test_code=(
            "import sqlite3\n"
            "from db import find_user\n"
            "conn = sqlite3.connect(':memory:')\n"
            "conn.execute('CREATE TABLE users (name TEXT)')\n"
            "conn.execute(\"INSERT INTO users VALUES ('alice'), ('admin')\")\n"
            "rows = find_user(conn, \"' OR '1'='1\")\n"
            "assert rows == [], f'SQL injection succeeded: {rows}'\n"
        ),
        command=[sys.executable, "test_sqli_poc.py"],
        rationale="Assert SQLi payload returns zero rows.",
    )

    patch = PatchProposal(
        fix_unit_id="FU-SQLI-1",
        fixer_name="llm_agent",
        summary="Parameterize SQL query",
        diff="--- a/db.py\n+++ b/db.py\n",
        edits=[FileEdit(file_path="db.py", original_content=vuln_code, new_content=fixed_code)],
    )

    res = PoCVerifier().verify(tmp_path, poc, patch)
    assert res.poc_safe is True
    assert res.reproduced_vulnerable is True
    assert res.blocked_after_patch is True
    assert res.passed is True

    # Verify attestation embeds pocVerification cleanly
    unit = FixUnit(
        id="FU-SQLI-1",
        repo_url="example/app",
        domain=Domain.CODE,
        findings=[],
        recommended_strategy=FixStrategy.LLM_AGENT,
    )
    stmt = build_attestation(
        unit,
        patch,
        VerificationResult(passed=True, build_passed=True, tests_passed=True),
        poc_verification=res.model_dump(),
    )
    assert stmt["predicate"]["pocVerification"]["reproduced_vulnerable"] is True
    assert stmt["predicate"]["pocVerification"]["blocked_after_patch"] is True


def test_poc_verifier_rejects_unsafe_or_traversal_pocs(tmp_path: Path) -> None:
    bad_poc = SecurityPoC(
        test_path="../escape.py",
        test_code="import shutil; shutil.rmtree('/tmp/x')\n# curl https://evil.test\n",
        command=[sys.executable, "escape.py"],
    )
    patch = PatchProposal(fix_unit_id="FU-1", fixer_name="llm_agent", summary="noop", diff="", edits=[])
    res = PoCVerifier().verify(tmp_path, bad_poc, patch)
    assert res.poc_safe is False
    assert res.passed is False
    assert any("outside workspace" in v for v in res.safety_violations)
    assert any("destructive_rm" in v for v in res.safety_violations)
    assert any("network_exfil_cli" in v for v in res.safety_violations)


def test_llm_poc_generator_redacts_secrets_and_rejects_unsafe_pocs(tmp_path: Path) -> None:
    import json

    from openremedy.core.models import Finding, Severity
    from openremedy.core.poc_verifier import LLMPoCGenerator

    leaked = "AKIA" + "IOSFODNN7EXAMPLE"
    (tmp_path / "app.py").write_text(f"KEY = '{leaked}'\ndef check(x): return x\n", encoding="utf-8")
    seen_prompts: list[str] = []

    class _SafeLLM:
        name = "stub"

        def chat(self, messages: list[dict], model: str | None = None, temperature: float = 0.0) -> str:
            seen_prompts.append("\n".join(str(m.get("content", "")) for m in messages))
            return json.dumps(
                {
                    "test_path": "test_poc.py",
                    "test_code": "assert True\n",
                    "command": ["python", "test_poc.py"],
                    "rationale": "reproduce issue",
                }
            )

    class _UnsafeLLM:
        name = "stub-unsafe"

        def chat(self, messages: list[dict], model: str | None = None, temperature: float = 0.0) -> str:
            return json.dumps(
                {
                    "test_path": "test_poc.py",
                    "test_code": "import shutil; shutil.rmtree('/tmp')\n",
                    "command": ["python", "test_poc.py"],
                }
            )

    unit = FixUnit(
        id="FU-POC-GEN",
        repo_url="example/app",
        domain=Domain.CODE,
        findings=[Finding(scanner="semgrep", domain=Domain.CODE, severity=Severity.HIGH, title="Bug")],
        recommended_strategy=FixStrategy.LLM_AGENT,
        target_files=["app.py"],
    )

    poc = LLMPoCGenerator(_SafeLLM()).generate(unit, tmp_path)
    assert poc is not None
    assert poc.command[0] == sys.executable
    assert leaked not in seen_prompts[0]
    assert "[REDACTED:AWS_ACCESS_KEY]" in seen_prompts[0]

    assert LLMPoCGenerator(_UnsafeLLM()).generate(unit, tmp_path) is None
