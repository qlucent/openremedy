"""Tests for SecretRedactor and security redaction boundaries (LLM, PolicyGuard, Telemetry)."""

import json
from pathlib import Path
from typing import Any

from openremedy.core.models import (
    CodeLocation,
    Domain,
    Finding,
    FixStrategy,
    FixUnit,
    Severity,
    TrajectoryRecord,
    TrajectoryStep,
)
from openremedy.core.policy import PatchPolicyGuard
from openremedy.core.redactor import SecretRedactor
from openremedy.plugins.fixers.llm_agent import LLMAgentFixer
from openremedy.telemetry.memory import FixMemoryEntry, FixMemoryStore
from openremedy.telemetry.trajectory import TrajectoryStore


def test_secret_redactor_scrubs_credentials_keys_jwts_db_urls_and_pii() -> None:
    # Construct synthetic test fixtures dynamically so no static scanner flags the test file itself
    aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
    gh_token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5"
    gl_token = "glpat-" + "AbCdEfGhIjKlMnOpQrSt"
    jwt = "eyJhbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0" + "." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAnFakeKeyBody12345\n-----END RSA PRIVATE KEY-----"
    db_url = "postgresql://admin:Sup3rS3cretPass!@db.internal:5432/prod"
    raw = (
        f"aws={aws_key}\n"
        f"gh={gh_token}\n"
        f"gl={gl_token}\n"
        f"jwt={jwt}\n"
        f"{pem}\n"
        f"DATABASE_URL={db_url}\n"
        'api_key = "live_9876543210abcdef"\n'
        "contact = alice.smith@acme-bank.io\n"
    )

    result = SecretRedactor(redact_pii=True).redact(raw)
    assert aws_key not in result.redacted_text
    assert gh_token not in result.redacted_text
    assert gl_token not in result.redacted_text
    assert jwt not in result.redacted_text
    assert "MIIEowIBAAKCAQEAnFakeKeyBody12345" not in result.redacted_text
    assert "Sup3rS3cretPass!" not in result.redacted_text
    assert "live_9876543210abcdef" not in result.redacted_text
    assert "alice.smith@acme-bank.io" not in result.redacted_text

    assert "[REDACTED:AWS_ACCESS_KEY]" in result.redacted_text
    assert "[REDACTED:GITHUB_TOKEN]" in result.redacted_text
    assert "[REDACTED:GITLAB_TOKEN]" in result.redacted_text
    assert "[REDACTED:JWT]" in result.redacted_text
    assert "[REDACTED:PRIVATE_KEY]" in result.redacted_text
    assert "postgresql://admin:[REDACTED:DB_URL_SECRET]@db.internal:5432/prod" in result.redacted_text
    assert "[REDACTED:GENERIC_SECRET]" in result.redacted_text
    assert "[REDACTED:EMAIL]" in result.redacted_text
    assert result.redaction_count >= 8


def test_secret_redactor_ignores_safe_placeholders_and_example_emails() -> None:
    safe_code = (
        'api_key = "changeme"\n'
        'password = "${DB_PASSWORD}"\n'
        "user = dev@example.com\n"
        "author = 228989554+qlucent@users.noreply.github.com\n"
    )
    result = SecretRedactor(redact_pii=True).redact(safe_code)
    assert result.redaction_count == 0
    assert result.redacted_text == safe_code


def test_policy_guard_blocks_hardcoded_secrets_and_redacted_placeholders() -> None:
    aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
    secret_diff = f"""--- a/config.py
+++ b/config.py
@@ -1,1 +1,2 @@
 DEBUG = False
+AWS_KEY = "{aws_key}"
"""
    res_secret = PatchPolicyGuard().evaluate_diff(secret_diff)
    assert res_secret.passed is False
    assert any("AWS_ACCESS_KEY" in v for v in res_secret.violations)

    corrupted_diff = """--- a/config.py
+++ b/config.py
@@ -1,1 +1,1 @@
-TOKEN = os.getenv("TOKEN")
+TOKEN = "[REDACTED:GITHUB_TOKEN]"
"""
    res_placeholder = PatchPolicyGuard().evaluate_diff(corrupted_diff)
    assert res_placeholder.passed is False
    assert any("redaction placeholder" in v.lower() for v in res_placeholder.violations)


def test_llm_agent_redacts_secrets_before_prompting_model(tmp_path: Path) -> None:
    aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
    (tmp_path / "svc.py").write_text(
        f'AWS_KEY = "{aws_key}"\n'
        'def run(cur, u):\n'
        '    cur.execute(f"SELECT * FROM t WHERE u = \'{u}\'")\n',
        encoding="utf-8",
    )

    seen_prompts: list[str] = []

    class _SpyLLM:
        name = "spy"
        default_model = "test"

        def chat(self, messages: list[dict[str, Any]], model: str | None = None, temperature: float = 0.0) -> str:
            seen_prompts.append(messages[-1]["content"])
            return json.dumps({"summary": "No-op", "rationale": "Test", "edits": []})

    unit = FixUnit(
        id="FIX-REDACT-1",
        repo_url="example/svc",
        domain=Domain.CODE,
        findings=[
            Finding(
                scanner="codeql",
                domain=Domain.CODE,
                severity=Severity.HIGH,
                rule_id="py/sql-injection",
                title="SQLi",
                location=CodeLocation(file_path="svc.py", start_line=3),
            )
        ],
        recommended_strategy=FixStrategy.LLM_AGENT,
        target_files=["svc.py"],
    )

    LLMAgentFixer(llm=_SpyLLM()).propose_fix(
        unit,
        tmp_path,
        feedback=f"Error connecting with {aws_key}",
    )
    assert len(seen_prompts) == 1
    assert aws_key not in seen_prompts[0]
    assert "[REDACTED:AWS_ACCESS_KEY]" in seen_prompts[0]


def test_trajectory_and_fix_memory_scrub_secrets_on_persist(tmp_path: Path) -> None:
    gh_token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5"
    traj_path = tmp_path / "runs.jsonl"
    TrajectoryStore(traj_path).record(
        TrajectoryRecord(
            trajectory_id="TRJ-SEC-1",
            fix_unit_id="FIX-SEC-1",
            domain=Domain.CODE,
            ecosystem="python",
            fixer_used="llm_agent",
            steps=[
                TrajectoryStep(
                    step=1,
                    action="verify",
                    input_summary="run tests",
                    output_summary=f"Auth failed with token {gh_token}",
                    passed=False,
                )
            ],
            candidate_diff=f"+ TOKEN = '{gh_token}'\n",
            failure_reasons=[f"leaked {gh_token}"],
            review_comments=["Please contact sec-lead@acme-bank.io"],
        )
    )
    raw_traj = traj_path.read_text(encoding="utf-8")
    assert gh_token not in raw_traj
    assert "sec-lead@acme-bank.io" not in raw_traj
    assert "[REDACTED:GITHUB_TOKEN]" in raw_traj
    assert "[REDACTED:EMAIL]" in raw_traj

    mem_path = tmp_path / "mem.jsonl"
    FixMemoryStore(mem_path).add(
        FixMemoryEntry(
            domain=Domain.CODE,
            ecosystem="python",
            summary=f"Fix token {gh_token}",
            accepted_diff=f"- old = '{gh_token}'\n+ new = os.getenv('TOKEN')\n",
        )
    )
    raw_mem = mem_path.read_text(encoding="utf-8")
    assert gh_token not in raw_mem
    assert "[REDACTED:GITHUB_TOKEN]" in raw_mem
