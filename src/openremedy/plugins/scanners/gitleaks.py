"""Secret-redacting Gitleaks JSON report ingestor."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from openremedy.core.models import CodeLocation, Domain, Finding, Severity
from openremedy.plugins.base import ScannerPlugin

_CRITICAL_RULE_TOKENS = (
    "aws",
    "gcp",
    "azure",
    "private-key",
    "rsa",
    "ssh",
    "github-pat",
    "stripe-access",
    "database",
)


def _redact_secret_value(secret: str) -> str:
    if not secret:
        return "[REDACTED]"
    if len(secret) <= 8:
        return "[REDACTED]"
    return f"{secret[:3]}***[REDACTED]***{secret[-2:]}"


def _scrub_match_snippet(match_text: str, secret: str) -> str:
    if not match_text:
        return "[REDACTED SECRET MATCH]"
    if secret and secret in match_text:
        return match_text.replace(secret, "[REDACTED]")
    return "[REDACTED SECRET MATCH]"


def _severity_for_rule(rule_id: str) -> Severity:
    low = rule_id.lower()
    if any(tok in low for tok in _CRITICAL_RULE_TOKENS):
        return Severity.CRITICAL
    return Severity.HIGH


class GitleaksScanner(ScannerPlugin):
    """Ingests Gitleaks JSON reports while strictly scrubbing raw secret values."""

    name = "gitleaks"

    def ingest(self, report_path: Path, repo_url: str = "") -> list[Finding]:
        raw = json.loads(report_path.read_text(encoding="utf-8"))
        entries: list[dict[str, Any]] = raw if isinstance(raw, list) else (raw.get("findings") or [])
        findings: list[Finding] = []

        for item in entries:
            if not isinstance(item, dict):
                continue
            rule_id = str(item.get("RuleID") or item.get("rule_id") or "gitleaks-secret")
            desc = str(item.get("Description") or f"Hardcoded secret detected ({rule_id})")
            file_path = str(item.get("File") or "").replace("\\", "/")
            while file_path.startswith("./"):
                file_path = file_path[2:]
            file_path = file_path.lstrip("/")
            start_line = int(item.get("StartLine") or 1)
            end_line = int(item.get("EndLine") or start_line)

            raw_secret = str(item.get("Secret") or "")
            raw_match = str(item.get("Match") or "")
            safe_snippet = _scrub_match_snippet(raw_match, raw_secret)

            findings.append(
                Finding(
                    scanner="gitleaks",
                    domain=Domain.SECRETS,
                    severity=_severity_for_rule(rule_id),
                    cwe_ids=["CWE-798"],
                    rule_id=f"gitleaks:{rule_id}",
                    title=f"Hardcoded secret ({rule_id}) in {file_path or 'repository'}",
                    description=(
                        f"{desc}. Replace hardcoded credential with environment variable / secret manager "
                        "reference and rotate the exposed credential immediately."
                    ),
                    repo_url=repo_url,
                    location=CodeLocation(
                        file_path=file_path or "unknown",
                        start_line=start_line,
                        end_line=end_line,
                        snippet=safe_snippet,
                    ),
                    raw_metadata={
                        "rule_id": rule_id,
                        "fingerprint": str(item.get("Fingerprint") or ""),
                        "secret_redacted": _redact_secret_value(raw_secret),
                    },
                )
            )
        return findings
