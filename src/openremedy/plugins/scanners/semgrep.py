"""Native Semgrep JSON scanner plugin (`semgrep --json`)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from openremedy.core.models import CodeLocation, Domain, Finding, Severity

_CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)


class SemgrepScanner:
    name = "semgrep"

    def ingest(self, source: Path, repo_url: str = "") -> list[Finding]:
        data = json.loads(source.read_text(encoding="utf-8"))
        findings: list[Finding] = []

        for result in data.get("results", []):
            extra = result.get("extra", {})
            meta = extra.get("metadata", {})
            rule_id = result.get("check_id") or ""
            message = extra.get("message") or rule_id
            severity = _map_semgrep_severity(extra.get("severity", ""), meta)
            cwe_ids = _extract_cwes(meta.get("cwe"))

            start_obj = result.get("start", {})
            end_obj = result.get("end", {})
            start_line = start_obj.get("line")
            end_line = end_obj.get("line")
            file_path = result.get("path", "")

            findings.append(
                Finding(
                    scanner="semgrep",
                    domain=Domain.CODE,
                    severity=severity,
                    cwe_ids=cwe_ids,
                    rule_id=rule_id or None,
                    title=rule_id or message[:80],
                    description=message,
                    repo_url=repo_url,
                    location=CodeLocation(
                        file_path=file_path,
                        start_line=start_line,
                        end_line=end_line,
                        snippet=extra.get("lines"),
                    ),
                    raw_metadata={
                        "autofix_hint": extra.get("fix"),
                        "start_offset": start_obj.get("offset"),
                        "end_offset": end_obj.get("offset"),
                        "owasp": meta.get("owasp"),
                        "confidence": meta.get("confidence"),
                    },
                )
            )

        return findings


def _map_semgrep_severity(raw: str, meta: dict[str, Any]) -> Severity:
    impact = str(meta.get("impact", "")).upper()
    if impact == "CRITICAL":
        return Severity.CRITICAL
    if impact == "HIGH":
        return Severity.HIGH
    return {
        "ERROR": Severity.HIGH,
        "WARNING": Severity.MEDIUM,
        "INFO": Severity.LOW,
    }.get(raw.upper(), Severity.MEDIUM)


def _extract_cwes(raw_cwe: Any) -> list[str]:
    if not raw_cwe:
        return []
    items = raw_cwe if isinstance(raw_cwe, list) else [raw_cwe]
    found: set[str] = set()
    for item in items:
        for match in _CWE_RE.findall(str(item)):
            found.add(match.upper())
    return sorted(found)
