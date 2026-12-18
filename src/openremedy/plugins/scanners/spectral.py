"""Stoplight Spectral OpenAPI / Swagger security linter JSON ingestor."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from openremedy.core.models import CodeLocation, Domain, Finding, Severity
from openremedy.plugins.base import ScannerPlugin


def _map_spectral_severity(sev: Any) -> Severity:
    # Spectral severity: 0=Error, 1=Warning, 2=Info, 3=Hint
    if isinstance(sev, int):
        return {0: Severity.HIGH, 1: Severity.MEDIUM, 2: Severity.LOW, 3: Severity.LOW}.get(
            sev, Severity.MEDIUM
        )
    s = str(sev or "medium").lower()
    if s in {"error", "high"}:
        return Severity.HIGH
    if s == "critical":
        return Severity.CRITICAL
    if s in {"warn", "warning", "medium"}:
        return Severity.MEDIUM
    return Severity.LOW


class SpectralScanner(ScannerPlugin):
    """Ingests Spectral JSON output (`spectral lint openapi.yaml -f json`) as API Security findings."""

    name = "spectral"

    def ingest(self, report_path: Path, repo_url: str = "") -> list[Finding]:
        raw = json.loads(report_path.read_text(encoding="utf-8"))
        entries: list[dict[str, Any]] = raw if isinstance(raw, list) else []
        findings: list[Finding] = []

        for item in entries:
            if not isinstance(item, dict):
                continue
            code = str(item.get("code") or "spectral-openapi")
            message = str(item.get("message") or code)
            source = str(item.get("source") or "openapi.yaml").replace("\\", "/")
            while source.startswith("./"):
                source = source[2:]
            source = source.lstrip("/")
            rng = item.get("range") if isinstance(item.get("range"), dict) else {}
            start_line = int((rng.get("start") or {}).get("line", 0)) + 1
            end_line = int((rng.get("end") or {}).get("line", start_line - 1)) + 1

            findings.append(
                Finding(
                    scanner="spectral",
                    domain=Domain.API,
                    severity=_map_spectral_severity(item.get("severity")),
                    rule_id=code,
                    title=f"OpenAPI security issue ({code}): {message[:120]}",
                    description=message,
                    repo_url=repo_url,
                    ecosystem="openapi",
                    manifest_path=source,
                    location=CodeLocation(
                        file_path=source,
                        start_line=max(1, start_line),
                        end_line=max(1, end_line),
                    ),
                    raw_metadata={"json_path": item.get("path") or []},
                )
            )
        return findings
