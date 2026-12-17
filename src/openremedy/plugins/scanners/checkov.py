"""Native Checkov JSON scanner plugin (`checkov -o json`) for Terraform, Kubernetes, and IaC."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from openremedy.core.models import CodeLocation, Domain, Finding, Severity


class CheckovScanner:
    name = "checkov"

    def ingest(self, source: Path, repo_url: str = "") -> list[Finding]:
        raw = json.loads(source.read_text(encoding="utf-8"))
        # Checkov outputs either a single dict or a list of dicts (one per IaC framework)
        reports: list[dict[str, Any]] = raw if isinstance(raw, list) else [raw]
        findings: list[Finding] = []

        for report in reports:
            check_type = str(report.get("check_type") or "iac").lower()
            failed_checks = report.get("results", {}).get("failed_checks") or []

            for check in failed_checks:
                check_id = check.get("check_id") or check.get("bc_check_id") or ""
                file_path = str(check.get("file_path") or "").lstrip("/")
                line_range = check.get("file_line_range") or []
                start_line = line_range[0] if len(line_range) >= 1 else None
                end_line = line_range[1] if len(line_range) >= 2 else start_line
                severity = _map_checkov_severity(check.get("severity"))
                title = check.get("check_name") or check_id or "IaC misconfiguration"
                resource = check.get("resource") or ""
                guideline = check.get("guideline") or ""
                desc = f"{title} (resource: {resource})" if resource else title
                if guideline:
                    desc = f"{desc}. Guideline: {guideline}"

                findings.append(
                    Finding(
                        scanner="checkov",
                        domain=Domain.IAC,
                        severity=severity,
                        rule_id=check_id or None,
                        title=title,
                        description=desc,
                        repo_url=repo_url,
                        ecosystem=check_type,
                        manifest_path=file_path or None,
                        location=CodeLocation(
                            file_path=file_path,
                            start_line=start_line,
                            end_line=end_line,
                        )
                        if file_path
                        else None,
                        raw_metadata={
                            "check_type": check_type,
                            "resource": resource,
                            "guideline": guideline,
                        },
                    )
                )

        return findings


def _map_checkov_severity(raw: Any) -> Severity:
    if not raw:
        return Severity.HIGH
    return {
        "CRITICAL": Severity.CRITICAL,
        "HIGH": Severity.HIGH,
        "MEDIUM": Severity.MEDIUM,
        "LOW": Severity.LOW,
    }.get(str(raw).upper(), Severity.MEDIUM)
