"""Prowler Cloud Security Posture (AWS/GCP/Azure) OCSF & native JSON ingestor."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from openremedy.core.models import Domain, Finding, Severity
from openremedy.plugins.base import ScannerPlugin


def _map_prowler_severity(raw: str | None) -> Severity:
    val = (raw or "medium").strip().lower()
    if val in {"critical", "fatal"}:
        return Severity.CRITICAL
    if val == "high":
        return Severity.HIGH
    if val in {"medium", "moderate"}:
        return Severity.MEDIUM
    if val in {"low", "informational", "info"}:
        return Severity.LOW
    return Severity.MEDIUM


class ProwlerScanner(ScannerPlugin):
    """Ingests Prowler OCSF JSON (`-M json-ocsf`) or native JSON cloud posture findings."""

    name = "prowler"

    def ingest(self, report_path: Path, repo_url: str = "") -> list[Finding]:
        raw = json.loads(report_path.read_text(encoding="utf-8"))
        items: list[dict[str, Any]] = raw if isinstance(raw, list) else [raw]
        findings: list[Finding] = []

        for item in items:
            if not isinstance(item, dict):
                continue

            # Format 1: OCSF (`finding_info` + `cloud` + `status_code`)
            if "finding_info" in item:
                status_code = str(item.get("status_code") or item.get("status") or "FAIL").upper()
                if status_code == "PASS":
                    continue
                finfo = item.get("finding_info") or {}
                cloud = item.get("cloud") or {}
                resources = item.get("resources") or []
                first_res = resources[0] if resources and isinstance(resources[0], dict) else {}
                rule_id = str(finfo.get("uid") or item.get("check_id") or "prowler-cloud-check")
                title = str(finfo.get("title") or rule_id)
                rem = ((item.get("remediation") or {}).get("desc") or "").strip()
                desc = str(item.get("status_detail") or finfo.get("desc") or title)
                if rem:
                    desc = f"{desc} Remediation: {rem}"
                provider = str(cloud.get("provider") or "cloud").lower()
                res_uid = str(first_res.get("uid") or first_res.get("name") or "")
                findings.append(
                    Finding(
                        scanner="prowler",
                        domain=Domain.CLOUD,
                        severity=_map_prowler_severity(str(item.get("severity") or "")),
                        rule_id=rule_id,
                        title=title,
                        description=desc[:1200],
                        repo_url=repo_url,
                        ecosystem=provider,
                        raw_metadata={
                            "cloud_provider": provider,
                            "region": str(cloud.get("region") or ""),
                            "resource_uid": res_uid,
                            "account_uid": str((cloud.get("account") or {}).get("uid") or ""),
                        },
                    )
                )
                continue

            # Format 2: Prowler native JSON (`CheckID`, `Status`, `Severity`, `ServiceName`)
            if "CheckID" in item:
                if str(item.get("Status") or "FAIL").upper() == "PASS":
                    continue
                rule_id = str(item.get("CheckID") or "prowler-check")
                title = str(item.get("CheckTitle") or rule_id)
                desc = str(item.get("StatusExtended") or item.get("Description") or title)
                rec = ((item.get("Remediation") or {}).get("Recommendation") or {}).get("Text")
                if rec:
                    desc = f"{desc} Remediation: {rec}"
                provider = str(item.get("Provider") or "aws").lower()
                findings.append(
                    Finding(
                        scanner="prowler",
                        domain=Domain.CLOUD,
                        severity=_map_prowler_severity(str(item.get("Severity") or "")),
                        rule_id=rule_id,
                        title=title,
                        description=desc[:1200],
                        repo_url=repo_url,
                        ecosystem=provider,
                        raw_metadata={
                            "cloud_provider": provider,
                            "service": str(item.get("ServiceName") or ""),
                            "region": str(item.get("Region") or ""),
                            "resource_uid": str(item.get("ResourceId") or item.get("ResourceArn") or ""),
                        },
                    )
                )
        return findings
