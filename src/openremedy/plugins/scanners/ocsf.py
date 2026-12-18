"""Generic OCSF (Open Cybersecurity Schema Framework) Vulnerability & Detection Finding ingestor.

Supports OCSF v1.x JSON, JSON arrays, and NDJSON exports from Wiz, AWS Security Hub,
Tenable, CrowdStrike, Prowler, Splunk, and Datadog.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from openremedy.core.models import CodeLocation, Domain, Finding, Severity
from openremedy.plugins.base import ScannerPlugin

_OCSF_SEV_ID_MAP = {
    6: Severity.CRITICAL,
    5: Severity.CRITICAL,
    4: Severity.HIGH,
    3: Severity.MEDIUM,
    2: Severity.LOW,
    1: Severity.LOW,
}


def _ocsf_severity(item: dict[str, Any]) -> Severity:
    raw_sev = str(item.get("severity") or "").strip().lower()
    if raw_sev in {"critical", "fatal"}:
        return Severity.CRITICAL
    if raw_sev == "high":
        return Severity.HIGH
    if raw_sev in {"medium", "moderate"}:
        return Severity.MEDIUM
    if raw_sev in {"low", "informational", "info"}:
        return Severity.LOW
    sev_id = item.get("severity_id")
    if isinstance(sev_id, int):
        return _OCSF_SEV_ID_MAP.get(sev_id, Severity.MEDIUM)
    return Severity.MEDIUM


def _load_ocsf_records(report_path: Path) -> list[dict[str, Any]]:
    text = report_path.read_text(encoding="utf-8", errors="ignore").strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
        if isinstance(parsed, list):
            return [x for x in parsed if isinstance(x, dict)]
        if isinstance(parsed, dict):
            if isinstance(parsed.get("findings"), list):
                return [x for x in parsed["findings"] if isinstance(x, dict)]
            return [parsed]
    except json.JSONDecodeError:
        records: list[dict[str, Any]] = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    records.append(obj)
            except json.JSONDecodeError:
                continue
        return records
    return []


class OcsfScanner(ScannerPlugin):
    """Ingests standard OCSF Vulnerability (class 2002) and Detection/Compliance Findings."""

    name = "ocsf"

    def ingest(self, report_path: Path, repo_url: str = "") -> list[Finding]:
        records = _load_ocsf_records(report_path)
        findings: list[Finding] = []

        for item in records:
            status_code = str(item.get("status_code") or item.get("status") or "").upper()
            if status_code in {"PASS", "PASSED", "RESOLVED", "SUPPRESSED"}:
                continue

            finfo = item.get("finding_info") if isinstance(item.get("finding_info"), dict) else {}
            cloud = item.get("cloud") if isinstance(item.get("cloud"), dict) else {}
            resources = item.get("resources") if isinstance(item.get("resources"), list) else []
            first_res = resources[0] if resources and isinstance(resources[0], dict) else {}
            vulns = item.get("vulnerabilities") if isinstance(item.get("vulnerabilities"), list) else []
            remediation_desc = str((item.get("remediation") or {}).get("desc") or "").strip()

            base_rule = str(finfo.get("uid") or item.get("class_name") or "ocsf-finding")
            base_title = str(finfo.get("title") or item.get("message") or base_rule)
            base_desc = str(finfo.get("desc") or item.get("status_detail") or base_title)
            if remediation_desc:
                base_desc = f"{base_desc} Remediation: {remediation_desc}"

            sev = _ocsf_severity(item)
            provider = str(cloud.get("provider") or "").lower() or None
            res_uid = str(first_res.get("uid") or first_res.get("name") or "")
            res_type = str(first_res.get("type") or "").lower()

            if vulns:
                for v in vulns:
                    if not isinstance(v, dict):
                        continue
                    cve_obj = v.get("cve") if isinstance(v.get("cve"), dict) else {}
                    cwe_obj = v.get("cwe") if isinstance(v.get("cwe"), dict) else {}
                    cve_id = str(cve_obj.get("uid") or v.get("cve_id") or "").strip() or None
                    cwe_uid = str(cwe_obj.get("uid") or "").strip()
                    cwe_ids = [cwe_uid] if cwe_uid else []
                    is_kev = bool(v.get("is_exploit_available") or cve_obj.get("is_kev"))
                    epss_raw = (cve_obj.get("epss") or {}).get("score") if isinstance(cve_obj.get("epss"), dict) else None
                    epss = float(epss_raw) if isinstance(epss_raw, (int, float)) else None

                    aff_pkgs = v.get("affected_packages") if isinstance(v.get("affected_packages"), list) else []
                    if aff_pkgs:
                        for pkg in aff_pkgs:
                            if not isinstance(pkg, dict):
                                continue
                            pkg_name = str(pkg.get("name") or "").strip() or None
                            inst_ver = str(pkg.get("version") or "").strip() or None
                            fix_ver = str(pkg.get("fixed_in_version") or pkg.get("fixed_version") or "").strip() or None
                            pkg_path = str(pkg.get("path") or "").replace("\\", "/").lstrip("/") or None
                            findings.append(
                                Finding(
                                    scanner="ocsf",
                                    domain=Domain.PACKAGE,
                                    severity=sev,
                                    cve_id=cve_id,
                                    cwe_ids=cwe_ids,
                                    rule_id=cve_id or base_rule,
                                    title=str(v.get("title") or base_title),
                                    description=str(v.get("desc") or base_desc)[:1200],
                                    repo_url=repo_url,
                                    package_name=pkg_name,
                                    installed_version=inst_ver,
                                    fixed_version=fix_ver,
                                    ecosystem=str(pkg.get("type") or provider or "").lower() or None,
                                    manifest_path=pkg_path,
                                    is_kev=is_kev,
                                    epss_score=epss,
                                    raw_metadata={"ocsf_class_uid": item.get("class_uid"), "resource_uid": res_uid},
                                )
                            )
                    else:
                        dom = Domain.API if "api" in res_type else (Domain.CLOUD if cloud else Domain.CODE)
                        findings.append(
                            Finding(
                                scanner="ocsf",
                                domain=dom,
                                severity=sev,
                                cve_id=cve_id,
                                cwe_ids=cwe_ids,
                                rule_id=cve_id or base_rule,
                                title=str(v.get("title") or base_title),
                                description=str(v.get("desc") or base_desc)[:1200],
                                repo_url=repo_url,
                                ecosystem=provider,
                                is_kev=is_kev,
                                epss_score=epss,
                                raw_metadata={"ocsf_class_uid": item.get("class_uid"), "resource_uid": res_uid},
                            )
                        )
            else:
                # Non-CVE OCSF Detection / Cloud / API finding
                if "api" in res_type or "openapi" in base_title.lower():
                    dom = Domain.API
                elif "secret" in base_title.lower() or "credential" in base_title.lower():
                    dom = Domain.SECRETS
                elif "container" in res_type or "image" in res_type:
                    dom = Domain.CONTAINER
                elif cloud or res_uid.startswith("arn:") or "cloud" in res_type:
                    dom = Domain.CLOUD
                else:
                    dom = Domain.IAC

                file_path = str(first_res.get("file_path") or "").replace("\\", "/").lstrip("/") or None
                findings.append(
                    Finding(
                        scanner="ocsf",
                        domain=dom,
                        severity=sev,
                        rule_id=base_rule,
                        title=base_title,
                        description=base_desc[:1200],
                        repo_url=repo_url,
                        ecosystem=provider,
                        manifest_path=file_path,
                        location=CodeLocation(file_path=file_path, start_line=1) if file_path else None,
                        raw_metadata={
                            "ocsf_class_uid": item.get("class_uid"),
                            "cloud_provider": provider or "",
                            "resource_uid": res_uid,
                        },
                    )
                )

        return findings
