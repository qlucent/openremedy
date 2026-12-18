"""Google OSV-Scanner JSON report ingestor (`osv-scanner --format json`)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from openremedy.core.models import Domain, Finding, Severity
from openremedy.plugins.base import ScannerPlugin


def _version_sort_key(ver: str) -> tuple[int, ...]:
    nums = [int(x) for x in re.findall(r"\d+", ver)]
    return tuple(nums) if nums else (0,)


def _severity_from_osv(vuln: dict[str, Any]) -> Severity:
    db_spec = vuln.get("database_specific") or {}
    raw = str(db_spec.get("severity") or "").strip().upper()
    if raw in {"CRITICAL", "HIGH", "MEDIUM", "MODERATE", "LOW"}:
        return Severity("medium" if raw == "MODERATE" else raw.lower())
    # Fallback to CVSS v3 numeric score if present
    for sev_entry in vuln.get("severity") or []:
        score_str = str(sev_entry.get("score") or "")
        try:
            score = float(score_str)
            if score >= 9.0:
                return Severity.CRITICAL
            if score >= 7.0:
                return Severity.HIGH
            if score >= 4.0:
                return Severity.MEDIUM
            return Severity.LOW
        except ValueError:
            continue
    return Severity.MEDIUM


def _extract_fixed_version(vuln: dict[str, Any], package_name: str) -> str | None:
    candidates: list[str] = []
    pkg_low = package_name.lower()
    for aff in vuln.get("affected") or []:
        aff_pkg = str((aff.get("package") or {}).get("name") or "").lower()
        if aff_pkg and aff_pkg != pkg_low:
            continue
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                fixed = ev.get("fixed")
                if fixed:
                    candidates.append(str(fixed).strip())
    if not candidates:
        return None
    return max(candidates, key=_version_sort_key)


class OsvScanner(ScannerPlugin):
    """Ingests Google OSV-Scanner JSON output into normalized OpenRemedy package Findings."""

    name = "osv"

    def ingest(self, report_path: Path, repo_url: str = "") -> list[Finding]:
        data = json.loads(report_path.read_text(encoding="utf-8"))
        findings: list[Finding] = []

        for result in data.get("results") or []:
            source = result.get("source") or {}
            manifest_path = str(source.get("path") or "").replace("\\", "/")
            while manifest_path.startswith("./"):
                manifest_path = manifest_path[2:]
            manifest_path = manifest_path.lstrip("/")

            for pkg_entry in result.get("packages") or []:
                pkg_meta = pkg_entry.get("package") or {}
                pkg_name = str(pkg_meta.get("name") or "").strip()
                installed_ver = str(pkg_meta.get("version") or "").strip() or None
                ecosystem = str(pkg_meta.get("ecosystem") or "").strip().lower() or None

                for vuln in pkg_entry.get("vulnerabilities") or []:
                    vuln_id = str(vuln.get("id") or "").strip()
                    aliases = [str(a) for a in (vuln.get("aliases") or [])]
                    cve_id = next((a for a in [vuln_id, *aliases] if a.upper().startswith("CVE-")), None)
                    cwe_ids = [
                        str(c)
                        for c in ((vuln.get("database_specific") or {}).get("cwe_ids") or [])
                        if str(c).upper().startswith("CWE-")
                    ]
                    fixed_ver = _extract_fixed_version(vuln, pkg_name)
                    title = str(vuln.get("summary") or vuln_id or f"Vulnerability in {pkg_name}")
                    desc = str(vuln.get("details") or "")[:1000]

                    findings.append(
                        Finding(
                            scanner="osv",
                            domain=Domain.PACKAGE,
                            severity=_severity_from_osv(vuln),
                            cve_id=cve_id,
                            cwe_ids=cwe_ids,
                            rule_id=vuln_id or cve_id,
                            title=title,
                            description=desc,
                            repo_url=repo_url,
                            package_name=pkg_name or None,
                            installed_version=installed_ver,
                            fixed_version=fixed_ver,
                            ecosystem=ecosystem,
                            manifest_path=manifest_path or None,
                            raw_metadata={"osv_id": vuln_id, "aliases": aliases},
                        )
                    )
        return findings
