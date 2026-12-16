"""Native Anchore Grype JSON scanner plugin (`grype -o json`)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from openremedy.core.models import Domain, Finding, Severity

_OS_ARTIFACT_TYPES = {"deb", "rpm", "apk", "alpm", "portage"}


class GrypeScanner:
    name = "grype"

    def ingest(self, source: Path, repo_url: str = "") -> list[Finding]:
        data = json.loads(source.read_text(encoding="utf-8"))
        src_meta = data.get("source", {})
        src_type = str(src_meta.get("type", "")).lower()
        image_ref = _extract_image_ref(src_meta) if src_type == "image" else None
        findings: list[Finding] = []

        for match in data.get("matches", []):
            vuln = match.get("vulnerability", {})
            artifact = match.get("artifact", {})
            artifact_type = str(artifact.get("type", "")).lower()
            is_container = src_type == "image" or artifact_type in _OS_ARTIFACT_TYPES
            domain = Domain.CONTAINER if is_container else Domain.PACKAGE

            fix_versions = vuln.get("fix", {}).get("versions") or []
            fixed_version = str(fix_versions[0]).strip() if fix_versions else None
            locations = artifact.get("locations") or []
            manifest_path = locations[0].get("path") if (locations and not is_container) else None

            epss_entries = vuln.get("epss") or []
            epss_score = None
            if epss_entries and isinstance(epss_entries[0], dict):
                raw_epss = epss_entries[0].get("epss")
                if raw_epss is not None:
                    epss_score = float(raw_epss)

            is_kev = bool(vuln.get("knownExploited"))
            cve_id = vuln.get("id")
            pkg_name = artifact.get("name")

            findings.append(
                Finding(
                    scanner="grype",
                    domain=domain,
                    severity=_map_grype_severity(vuln.get("severity", "")),
                    cve_id=cve_id,
                    rule_id=cve_id,
                    title=f"{cve_id} in {pkg_name}" if pkg_name else str(cve_id or "Grype finding"),
                    description=vuln.get("description") or "",
                    repo_url=repo_url,
                    package_name=pkg_name,
                    installed_version=artifact.get("version"),
                    fixed_version=fixed_version,
                    ecosystem=artifact_type or None,
                    manifest_path=manifest_path,
                    image_ref=image_ref if is_container else None,
                    is_kev=is_kev,
                    epss_score=epss_score,
                    raw_metadata={
                        "data_source": vuln.get("dataSource"),
                        "purl": artifact.get("purl"),
                    },
                )
            )

        return findings


def _map_grype_severity(raw: str) -> Severity:
    return {
        "CRITICAL": Severity.CRITICAL,
        "HIGH": Severity.HIGH,
        "MEDIUM": Severity.MEDIUM,
        "LOW": Severity.LOW,
        "NEGLIGIBLE": Severity.LOW,
    }.get(raw.upper(), Severity.UNKNOWN)


def _extract_image_ref(src_meta: dict[str, Any]) -> str | None:
    target = src_meta.get("target")
    if isinstance(target, dict):
        return target.get("userInput") or (target.get("tags") or [None])[0]
    if isinstance(target, str):
        return target
    return None
