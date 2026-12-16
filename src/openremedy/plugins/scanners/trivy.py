"""Native Trivy JSON scanner plugin (filesystem SCA, container OS packages, Docker misconfigs)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from openremedy.core.models import CodeLocation, Domain, Finding, Severity

_OS_CLASSES = {"os-pkgs"}
_LANG_CLASSES = {"lang-pkgs"}


class TrivyScanner:
    name = "trivy"

    def ingest(self, source: Path, repo_url: str = "") -> list[Finding]:
        data = json.loads(source.read_text(encoding="utf-8"))
        artifact_name = data.get("ArtifactName", "")
        artifact_type = (data.get("ArtifactType") or "").lower()
        findings: list[Finding] = []

        for result in data.get("Results", []):
            target = result.get("Target", "")
            result_class = (result.get("Class") or "").lower()
            result_type = (result.get("Type") or "").lower()

            for vuln in result.get("Vulnerabilities") or []:
                is_container = artifact_type == "container_image" or result_class in _OS_CLASSES
                domain = Domain.CONTAINER if is_container else Domain.PACKAGE
                findings.append(
                    Finding(
                        scanner="trivy",
                        domain=domain,
                        severity=_map_trivy_severity(vuln.get("Severity", "")),
                        cve_id=vuln.get("VulnerabilityID"),
                        cwe_ids=vuln.get("CweIDs") or [],
                        rule_id=vuln.get("VulnerabilityID"),
                        title=vuln.get("Title") or f"{vuln.get('VulnerabilityID')} in {vuln.get('PkgName')}",
                        description=vuln.get("Description") or "",
                        repo_url=repo_url,
                        package_name=vuln.get("PkgName"),
                        installed_version=vuln.get("InstalledVersion"),
                        fixed_version=_first_fixed_version(vuln.get("FixedVersion")),
                        ecosystem=result_type or None,
                        manifest_path=target if not is_container else None,
                        image_ref=artifact_name if is_container else None,
                        raw_metadata={
                            "trivy_class": result_class,
                            "trivy_target": target,
                            "primary_url": vuln.get("PrimaryURL"),
                        },
                    )
                )

            for misconf in result.get("Misconfigurations") or []:
                if (misconf.get("Status") or "").upper() == "PASS":
                    continue
                cause = misconf.get("CauseMetadata", {})
                domain = Domain.CONTAINER if "dockerfile" in target.lower() else Domain.IAC
                findings.append(
                    Finding(
                        scanner="trivy",
                        domain=domain,
                        severity=_map_trivy_severity(misconf.get("Severity", "")),
                        rule_id=misconf.get("ID") or misconf.get("AVDID"),
                        title=misconf.get("Title") or misconf.get("ID") or "Misconfiguration",
                        description=misconf.get("Resolution") or misconf.get("Description") or "",
                        repo_url=repo_url,
                        manifest_path=target,
                        location=CodeLocation(
                            file_path=target,
                            start_line=cause.get("StartLine"),
                            end_line=cause.get("EndLine"),
                        ),
                        raw_metadata={"trivy_type": result_type},
                    )
                )

        return findings


def _map_trivy_severity(raw: str) -> Severity:
    return {
        "CRITICAL": Severity.CRITICAL,
        "HIGH": Severity.HIGH,
        "MEDIUM": Severity.MEDIUM,
        "LOW": Severity.LOW,
    }.get(raw.upper(), Severity.UNKNOWN)


def _first_fixed_version(raw: Any) -> str | None:
    if not raw or not isinstance(raw, str):
        return None
    # Trivy sometimes returns comma-separated fixed versions (e.g. "2.32.0, 3.0.1")
    first = raw.split(",")[0].strip()
    return first or None
