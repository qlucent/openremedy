"""Zero-config scanner report auto-sniffer (`--reports-dir`)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from openremedy.core.models import Finding
from openremedy.plugins.scanners.checkov import CheckovScanner
from openremedy.plugins.scanners.gitleaks import GitleaksScanner
from openremedy.plugins.scanners.grype import GrypeScanner
from openremedy.plugins.scanners.ocsf import OcsfScanner
from openremedy.plugins.scanners.osv import OsvScanner
from openremedy.plugins.scanners.prowler import ProwlerScanner
from openremedy.plugins.scanners.sarif import SarifScanner
from openremedy.plugins.scanners.semgrep import SemgrepScanner
from openremedy.plugins.scanners.spectral import SpectralScanner
from openremedy.plugins.scanners.trivy import TrivyScanner


def _parse_first_json_value(text: str) -> Any:
    stripped = text.lstrip()
    if not stripped:
        return None
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        try:
            obj, _ = json.JSONDecoder().raw_decode(stripped)
            return obj
        except json.JSONDecodeError:
            return None


def detect_report_format(path: Path) -> str | None:
    """Inspect a JSON or SARIF report file and return its scanner format identifier."""
    if not path.exists() or not path.is_file():
        return None
    if path.suffix.lower() == ".sarif":
        return "sarif"
    if path.suffix.lower() != ".json":
        return None

    data = _parse_first_json_value(path.read_text(encoding="utf-8", errors="ignore"))
    if data is None:
        return None

    if isinstance(data, dict):
        # SARIF 2.1.0
        if "runs" in data and isinstance(data["runs"], list) and (
            "sarif" in str(data.get("$schema", "")).lower() or str(data.get("version", "")).startswith("2.")
        ):
            return "sarif"
        # Trivy JSON
        if "Results" in data and ("SchemaVersion" in data or "ArtifactName" in data):
            return "trivy"
        # Grype JSON
        if "matches" in data and isinstance(data["matches"], list) and ("descriptor" in data or "source" in data):
            return "grype"
        # Checkov single-doc JSON
        if "check_type" in data and isinstance(data.get("results"), dict):
            return "checkov"
        # OSV-Scanner JSON vs Semgrep JSON (both have lowercase `results` list)
        if isinstance(data.get("results"), list):
            sample = next((r for r in data["results"] if isinstance(r, dict)), None)
            if sample is not None:
                if "packages" in sample and "source" in sample:
                    return "osv"
                if "check_id" in sample and "path" in sample:
                    return "semgrep"
            if "errors" in data and "version" in data:
                return "semgrep"
        # Generic OCSF Vulnerability / Detection Finding (Wiz, AWS Security Hub, Tenable, CrowdStrike)
        if data.get("class_uid") in {2001, 2002, 2004} or (
            "finding_info" in data and "vulnerabilities" in data
        ):
            return "ocsf"
        # Prowler OCSF / Cloud CSPM wrapper
        if "finding_info" in data and ("cloud" in data or "resources" in data):
            return "prowler"
        return None

    if isinstance(data, list) and data:
        first = next((item for item in data if isinstance(item, dict)), None)
        if first is None:
            return None
        if "check_type" in first and isinstance(first.get("results"), dict):
            return "checkov"
        if "RuleID" in first and ("File" in first or "Secret" in first or "Match" in first):
            return "gitleaks"
        if first.get("class_uid") in {2001, 2002, 2004} or (
            "finding_info" in first and "vulnerabilities" in first
        ):
            return "ocsf"
        if ("finding_info" in first and ("cloud" in first or "resources" in first)) or (
            "CheckID" in first and ("StatusExtended" in first or "ServiceName" in first)
        ):
            return "prowler"
        if "code" in first and "path" in first and "range" in first:
            return "spectral"
    return None


def ingest_reports_directory(
    reports_dir: Path,
    *,
    repo_url: str = "",
    extra_scanners: dict[str, Any] | None = None,
) -> tuple[list[Finding], dict[str, int]]:
    """Auto-discover and ingest all supported scanner reports inside a directory."""
    scanners: dict[str, Any] = {
        "sarif": SarifScanner(),
        "trivy": TrivyScanner(),
        "semgrep": SemgrepScanner(),
        "grype": GrypeScanner(),
        "checkov": CheckovScanner(),
        "osv": OsvScanner(),
        "gitleaks": GitleaksScanner(),
        "prowler": ProwlerScanner(),
        "spectral": SpectralScanner(),
        "ocsf": OcsfScanner(),
    }
    if extra_scanners:
        scanners.update(extra_scanners)

    findings: list[Finding] = []
    counts_by_format: dict[str, int] = {}

    if not reports_dir.exists() or not reports_dir.is_dir():
        return findings, counts_by_format

    for candidate in sorted(reports_dir.rglob("*")):
        if not candidate.is_file() or candidate.suffix.lower() not in {".json", ".sarif"}:
            continue
        fmt = detect_report_format(candidate)
        if fmt is None or fmt not in scanners:
            continue
        ingested = scanners[fmt].ingest(candidate, repo_url=repo_url)
        findings.extend(ingested)
        counts_by_format[fmt] = counts_by_format.get(fmt, 0) + len(ingested)

    return findings, counts_by_format
