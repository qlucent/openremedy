"""Generic SARIF 2.1.0 scanner plugin (CodeQL, Semgrep, Trivy SARIF, Snyk, Checkov)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from openremedy.core.models import CodeLocation, Domain, Finding, Severity

_CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


class SarifScanner:
    name = "sarif"

    def ingest(self, source: Path, repo_url: str = "") -> list[Finding]:
        data = json.loads(source.read_text(encoding="utf-8"))
        findings: list[Finding] = []

        for run in data.get("runs", []):
            driver = run.get("tool", {}).get("driver", {})
            tool_name = (driver.get("name") or "sarif").lower()
            rules_index = {
                rule["id"]: rule for rule in driver.get("rules", []) if "id" in rule
            }

            for result in run.get("results", []):
                rule_id = result.get("ruleId") or ""
                rule_meta = rules_index.get(rule_id, {})
                message = result.get("message", {}).get("text", "") or rule_id
                severity = _map_sarif_severity(result, rule_meta)
                cwe_ids = _extract_cwes(rule_meta, message)
                cve_id = _extract_cve(rule_id, message)
                location = _extract_location(result)

                domain = Domain.PACKAGE if cve_id else Domain.CODE
                title = (
                    rule_meta.get("shortDescription", {}).get("text")
                    or rule_meta.get("name")
                    or rule_id
                    or message[:80]
                )
                description = (
                    rule_meta.get("fullDescription", {}).get("text")
                    or message
                )

                findings.append(
                    Finding(
                        scanner=tool_name,
                        domain=domain,
                        severity=severity,
                        cve_id=cve_id,
                        cwe_ids=cwe_ids,
                        rule_id=rule_id or None,
                        title=title,
                        description=description,
                        repo_url=repo_url,
                        location=location,
                        raw_metadata={
                            "sarif_level": result.get("level"),
                            "properties": result.get("properties", {}),
                        },
                    )
                )

        return findings


def _map_sarif_severity(result: dict[str, Any], rule_meta: dict[str, Any]) -> Severity:
    props = rule_meta.get("properties", {})
    sec_sev = props.get("security-severity")
    if sec_sev is not None:
        try:
            score = float(sec_sev)
            if score >= 9.0:
                return Severity.CRITICAL
            if score >= 7.0:
                return Severity.HIGH
            if score >= 4.0:
                return Severity.MEDIUM
            return Severity.LOW
        except (TypeError, ValueError):
            pass

    level = (
        result.get("level")
        or rule_meta.get("defaultConfiguration", {}).get("level")
        or ""
    ).lower()
    return {
        "error": Severity.HIGH,
        "warning": Severity.MEDIUM,
        "note": Severity.LOW,
    }.get(level, Severity.MEDIUM)


def _extract_cwes(rule_meta: dict[str, Any], message: str) -> list[str]:
    found: set[str] = set()
    tags = rule_meta.get("properties", {}).get("tags", [])
    for item in [*tags, message]:
        for match in _CWE_RE.findall(str(item)):
            found.add(match.upper())
    return sorted(found)


def _extract_cve(rule_id: str, message: str) -> str | None:
    for text in (rule_id, message):
        match = _CVE_RE.search(text)
        if match:
            return match.group(0).upper()
    return None


def _extract_location(result: dict[str, Any]) -> CodeLocation | None:
    locations = result.get("locations") or []
    if not locations:
        return None
    phys = locations[0].get("physicalLocation", {})
    uri = phys.get("artifactLocation", {}).get("uri", "")
    region = phys.get("region", {})
    snippet = region.get("snippet", {}).get("text")

    # Extract CodeQL-style taint/dataflow path if present
    dataflow_steps: list[str] = []
    for flow in result.get("codeFlows", []):
        for thread_flow in flow.get("threadFlows", []):
            for loc in thread_flow.get("locations", []):
                step_loc = loc.get("location", {})
                step_msg = step_loc.get("message", {}).get("text", "")
                step_phys = step_loc.get("physicalLocation", {})
                step_uri = step_phys.get("artifactLocation", {}).get("uri", "")
                step_line = step_phys.get("region", {}).get("startLine")
                if step_uri or step_msg:
                    dataflow_steps.append(f"{step_uri}:{step_line or '?'} - {step_msg}".strip())

    return CodeLocation(
        file_path=uri,
        start_line=region.get("startLine"),
        end_line=region.get("endLine"),
        snippet=snippet,
        dataflow_steps=dataflow_steps,
    )
