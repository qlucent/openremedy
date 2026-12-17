"""OpenVEX and CycloneDX VEX ingestion and vulnerability suppression filtering."""

from __future__ import annotations

import json
from enum import StrEnum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from openremedy.core.models import Finding


class VexStatus(StrEnum):
    NOT_AFFECTED = "not_affected"
    FIXED = "fixed"
    AFFECTED = "affected"
    UNDER_INVESTIGATION = "under_investigation"


_SUPPRESSING_STATUSES = {VexStatus.NOT_AFFECTED, VexStatus.FIXED}

_CYCLONEDX_STATE_MAP: dict[str, VexStatus] = {
    "not_affected": VexStatus.NOT_AFFECTED,
    "false_positive": VexStatus.NOT_AFFECTED,
    "resolved": VexStatus.FIXED,
    "resolved_with_pedigree": VexStatus.FIXED,
    "exploitable": VexStatus.AFFECTED,
    "in_triage": VexStatus.UNDER_INVESTIGATION,
}


class VexStatement(BaseModel):
    vuln_id: str
    status: VexStatus
    products: list[str] = Field(default_factory=list)
    justification: str | None = None
    impact_statement: str | None = None
    source_format: str = "openvex"


class SuppressedFinding(BaseModel):
    finding: Finding
    status: VexStatus
    justification: str | None = None
    impact_statement: str | None = None
    source_format: str = "openvex"

    @property
    def reason_summary(self) -> str:
        parts = [f"Suppressed via {self.source_format.upper()} VEX ({self.status.value})"]
        if self.justification:
            parts.append(f"justification={self.justification}")
        if self.impact_statement:
            parts.append(self.impact_statement)
        return ": ".join(parts)


class VexFilterResult(BaseModel):
    active_findings: list[Finding] = Field(default_factory=list)
    suppressed: list[SuppressedFinding] = Field(default_factory=list)


def load_vex_statements(path: Path) -> list[VexStatement]:
    """Parse OpenVEX (v0.2+) or CycloneDX VEX (1.4-1.6) JSON into canonical VexStatement list."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        return []

    if str(data.get("bomFormat", "")).lower() == "cyclonedx" or "vulnerabilities" in data:
        return _parse_cyclonedx_vex(data)
    if "statements" in data or "openvex" in str(data.get("@context", "")).lower():
        return _parse_openvex(data)
    return []


def apply_vex_filter(
    findings: list[Finding],
    statements: list[VexStatement],
) -> VexFilterResult:
    """Filter out findings asserted as `not_affected` or `fixed` in VEX statements."""
    if not statements:
        return VexFilterResult(active_findings=list(findings))

    active: list[Finding] = []
    suppressed: list[SuppressedFinding] = []

    for finding in findings:
        matched = _find_suppressing_statement(finding, statements)
        if matched is not None:
            suppressed.append(
                SuppressedFinding(
                    finding=finding,
                    status=matched.status,
                    justification=matched.justification,
                    impact_statement=matched.impact_statement,
                    source_format=matched.source_format,
                )
            )
        else:
            active.append(finding)

    return VexFilterResult(active_findings=active, suppressed=suppressed)


def _parse_openvex(data: dict[str, Any]) -> list[VexStatement]:
    statements: list[VexStatement] = []
    for item in data.get("statements") or []:
        vuln_obj = item.get("vulnerability")
        if isinstance(vuln_obj, dict):
            vuln_id = str(vuln_obj.get("name") or vuln_obj.get("@id") or "").strip()
        else:
            vuln_id = str(vuln_obj or "").strip()
        if not vuln_id:
            continue

        raw_status = str(item.get("status") or "").lower().strip()
        try:
            status = VexStatus(raw_status)
        except ValueError:
            continue

        products: list[str] = []
        for prod in item.get("products") or []:
            if isinstance(prod, dict):
                pid = prod.get("@id") or prod.get("identifiers", {}).get("purl") or ""
                if pid:
                    products.append(str(pid))
                for sub in prod.get("subcomponents") or []:
                    if isinstance(sub, dict) and sub.get("@id"):
                        products.append(str(sub["@id"]))
            elif isinstance(prod, str):
                products.append(prod)

        statements.append(
            VexStatement(
                vuln_id=vuln_id,
                status=status,
                products=products,
                justification=item.get("justification"),
                impact_statement=item.get("impact_statement"),
                source_format="openvex",
            )
        )
    return statements


def _parse_cyclonedx_vex(data: dict[str, Any]) -> list[VexStatement]:
    statements: list[VexStatement] = []
    for vuln in data.get("vulnerabilities") or []:
        vuln_id = str(vuln.get("id") or "").strip()
        analysis = vuln.get("analysis") or {}
        raw_state = str(analysis.get("state") or "").lower().strip()
        status = _CYCLONEDX_STATE_MAP.get(raw_state)
        if not vuln_id or status is None:
            continue

        products = [
            str(aff["ref"])
            for aff in (vuln.get("affects") or [])
            if isinstance(aff, dict) and aff.get("ref")
        ]
        statements.append(
            VexStatement(
                vuln_id=vuln_id,
                status=status,
                products=products,
                justification=analysis.get("justification"),
                impact_statement=analysis.get("detail"),
                source_format="cyclonedx",
            )
        )
    return statements


def _find_suppressing_statement(
    finding: Finding,
    statements: list[VexStatement],
) -> VexStatement | None:
    finding_ids = {
        vid.upper()
        for vid in (finding.cve_id, finding.rule_id)
        if vid
    }
    if not finding_ids:
        return None

    for stmt in statements:
        if stmt.status not in _SUPPRESSING_STATUSES:
            continue
        if stmt.vuln_id.upper() not in finding_ids:
            continue
        if _product_matches(finding, stmt.products):
            return stmt
    return None


def _product_matches(finding: Finding, products: list[str]) -> bool:
    if not products:
        return True  # Unscoped statement applies to all targets for this CVE
    candidates = [
        c.lower()
        for c in (
            finding.package_name,
            finding.image_ref,
            finding.manifest_path,
            finding.repo_url,
            str(finding.raw_metadata.get("purl") or ""),
        )
        if c
    ]
    if not candidates:
        return True
    for prod in products:
        prod_lower = prod.lower()
        if any(cand in prod_lower or prod_lower in cand for cand in candidates):
            return True
    return False
