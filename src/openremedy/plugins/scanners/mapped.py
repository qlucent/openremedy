"""Declarative YAML field-mapper ingestor for commercial & custom security scanners.

Lets enterprise teams onboard Wiz, Qualys, Tenable, Traceable, Akamai API, or internal
JSON/NDJSON exports in ~15 lines of YAML with zero Python code.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from openremedy.core.models import CodeLocation, Domain, Finding, Severity
from openremedy.plugins.base import ScannerPlugin

_INDEX_RE = re.compile(r"^([^\[]+)\[(\d+)\]$")


class MapperSpec(BaseModel):
    """Declarative JSON-to-Finding mapping specification loaded from YAML."""

    name: str = "custom"
    default_domain: Domain = Domain.CLOUD
    records_path: str = ""
    fields: dict[str, str | list[str]] = Field(default_factory=dict)
    severity_map: dict[str, str] = Field(default_factory=dict)
    skip_when: dict[str, list[str]] = Field(default_factory=dict)


def load_mapper_spec(path: Path) -> MapperSpec:
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ValueError(f"Mapper file {path} must be a YAML mapping.")
    return MapperSpec.model_validate(raw)


def _get_path(obj: Any, dotted: str) -> Any:
    """Resolve dot/index paths like `data.issues.nodes` or `vulnerabilities[0].cve`."""
    if not dotted:
        return obj
    cur = obj
    for part in dotted.split("."):
        if cur is None:
            return None
        m = _INDEX_RE.match(part)
        if m:
            key, idx = m.group(1), int(m.group(2))
            if isinstance(cur, dict):
                cur = cur.get(key)
            else:
                return None
            if isinstance(cur, list) and idx < len(cur):
                cur = cur[idx]
            else:
                return None
        elif isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list) and part.isdigit():
            idx = int(part)
            cur = cur[idx] if idx < len(cur) else None
        else:
            return None
    return cur


def _extract_field(record: dict[str, Any], spec_val: str | list[str] | None) -> Any:
    if not spec_val:
        return None
    paths = [spec_val] if isinstance(spec_val, str) else spec_val
    for p in paths:
        val = _get_path(record, p)
        if val is not None and val != "":
            return val
    return None


def _normalize_severity(raw_val: Any, custom_map: dict[str, str]) -> Severity:
    if raw_val is None:
        return Severity.MEDIUM
    key = str(raw_val).strip()
    mapped = custom_map.get(key) or custom_map.get(key.lower()) or custom_map.get(key.upper()) or key
    low = str(mapped).strip().lower()
    if low in {"critical", "crit", "urgent", "5"}:
        return Severity.CRITICAL
    if low in {"high", "error", "4"}:
        return Severity.HIGH
    if low in {"medium", "moderate", "warn", "warning", "3"}:
        return Severity.MEDIUM
    if low in {"low", "info", "informational", "2", "1"}:
        return Severity.LOW
    return Severity.MEDIUM


class MappedJsonScanner(ScannerPlugin):
    """Ingests arbitrary commercial or internal scanner JSON/NDJSON using a YAML MapperSpec."""

    name = "mapped"

    def __init__(self, spec: MapperSpec) -> None:
        self.spec = spec
        self.name = f"mapped:{spec.name}"

    @classmethod
    def from_yaml(cls, mapper_path: Path) -> MappedJsonScanner:
        return cls(load_mapper_spec(mapper_path))

    def ingest(self, report_path: Path, repo_url: str = "") -> list[Finding]:
        text = report_path.read_text(encoding="utf-8", errors="ignore").strip()
        if not text:
            return []

        records: list[dict[str, Any]] = []
        try:
            root = json.loads(text)
            extracted = _get_path(root, self.spec.records_path) if self.spec.records_path else root
            if isinstance(extracted, list):
                records = [r for r in extracted if isinstance(r, dict)]
            elif isinstance(extracted, dict):
                records = [extracted]
        except json.JSONDecodeError:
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

        findings: list[Finding] = []
        fmap = self.spec.fields
        for rec in records:
            # Skip resolved/passing records configured in skip_when
            skip = False
            for skip_path, disallowed in self.spec.skip_when.items():
                val = _get_path(rec, skip_path)
                if val is not None and str(val).strip().lower() in {d.lower() for d in disallowed}:
                    skip = True
                    break
            if skip:
                continue

            raw_dom = _extract_field(rec, fmap.get("domain"))
            try:
                domain = Domain(str(raw_dom).strip().lower()) if raw_dom else self.spec.default_domain
            except ValueError:
                domain = self.spec.default_domain

            sev = _normalize_severity(_extract_field(rec, fmap.get("severity")), self.spec.severity_map)
            rule_id = _extract_field(rec, fmap.get("rule_id"))
            cve_id = _extract_field(rec, fmap.get("cve_id"))
            title = str(_extract_field(rec, fmap.get("title")) or rule_id or cve_id or f"{self.spec.name} finding")
            desc = str(_extract_field(rec, fmap.get("description")) or title)[:1200]
            pkg_name = _extract_field(rec, fmap.get("package_name"))
            inst_ver = _extract_field(rec, fmap.get("installed_version"))
            fix_ver = _extract_field(rec, fmap.get("fixed_version"))
            manifest = _extract_field(rec, fmap.get("manifest_path"))
            file_path = _extract_field(rec, fmap.get("file_path")) or manifest
            start_line = _extract_field(rec, fmap.get("start_line"))
            image_ref = _extract_field(rec, fmap.get("image_ref"))
            rec_repo = str(_extract_field(rec, fmap.get("repo_url")) or repo_url)
            res_uid = _extract_field(rec, fmap.get("resource_uid"))
            ecosystem = _extract_field(rec, fmap.get("ecosystem"))

            norm_file = str(file_path).replace("\\", "/").lstrip("/") if file_path else None
            norm_manifest = str(manifest).replace("\\", "/").lstrip("/") if manifest else norm_file
            loc = (
                CodeLocation(file_path=norm_file, start_line=max(1, int(start_line or 1)))
                if norm_file
                else None
            )

            findings.append(
                Finding(
                    scanner=self.spec.name,
                    domain=domain,
                    severity=sev,
                    cve_id=str(cve_id).strip() if cve_id else None,
                    rule_id=str(rule_id).strip() if rule_id else (str(cve_id).strip() if cve_id else None),
                    title=title,
                    description=desc,
                    repo_url=rec_repo,
                    package_name=str(pkg_name).strip() if pkg_name else None,
                    installed_version=str(inst_ver).strip() if inst_ver else None,
                    fixed_version=str(fix_ver).strip() if fix_ver else None,
                    ecosystem=str(ecosystem).strip().lower() if ecosystem else None,
                    manifest_path=norm_manifest,
                    image_ref=str(image_ref).strip() if image_ref else None,
                    location=loc,
                    raw_metadata={
                        "vendor_mapper": self.spec.name,
                        "resource_uid": str(res_uid or ""),
                    },
                )
            )
        return findings
