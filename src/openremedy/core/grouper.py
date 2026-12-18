"""Deduplication, FixUnit grouping, prioritization, and strategy routing."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict

from openremedy.core.models import Domain, Finding, FixStrategy, FixUnit, Severity


def compute_priority(findings: list[Finding]) -> float:
    """Compute a 0-100 risk priority score combining severity, KEV, EPSS, runtime, and reachability."""
    if not findings:
        return 0.0

    base = max(f.severity.rank for f in findings) * 18.0  # 0..72
    kev_bonus = 15.0 if any(f.is_kev for f in findings) else 0.0
    runtime_bonus = 10.0 if any(f.runtime_exposed for f in findings) else 0.0
    max_epss = max((f.epss_score or 0.0) for f in findings)
    epss_bonus = min(max_epss * 8.0, 8.0)
    volume_bonus = min(len(findings) * 0.5, 5.0)

    reachability_adj = 0.0
    if any(f.reachable is True for f in findings):
        reachability_adj = 8.0
    elif all(f.reachable is False for f in findings):
        reachability_adj = -15.0

    score = base + kev_bonus + runtime_bonus + epss_bonus + volume_bonus + reachability_adj
    return round(max(1.0, min(score, 100.0)), 2)


def select_strategy(domain: Domain, findings: list[Finding]) -> FixStrategy:
    """Route deterministically where mechanical fixes apply; escalate complex work to LLM agent."""
    if domain == Domain.PACKAGE:
        # Only bump if at least one finding specifies a fixed version
        if any(f.fixed_version for f in findings):
            return FixStrategy.DETERMINISTIC_BUMP
        return FixStrategy.SUGGEST_ONLY

    if domain == Domain.CONTAINER:
        # Container OS packages or base images prefer Copacetic when image digest + fixed versions exist
        if any(f.image_ref for f in findings) and any(f.fixed_version for f in findings):
            return FixStrategy.COPACETIC
        if any(f.manifest_path and "dockerfile" in f.manifest_path.lower() for f in findings):
            return FixStrategy.DOCKERFILE_FIX
        return FixStrategy.LLM_AGENT

    if domain == Domain.CODE:
        if any(f.raw_metadata.get("autofix_hint") for f in findings):
            return FixStrategy.SEMGREP_AUTOFIX
        return FixStrategy.LLM_AGENT

    if domain == Domain.IAC:
        if any(f.manifest_path and "dockerfile" in f.manifest_path.lower() for f in findings):
            return FixStrategy.DOCKERFILE_FIX
        return FixStrategy.IAC_FIX

    return FixStrategy.SUGGEST_ONLY


def group_findings(
    findings: list[Finding],
    min_severity: Severity = Severity.MEDIUM,
    skip_unfixed_packages: bool = True,
    skip_unreachable: bool = False,
) -> list[FixUnit]:
    """Deduplicate findings and group them into 1-PR-per-FixUnit work items."""
    # 1. Deduplicate by fingerprint, keeping highest risk metadata
    deduped: dict[str, Finding] = {}
    for finding in findings:
        if finding.severity.rank < min_severity.rank:
            continue
        if (
            skip_unfixed_packages
            and finding.domain == Domain.PACKAGE
            and not finding.fixed_version
        ):
            continue
        existing = deduped.get(finding.id)
        if existing is None:
            deduped[finding.id] = finding
        else:
            merged_reachable = _merge_reachable(existing.reachable, finding.reachable)
            # Merge enrichment flags (e.g., runtime exposure / reachability onto Trivy finding)
            merged = existing.model_copy(
                update={
                    "is_kev": existing.is_kev or finding.is_kev,
                    "runtime_exposed": existing.runtime_exposed or finding.runtime_exposed,
                    "reachable": merged_reachable,
                    "epss_score": max(
                        filter(None, [existing.epss_score, finding.epss_score]),
                        default=None,
                    ),
                    "fixed_version": existing.fixed_version or finding.fixed_version,
                }
            )
            deduped[finding.id] = merged

    if skip_unreachable:
        deduped = {fid: f for fid, f in deduped.items() if f.reachable is not False}

    # 2. Group into FixUnits
    buckets: dict[tuple[str, Domain, str], list[Finding]] = defaultdict(list)
    for f in deduped.values():
        if f.domain == Domain.PACKAGE:
            # Group all CVEs for the same package + manifest into 1 upgrade PR
            group_key = f"pkg:{f.manifest_path or ''}:{f.package_name or f.id}"
        elif f.domain == Domain.CONTAINER:
            # Group all container CVEs for the same image/Dockerfile into 1 PR
            group_key = f"img:{f.image_ref or f.manifest_path or 'Dockerfile'}"
        elif f.domain == Domain.IAC:
            # Group all IaC misconfigs in the same Terraform/K8s file into 1 PR
            file_path = f.manifest_path or (f.location.file_path if f.location else "")
            group_key = f"iac:{file_path}"
        else:
            # SAST code alerts: group by rule + file path
            file_path = f.location.file_path if f.location else ""
            group_key = f"code:{f.rule_id or f.title}:{file_path}"
        buckets[(f.repo_url, f.domain, group_key)].append(f)

    # 3. Build prioritized FixUnits
    units: list[FixUnit] = []
    for (repo_url, domain, group_key), group_items in buckets.items():
        unit_id = "FIX-" + hashlib.sha256(f"{repo_url}|{group_key}".encode()).hexdigest()[:10].upper()
        target_files = sorted(
            {
                path
                for item in group_items
                for path in [
                    item.manifest_path,
                    item.location.file_path if item.location else None,
                ]
                if path
            }
        )
        strategy = select_strategy(domain, group_items)
        priority = compute_priority(group_items)
        summary = _build_summary(domain, group_items)
        units.append(
            FixUnit(
                id=unit_id,
                repo_url=repo_url,
                domain=domain,
                findings=group_items,
                recommended_strategy=strategy,
                target_files=target_files,
                priority_score=priority,
                summary=summary,
            )
        )

    units.sort(key=lambda u: (-u.priority_score, u.id))
    return units


def _version_tuple(ver: str) -> tuple[int, ...]:
    nums = [int(p) for p in re.findall(r"\d+", ver)]
    return tuple(nums) if nums else (0,)


def _build_summary(domain: Domain, findings: list[Finding]) -> str:
    cves = sorted({f.cve_id for f in findings if f.cve_id})
    if domain == Domain.PACKAGE:
        pkg = findings[0].package_name or "dependency"
        fixed_versions = [f.fixed_version for f in findings if f.fixed_version]
        target_ver = max(fixed_versions, key=_version_tuple) if fixed_versions else "latest safe"
        cve_str = f" ({', '.join(cves[:3])}{'...' if len(cves) > 3 else ''})" if cves else ""
        return f"Upgrade {pkg} to {target_ver}{cve_str}"
    if domain == Domain.CONTAINER:
        target = findings[0].image_ref or findings[0].manifest_path or "container image"
        return f"Remediate {len(findings)} container vulnerability(ies) in {target}"
    if domain == Domain.IAC:
        target = findings[0].manifest_path or (
            findings[0].location.file_path if findings[0].location else "IaC manifest"
        )
        return f"Harden {len(findings)} IaC misconfiguration(s) in {target}"
    rule = findings[0].rule_id or findings[0].title
    loc = findings[0].location.file_path if findings[0].location else "source"
    return f"Fix {rule} in {loc}"


def _merge_reachable(first: bool | None, second: bool | None) -> bool | None:
    if first is True or second is True:
        return True
    if first is False or second is False:
        return False
    return None
