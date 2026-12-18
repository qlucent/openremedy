"""Deduplication, FixUnit grouping, prioritization, and strategy routing."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from pathlib import Path

from openremedy.core.models import Domain, Finding, FixStrategy, FixUnit, Severity

# Breaking major-version triggers that require co-upgrading sibling packages in the same manifest
# Format: (trigger_pkg, min_target_major, partner_pkgs)
_CO_UPGRADE_TRIGGERS: tuple[tuple[str, int, tuple[str, ...]], ...] = (
    ("urllib3", 2, ("requests", "botocore", "boto3")),
    ("pydantic", 2, ("fastapi",)),
    ("react", 18, ("react-dom",)),
    ("jackson-databind", 3, ("jackson-core", "jackson-annotations")),
)


def _norm_path(path: str | None) -> str:
    norm = (path or "").replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _is_dockerfile_path(path: str) -> bool:
    name = Path(path).name.lower() if path else ""
    return name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile")


def _is_k8s_or_tf_finding(f: Finding, norm_file: str) -> bool:
    if f.domain == Domain.IAC:
        return True
    low_file = norm_file.lower()
    low_rule = (f.rule_id or "").lower()
    if low_file.endswith(".tf"):
        return True
    if ".github/workflows/" in low_file and low_file.endswith((".yaml", ".yml")):
        return True
    fname = Path(low_file).name
    if fname.startswith(("openapi", "swagger")) and low_file.endswith((".yaml", ".yml", ".json")):
        return True
    if fname.startswith("values") and low_file.endswith((".yaml", ".yml")):
        return True
    return low_file.endswith((".yaml", ".yml")) and (
        "kubernetes" in low_rule
        or "k8s" in low_rule
        or "github-actions" in low_rule
        or "openapi" in low_rule
        or low_rule.startswith(("ckv_k8s_", "ckv_gha_", "ckv2_gha_", "ckv_openapi_", "ksv"))
    )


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
        if any(
            _is_dockerfile_path(_norm_path(f.manifest_path or (f.location.file_path if f.location else "")))
            for f in findings
        ):
            return FixStrategy.DOCKERFILE_FIX
        return FixStrategy.LLM_AGENT

    if domain == Domain.CODE:
        if any(f.raw_metadata.get("autofix_hint") for f in findings):
            return FixStrategy.SEMGREP_AUTOFIX
        return FixStrategy.LLM_AGENT

    if domain == Domain.IAC:
        if any(
            _is_dockerfile_path(_norm_path(f.manifest_path or (f.location.file_path if f.location else "")))
            for f in findings
        ):
            return FixStrategy.DOCKERFILE_FIX
        return FixStrategy.IAC_FIX

    if domain in {Domain.API, Domain.CICD}:
        return FixStrategy.IAC_FIX

    if domain == Domain.CLOUD:
        if any(_norm_path(f.manifest_path or (f.location.file_path if f.location else "")).endswith(".tf") for f in findings):
            return FixStrategy.IAC_FIX
        return FixStrategy.SUGGEST_ONLY

    if domain == Domain.SECRETS:
        return FixStrategy.SUGGEST_ONLY

    return FixStrategy.SUGGEST_ONLY


def group_findings(
    findings: list[Finding],
    min_severity: Severity = Severity.MEDIUM,
    skip_unfixed_packages: bool = True,
    skip_unreachable: bool = False,
    rollup_low_risk: bool = False,
    rollup_max_packages: int = 15,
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

    # 2. Group into FixUnits with cross-scanner file deduplication (prevents competing PRs on same file)
    buckets: dict[tuple[str, Domain, str], list[Finding]] = defaultdict(list)
    for f in deduped.values():
        file_path = _norm_path(f.manifest_path or (f.location.file_path if f.location else ""))
        if f.domain == Domain.PACKAGE:
            # Group all CVEs for the same package + manifest into 1 upgrade PR
            group_key = f"pkg:{file_path}:{f.package_name or f.id}"
            bucket_domain = Domain.PACKAGE
        elif _is_dockerfile_path(file_path) and not (f.image_ref and f.fixed_version):
            # Unify Trivy Container + Checkov IaC + Semgrep Dockerfile rules into 1 PR per Dockerfile
            group_key = f"dockerfile:{file_path}"
            bucket_domain = Domain.CONTAINER
        elif f.domain == Domain.CONTAINER:
            group_key = f"img:{f.image_ref or file_path or 'Dockerfile'}"
            bucket_domain = Domain.CONTAINER
        elif f.domain == Domain.SECRETS:
            group_key = f"secrets:{f.rule_id or 'secret'}:{file_path}"
            bucket_domain = Domain.SECRETS
        elif f.domain == Domain.CLOUD:
            res_uid = str(f.raw_metadata.get("resource_uid") or f.rule_id or f.id)
            group_key = f"cloud:{f.rule_id or 'cspm'}:{res_uid}"
            bucket_domain = Domain.CLOUD
        elif f.domain == Domain.API or (
            Path(file_path.lower()).name.startswith(("openapi", "swagger"))
            and file_path.lower().endswith((".yaml", ".yml", ".json"))
        ):
            group_key = f"api:{file_path}"
            bucket_domain = Domain.API
        elif f.domain == Domain.CICD or (
            ".github/workflows/" in file_path.lower() and file_path.lower().endswith((".yaml", ".yml"))
        ):
            group_key = f"cicd:{file_path}"
            bucket_domain = Domain.CICD
        elif _is_k8s_or_tf_finding(f, file_path):
            # Unify Checkov + Trivy Config + Semgrep Kubernetes/Terraform rules into 1 PR per IaC file
            group_key = f"iac:{file_path}"
            bucket_domain = Domain.IAC
        else:
            # SAST code alerts: group by rule + file path
            group_key = f"code:{f.rule_id or f.title}:{file_path}"
            bucket_domain = Domain.CODE
        buckets[(f.repo_url, bucket_domain, group_key)].append(f)

    # 2b. Merge conflicting sibling package buckets in the same manifest into 1 atomic co-upgrade PR
    buckets = _merge_co_upgrade_buckets(buckets)

    # 2c. Optional Rollup / Batch PR Mode: batch non-critical, non-major package bumps per manifest
    if rollup_low_risk:
        buckets = _merge_rollup_buckets(buckets, max_packages=max(2, rollup_max_packages))

    # 3. Build prioritized FixUnits
    units: list[FixUnit] = []
    for (repo_url, domain, group_key), group_items in buckets.items():
        unit_id = "FIX-" + hashlib.sha256(f"{repo_url}|{group_key}".encode()).hexdigest()[:10].upper()
        target_files = sorted(
            {
                _norm_path(path)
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
        summary = _build_summary(domain, group_items, is_rollup=group_key.startswith("rollup:"))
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


def _max_target_major(items: list[Finding]) -> int:
    versions = [f.fixed_version for f in items if f.fixed_version]
    if not versions:
        return 0
    best = max(versions, key=_version_tuple)
    return _version_tuple(best)[0]


def _merge_co_upgrade_buckets(
    buckets: dict[tuple[str, Domain, str], list[Finding]],
) -> dict[tuple[str, Domain, str], list[Finding]]:
    """Combine conflicting sibling packages into one coordinated FixUnit when a breaking major jump occurs."""
    pkg_by_manifest: dict[tuple[str, str], dict[str, tuple[str, Domain, str]]] = defaultdict(dict)
    for key in buckets:
        repo_url, dom, gkey = key
        if dom != Domain.PACKAGE or not gkey.startswith("pkg:"):
            continue
        parts = gkey.split(":", 2)
        if len(parts) != 3:
            continue
        manifest, pkg_name = parts[1], parts[2].lower()
        pkg_by_manifest[(repo_url, manifest)][pkg_name] = key

    consumed: set[tuple[str, Domain, str]] = set()
    merged: dict[tuple[str, Domain, str], list[Finding]] = {}

    for (repo_url, manifest), pkg_map in pkg_by_manifest.items():
        for trigger_pkg, min_major, partners in _CO_UPGRADE_TRIGGERS:
            trig_key = pkg_map.get(trigger_pkg)
            if trig_key is None or trig_key in consumed:
                continue
            if _max_target_major(buckets[trig_key]) < min_major:
                continue
            present_partners = [p for p in partners if p in pkg_map and pkg_map[p] not in consumed]
            if not present_partners:
                continue
            group_pkgs = sorted([trigger_pkg, *present_partners])
            combined_items: list[Finding] = []
            for p in group_pkgs:
                orig_key = pkg_map[p]
                consumed.add(orig_key)
                combined_items.extend(buckets[orig_key])
            new_key = (repo_url, Domain.PACKAGE, f"pkg:{manifest}:{'+'.join(group_pkgs)}")
            merged[new_key] = combined_items

    for key, items in buckets.items():
        if key not in consumed:
            merged[key] = items
    return merged


def _is_rollup_eligible(items: list[Finding]) -> bool:
    """Return True when a package FixUnit is safe to batch (no CRITICAL/KEV and no major version jump)."""
    for f in items:
        if f.severity == Severity.CRITICAL or f.is_kev:
            return False
        if not f.fixed_version:
            return False
        if f.installed_version:
            old_maj = _version_tuple(f.installed_version)[0]
            new_maj = _version_tuple(f.fixed_version)[0]
            if new_maj > old_maj:
                return False
    return True


def _merge_rollup_buckets(
    buckets: dict[tuple[str, Domain, str], list[Finding]],
    *,
    max_packages: int = 15,
) -> dict[tuple[str, Domain, str], list[Finding]]:
    """Batch eligible non-critical, non-major SCA upgrades sharing a manifest into 1 Rollup PR."""
    eligible_by_manifest: dict[tuple[str, str], list[tuple[str, Domain, str]]] = defaultdict(list)
    for key, items in buckets.items():
        repo_url, dom, gkey = key
        if dom != Domain.PACKAGE or not gkey.startswith("pkg:"):
            continue
        parts = gkey.split(":", 2)
        if len(parts) != 3 or "+" in parts[2]:
            continue
        if _is_rollup_eligible(items):
            eligible_by_manifest[(repo_url, parts[1])].append(key)

    consumed: set[tuple[str, Domain, str]] = set()
    merged: dict[tuple[str, Domain, str], list[Finding]] = {}

    for (repo_url, manifest), keys in sorted(eligible_by_manifest.items()):
        if len(keys) < 2:
            continue
        sorted_keys = sorted(keys, key=lambda k: k[2])
        for chunk_idx in range(0, len(sorted_keys), max_packages):
            chunk = sorted_keys[chunk_idx : chunk_idx + max_packages]
            if len(chunk) < 2:
                continue
            combined: list[Finding] = []
            for k in chunk:
                consumed.add(k)
                combined.extend(buckets[k])
            suffix = f":{chunk_idx // max_packages + 1}" if chunk_idx > 0 else ""
            merged[(repo_url, Domain.PACKAGE, f"rollup:{manifest}{suffix}")] = combined

    for key, items in buckets.items():
        if key not in consumed:
            merged[key] = items
    return merged


def _version_tuple(ver: str) -> tuple[int, ...]:
    nums = [int(p) for p in re.findall(r"\d+", ver)]
    return tuple(nums) if nums else (0,)


def _build_summary(domain: Domain, findings: list[Finding], *, is_rollup: bool = False) -> str:
    cves = sorted({f.cve_id for f in findings if f.cve_id})
    if domain == Domain.PACKAGE:
        by_pkg: dict[str, list[str]] = defaultdict(list)
        for f in findings:
            pkg_name = f.package_name or "dependency"
            if f.fixed_version:
                by_pkg[pkg_name].append(f.fixed_version)
            else:
                by_pkg.setdefault(pkg_name, [])
        cve_str = f" ({', '.join(cves[:3])}{'...' if len(cves) > 3 else ''})" if cves else ""
        if is_rollup and len(by_pkg) > 1:
            manifest = _norm_path(findings[0].manifest_path or "manifest")
            preview = ", ".join(
                f"{pkg}->{max(vers, key=_version_tuple) if vers else 'latest'}"
                for pkg, vers in sorted(by_pkg.items())[:4]
            )
            more = f" +{len(by_pkg) - 4} more" if len(by_pkg) > 4 else ""
            return f"Rollup: upgrade {len(by_pkg)} packages in {manifest} ({preview}{more})"
        if len(by_pkg) > 1:
            parts = [
                f"{pkg} to {max(vers, key=_version_tuple) if vers else 'latest safe'}"
                for pkg, vers in sorted(by_pkg.items())
            ]
            return f"Co-upgrade {' + '.join(parts)}{cve_str}"
        pkg = next(iter(by_pkg), "dependency")
        vers = by_pkg[pkg]
        target_ver = max(vers, key=_version_tuple) if vers else "latest safe"
        return f"Upgrade {pkg} to {target_ver}{cve_str}"
    if domain == Domain.CONTAINER:
        target = findings[0].image_ref or findings[0].manifest_path or (
            findings[0].location.file_path if findings[0].location else "container image"
        )
        return f"Remediate {len(findings)} container vulnerability(ies) in {target}"
    if domain == Domain.IAC:
        target = findings[0].manifest_path or (
            findings[0].location.file_path if findings[0].location else "IaC manifest"
        )
        return f"Harden {len(findings)} IaC misconfiguration(s) in {target}"
    if domain == Domain.CLOUD:
        provider = (findings[0].ecosystem or "cloud").upper()
        return f"Remediate {len(findings)} {provider} cloud posture finding(s): {findings[0].title[:80]}"
    if domain == Domain.API:
        target = findings[0].manifest_path or (
            findings[0].location.file_path if findings[0].location else "OpenAPI spec"
        )
        return f"Harden {len(findings)} API security issue(s) in {target}"
    if domain == Domain.CICD:
        target = findings[0].manifest_path or (
            findings[0].location.file_path if findings[0].location else "CI workflow"
        )
        return f"Harden {len(findings)} CI/CD workflow rule(s) in {target}"
    if domain == Domain.SECRETS:
        loc = findings[0].location.file_path if findings[0].location else "repository"
        return f"Rotate & remove hardcoded secret ({findings[0].rule_id or 'secret'}) in {loc}"
    rule = findings[0].rule_id or findings[0].title
    loc = findings[0].location.file_path if findings[0].location else "source"
    return f"Fix {rule} in {loc}"


def _merge_reachable(first: bool | None, second: bool | None) -> bool | None:
    if first is True or second is True:
        return True
    if first is False or second is False:
        return False
    return None
