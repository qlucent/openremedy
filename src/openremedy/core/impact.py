"""Offline-first Pre-PR Blast Radius & Dependency Impact Analyzer (SCA, Code, Container, IaC)."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path

import yaml

from openremedy.core.config import classify_semver_bump, parse_semver_tuple
from openremedy.core.models import (
    Domain,
    FixUnit,
    ImpactReport,
    ImpactRisk,
    PatchProposal,
    VerificationResult,
)
from openremedy.core.ownership import AssetOwner

_SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    "target",
    ".mypy_cache",
    ".ruff_cache",
}

_PY_IMPORT_ALIASES: dict[str, tuple[str, ...]] = {
    "pyyaml": ("yaml",),
    "pillow": ("PIL",),
    "scikit-learn": ("sklearn",),
    "beautifulsoup4": ("bs4",),
    "python-dateutil": ("dateutil",),
    "pyjwt": ("jwt",),
    "psycopg2-binary": ("psycopg2",),
    "opencv-python": ("cv2",),
    "cryptography": ("cryptography",),
    "urllib3": ("urllib3",),
    "requests": ("requests",),
}

# Offline well-known peer/sibling compatibility rules:
# (upgraded_pkg, min_new_major, sibling_pkg, max_incompatible_sibling_version, guidance)
_KNOWN_PEER_CONFLICTS: tuple[tuple[str, int, str, tuple[int, int, int], str], ...] = (
    (
        "urllib3",
        2,
        "requests",
        (2, 30, 99),
        "requests < 2.31 constrains urllib3 < 2.0; coordinate upgrading requests alongside urllib3 2.x.",
    ),
    (
        "urllib3",
        2,
        "botocore",
        (1, 30, 99),
        "botocore < 1.31 constrains urllib3 < 2.0; upgrade botocore/boto3 together with urllib3 2.x.",
    ),
    (
        "urllib3",
        2,
        "boto3",
        (1, 27, 99),
        "Older boto3 releases pull botocore with urllib3 < 2.0 constraint; verify boto3/botocore compatibility.",
    ),
    (
        "pydantic",
        2,
        "fastapi",
        (0, 99, 99),
        "fastapi < 0.100 does not support pydantic v2; upgrade fastapi >= 0.100 together.",
    ),
    (
        "react",
        18,
        "react-dom",
        (17, 99, 99),
        "react 18+ requires matching react-dom 18+; keep react and react-dom majors aligned.",
    ),
    (
        "jackson-databind",
        3,
        "jackson-core",
        (2, 99, 99),
        "jackson-databind major must align with jackson-core and jackson-annotations.",
    ),
)

_REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*(?:==|>=|<=|~=|!=|>|<)\s*([0-9][^\s;,#]*)")
_JS_IMPORT_RE = re.compile(
    r"""(?:import\s+.*?\s+from\s+['"]([^'"]+)['"]|require\(\s*['"]([^'"]+)['"]\s*\))"""
)
_JAVA_IMPORT_RE = re.compile(r"^\s*import\s+(?:static\s+)?([A-Za-z0-9_.*]+)\s*;", re.MULTILINE)
_GO_IMPORT_RE = re.compile(r'"([^"]+)"')
_TF_RESOURCE_RE = re.compile(r'resource\s+"([^"]+)"\s+"([^"]+)"')
_SYMBOL_DEF_RE = re.compile(
    r"^\s*(?:export\s+)?(?:async\s+)?(?:def|function|class|func|public|private|protected)\s+"
    r"(?:(?:static|final|synchronized)\s+)*(?:[A-Za-z0-9_<>\[\]]+\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*[\(:{]",
    re.MULTILINE,
)


def _max_risk(current: ImpactRisk, candidate: ImpactRisk) -> ImpactRisk:
    return candidate if candidate.rank > current.rank else current


def _dedupe(items: list[str], limit: int = 25) -> list[str]:
    out: list[str] = []
    for item in items:
        val = item.strip()
        if val and val not in out:
            out.append(val)
            if len(out) >= limit:
                break
    return out


def _iter_repo_files(workspace_dir: Path, max_files: int = 600) -> list[Path]:
    files: list[Path] = []
    if not workspace_dir.exists():
        return files
    for path in workspace_dir.rglob("*"):
        if not path.is_file():
            continue
        if any(part in _SKIP_DIRS for part in path.relative_to(workspace_dir).parts):
            continue
        files.append(path)
        if len(files) >= max_files:
            break
    return files


def _highest_version(versions: list[str]) -> str | None:
    best: str | None = None
    best_tuple: tuple[int, int, int] = (-1, -1, -1)
    for v in versions:
        parsed = parse_semver_tuple(v)
        if parsed and parsed > best_tuple:
            best_tuple = parsed
            best = v
    return best or (versions[0] if versions else None)


def _added_diff_lines(diff: str) -> list[str]:
    lines: list[str] = []
    for raw in diff.splitlines():
        if raw.startswith("+") and not raw.startswith("+++"):
            lines.append(raw[1:])
    return lines


def _removed_diff_lines(diff: str) -> list[str]:
    lines: list[str] = []
    for raw in diff.splitlines():
        if raw.startswith("-") and not raw.startswith("---"):
            lines.append(raw[1:])
    return lines


class ImpactAnalyzer:
    """Computes offline pre-PR blast radius, dependency chains, runtime warnings, and checklists."""

    def analyze(
        self,
        workspace_dir: Path,
        fix_unit: FixUnit,
        patch: PatchProposal | None = None,
        verification: VerificationResult | None = None,
        owner: AssetOwner | None = None,
    ) -> ImpactReport:
        report = ImpactReport()
        files = _iter_repo_files(workspace_dir)
        edited_paths = [e.file_path for e in (patch.edits if patch else [])] or list(fix_unit.target_files)

        if fix_unit.domain == Domain.PACKAGE:
            self._analyze_sca(workspace_dir, files, fix_unit, edited_paths, report)
        elif fix_unit.domain == Domain.CONTAINER or _is_dockerfile_unit(edited_paths):
            self._analyze_container(workspace_dir, files, patch, edited_paths, report)
        elif fix_unit.domain == Domain.IAC:
            self._analyze_iac(workspace_dir, files, patch, edited_paths, report)
        elif fix_unit.domain == Domain.CODE:
            self._analyze_code(workspace_dir, files, fix_unit, patch, edited_paths, report)

        self._attach_service_graph(owner, report)
        self._attach_verification_and_blind_spots(fix_unit, verification, report)
        self._finalize_summary_and_checklist(fix_unit, report)
        return report

    # ------------------------------------------------------------------
    # 1. Package / SCA Impact
    # ------------------------------------------------------------------
    def _analyze_sca(
        self,
        workspace_dir: Path,
        files: list[Path],
        fix_unit: FixUnit,
        edited_paths: list[str],
        report: ImpactReport,
    ) -> None:
        # Collect every package upgraded in this FixUnit (supports atomic co-upgrades)
        pkg_upgrades: dict[str, tuple[str, str]] = {}
        for f in fix_unit.findings:
            if not f.package_name:
                continue
            p_key = f.package_name.lower()
            inst = f.installed_version or ""
            fix_v = f.fixed_version or ""
            prev = pkg_upgrades.get(p_key)
            if prev is None:
                pkg_upgrades[p_key] = (inst, fix_v)
            else:
                best_fix = _highest_version([v for v in (prev[1], fix_v) if v]) or ""
                pkg_upgrades[p_key] = (prev[0] or inst, best_fix)

        if not pkg_upgrades:
            return

        co_upgraded_targets = {k: v[1] for k, v in pkg_upgrades.items() if v[1]}
        all_parents: list[str] = []
        all_conflicts: list[str] = []
        all_siblings: list[str] = []
        all_calls: list[str] = []
        all_downstream: list[str] = []
        dep_types: list[str] = []
        bumps: list[str] = []
        ver_parts: list[str] = []
        edited_norm = {p.replace("\\", "/").lstrip("./") for p in edited_paths}
        risk = ImpactRisk.LOW

        for pkg, (installed, fixed) in sorted(pkg_upgrades.items()):
            bump = classify_semver_bump(installed, fixed) if installed and fixed else "unknown"
            bumps.append(bump)
            ver_parts.append(f"{pkg} {installed} -> {fixed}" if installed and fixed else pkg)

            dep_type, parents, sibling_versions, peer_conflicts, resolved_notes = _inspect_manifests_for_package(
                workspace_dir,
                files,
                pkg,
                fixed,
                edited_paths,
                co_upgraded_targets=co_upgraded_targets,
            )
            if dep_type:
                dep_types.append(dep_type)
            all_parents.extend(parents)
            all_conflicts.extend(peer_conflicts)
            report.verified_checks.extend(resolved_notes)

            all_siblings.extend(_find_sibling_manifests(workspace_dir, files, pkg, edited_norm))
            calls, down = _find_package_call_sites_and_downstream(workspace_dir, files, pkg)
            all_calls.extend(calls)
            all_downstream.extend(down)

            if bump == "major":
                risk = _max_risk(risk, ImpactRisk.HIGH)
                report.runtime_warnings.append(
                    f"Major version jump for `{pkg}` ({installed} -> {fixed}); review breaking API changes and deprecations."
                )
            elif bump == "minor" and (calls or parents or sibling_versions):
                risk = _max_risk(risk, ImpactRisk.MEDIUM)

        report.semver_bump = "major" if "major" in bumps else ("minor" if "minor" in bumps else (bumps[0] if bumps else ""))
        report.dependency_type = "direct" if "direct" in dep_types else (dep_types[0] if dep_types else "")
        report.parent_dependencies = _dedupe(all_parents)
        report.peer_conflicts = _dedupe(all_conflicts)
        report.sibling_manifests = _dedupe(all_siblings)
        report.code_call_sites = _dedupe(all_calls)
        report.downstream_modules = _dedupe(all_downstream)

        if len(pkg_upgrades) > 1:
            report.change_type = f"Coordinated Co-Upgrade ({report.semver_bump.upper()}: {' + '.join(ver_parts)})"
        else:
            dep_label = f"{report.dependency_type.capitalize()} " if report.dependency_type else ""
            report.change_type = f"{dep_label}Package Upgrade ({report.semver_bump.upper()}: {ver_parts[0]})"

        if report.peer_conflicts:
            risk = _max_risk(risk, ImpactRisk.CRITICAL)
            for conflict in report.peer_conflicts:
                report.runtime_warnings.append(f"Peer/sibling dependency conflict: {conflict}")

        if len(report.code_call_sites) >= 5 and report.semver_bump in {"minor", "major"}:
            risk = _max_risk(risk, ImpactRisk.HIGH)

        if report.sibling_manifests:
            risk = _max_risk(risk, ImpactRisk.MEDIUM)
            report.runtime_warnings.append(
                f"Upgraded package(s) are also referenced in {len(report.sibling_manifests)} sibling manifest(s); verify version consistency across services."
            )

        report.risk_level = _max_risk(report.risk_level, risk)

    # ------------------------------------------------------------------
    # 2. Code / SAST Impact
    # ------------------------------------------------------------------
    def _analyze_code(
        self,
        workspace_dir: Path,
        files: list[Path],
        fix_unit: FixUnit,
        patch: PatchProposal | None,
        edited_paths: list[str],
        report: ImpactReport,
    ) -> None:
        report.change_type = f"Code / SAST Fix ({', '.join(edited_paths[:3]) or 'source'})"
        symbols: list[str] = []
        sig_changed = False

        if patch and patch.edits:
            for edit in patch.edits:
                syms, changed = _extract_modified_symbols(edit.file_path, edit.original_content, edit.new_content)
                symbols.extend(syms)
                sig_changed = sig_changed or changed
        else:
            for f in fix_unit.findings:
                if f.location and f.location.file_path:
                    fpath = workspace_dir / f.location.file_path
                    if fpath.exists():
                        sym = _symbol_at_line(fpath, f.location.start_line or 1)
                        if sym:
                            symbols.append(sym)

        report.modified_symbols = _dedupe(symbols)
        callers = _find_symbol_callers(workspace_dir, files, report.modified_symbols, edited_paths)
        report.code_call_sites = _dedupe(callers)

        test_refs = _find_test_references(workspace_dir, files, edited_paths, report.modified_symbols)
        risk = ImpactRisk.MEDIUM

        if sig_changed:
            risk = _max_risk(risk, ImpactRisk.CRITICAL)
            report.runtime_warnings.append(
                "Function/method signature changed — verify all internal and external callers."
            )
        if not test_refs:
            risk = _max_risk(risk, ImpactRisk.HIGH)
            report.runtime_warnings.append(
                f"No direct unit test reference found covering {', '.join(edited_paths[:2])}; manual/staging regression testing required."
            )
        else:
            report.verified_checks.append(f"Matching test file(s) found: {', '.join(test_refs[:3])}")

        if len(callers) >= 5:
            risk = _max_risk(risk, ImpactRisk.HIGH)
            report.runtime_warnings.append(
                f"Modified symbol(s) have {len(callers)} in-repo call-sites; check behavioral edge cases across callers."
            )

        report.risk_level = _max_risk(report.risk_level, risk)

    # ------------------------------------------------------------------
    # 3. Container / Dockerfile Impact
    # ------------------------------------------------------------------
    def _analyze_container(
        self,
        workspace_dir: Path,
        files: list[Path],
        patch: PatchProposal | None,
        edited_paths: list[str],
        report: ImpactReport,
    ) -> None:
        report.change_type = f"Container / Dockerfile Hardening ({', '.join(edited_paths[:2]) or 'Dockerfile'})"
        added = _added_diff_lines(patch.diff) if patch else []
        added_text = "\n".join(added)
        risk = ImpactRisk.LOW

        if re.search(r"^\s*USER\s+(?!root\b|0\b)\S+", added_text, re.MULTILINE | re.IGNORECASE):
            risk = _max_risk(risk, ImpactRisk.HIGH)
            report.runtime_warnings.append(
                "Switched container to non-root `USER` — verify app does not bind ports < 1024 or write to root-owned directories/volumes."
            )
        if re.search(r"^\s*FROM\s+", added_text, re.MULTILINE | re.IGNORECASE):
            risk = _max_risk(risk, ImpactRisk.HIGH)
            report.runtime_warnings.append(
                "Changed base image (`FROM`) — verify OS packages, glibc/OpenSSL ABI, and compiled native extensions."
            )
        if re.search(r"^\s*HEALTHCHECK\s+", added_text, re.MULTILINE | re.IGNORECASE):
            risk = _max_risk(risk, ImpactRisk.MEDIUM)
            report.runtime_warnings.append(
                "Added `HEALTHCHECK` instruction — confirm health probe command, interval, and startup grace period match runtime behavior."
            )
        if "--no-install-recommends" in added_text:
            risk = _max_risk(risk, ImpactRisk.MEDIUM)
            report.runtime_warnings.append(
                "Added `--no-install-recommends` to `apt-get install` — verify app does not rely on implicitly installed recommended packages."
            )
        if re.search(r"^\s*COPY\s+", added_text, re.MULTILINE | re.IGNORECASE) and any(
            line.strip().upper().startswith("ADD ") for line in _removed_diff_lines(patch.diff if patch else "")
        ):
            report.runtime_warnings.append(
                "Replaced `ADD` with `COPY` — confirm source is a local file and not an archive relying on tar auto-extraction."
            )

        if not added and not patch:
            # Plan-time preview when diff is not yet generated
            risk = _max_risk(risk, ImpactRisk.MEDIUM)

        refs = _find_container_infra_refs(workspace_dir, files, edited_paths)
        report.related_infra_refs = _dedupe(refs)
        report.risk_level = _max_risk(report.risk_level, risk)

    # ------------------------------------------------------------------
    # 4. IaC (Kubernetes & Terraform) Impact
    # ------------------------------------------------------------------
    def _analyze_iac(
        self,
        workspace_dir: Path,
        files: list[Path],
        patch: PatchProposal | None,
        edited_paths: list[str],
        report: ImpactReport,
    ) -> None:
        added = _added_diff_lines(patch.diff) if patch else []
        removed = _removed_diff_lines(patch.diff) if patch else []
        added_text = "\n".join(added)
        removed_text = "\n".join(removed)

        is_tf = any(p.lower().endswith(".tf") for p in edited_paths)
        is_k8s = any(p.lower().endswith((".yaml", ".yml")) for p in edited_paths)
        risk = ImpactRisk.LOW

        if is_tf:
            report.change_type = f"Terraform Infrastructure Hardening ({', '.join(edited_paths[:2])})"
            if (
                re.search(r'acl\s*=\s*"private"', added_text, re.IGNORECASE)
                or re.search(r"block_public_acls\s*=\s*true", added_text, re.IGNORECASE)
                or re.search(r"publicly_accessible\s*=\s*false", added_text, re.IGNORECASE)
            ):
                risk = _max_risk(risk, ImpactRisk.CRITICAL)
                report.runtime_warnings.append(
                    "Restricted public/ACL access in Terraform — external or CDN consumers without IAM/CloudFront OAC will receive HTTP 403 / connection refusal."
                )
            if "0.0.0.0/0" in removed_text:
                risk = _max_risk(risk, ImpactRisk.CRITICAL)
                report.runtime_warnings.append(
                    "Tightened network ingress (`0.0.0.0/0` removed) — verify legitimate upstream CIDRs, load balancers, and health checkers remain allowed."
                )
            if any(k in added_text for k in ("server_side_encryption_configuration", "kms_key_id", "storage_encrypted")):
                risk = _max_risk(risk, ImpactRisk.MEDIUM)
                report.runtime_warnings.append(
                    "Enabled encryption/KMS settings — run `terraform plan` against target state to verify in-place update vs. resource replacement."
                )
            if "enable_key_rotation" in added_text or "versioning" in added_text:
                risk = _max_risk(risk, ImpactRisk.LOW)

            tf_refs = _find_terraform_refs(workspace_dir, files, edited_paths)
            report.related_infra_refs = _dedupe(tf_refs)
            if not added and not patch:
                risk = _max_risk(risk, ImpactRisk.HIGH)

        elif is_k8s:
            report.change_type = f"Kubernetes Manifest Hardening ({', '.join(edited_paths[:2])})"
            if "readOnlyRootFilesystem: true" in added_text:
                risk = _max_risk(risk, ImpactRisk.HIGH)
                report.runtime_warnings.append(
                    "Enabled `readOnlyRootFilesystem: true` — writes to `/tmp`, `/var/run`, or local caches will fail unless backed by `emptyDir`/PVC volume mounts."
                )
            if "drop:" in added_text and "ALL" in added_text:
                risk = _max_risk(risk, ImpactRisk.HIGH)
                report.runtime_warnings.append(
                    "Dropped `ALL` Linux capabilities — verify workload does not require `NET_BIND_SERVICE` or kernel capabilities."
                )
            if "runAsNonRoot: true" in added_text or "runAsUser:" in added_text:
                risk = _max_risk(risk, ImpactRisk.HIGH)
                report.runtime_warnings.append(
                    "Enforced non-root Pod/Container UID (`runAsNonRoot` / `runAsUser`) — verify container image filesystem permissions and entrypoint compatibility."
                )
            if "livenessProbe:" in added_text or "readinessProbe:" in added_text:
                risk = _max_risk(risk, ImpactRisk.MEDIUM)
                report.runtime_warnings.append(
                    "Added `livenessProbe`/`readinessProbe` — confirm container port and `initialDelaySeconds` to prevent CrashLoopBackOff on slow startup."
                )
            if "limits:" in added_text:
                risk = _max_risk(risk, ImpactRisk.MEDIUM)
                report.runtime_warnings.append(
                    "Added CPU/memory `resources.limits` — validate against production peak memory to avoid OOMKill."
                )
            if "automountServiceAccountToken: false" in added_text:
                risk = _max_risk(risk, ImpactRisk.MEDIUM)
                report.runtime_warnings.append(
                    "Disabled `automountServiceAccountToken` — ensure workload does not call the Kubernetes API in-cluster."
                )

            k8s_refs = _find_k8s_linked_resources(workspace_dir, files, edited_paths)
            report.related_infra_refs = _dedupe(k8s_refs)
            if not added and not patch:
                risk = _max_risk(risk, ImpactRisk.HIGH)
        else:
            report.change_type = f"IaC Change ({', '.join(edited_paths[:2]) or 'infra'})"
            risk = _max_risk(risk, ImpactRisk.MEDIUM)

        report.risk_level = _max_risk(report.risk_level, risk)

    # ------------------------------------------------------------------
    # 5. Service Graph, Verification Blind Spots & Final Checklist
    # ------------------------------------------------------------------
    def _attach_service_graph(self, owner: AssetOwner | None, report: ImpactReport) -> None:
        if owner is None:
            return
        services: list[str] = []
        for consumer in owner.downstream_consumers:
            services.append(f"{consumer} (downstream consumer)")
        for api in owner.provides_apis:
            services.append(f"API `{api}` (provided by {owner.service_name or 'this service'})")
        for dep in owner.depends_on:
            services.append(f"{dep} (upstream dependency)")
        report.downstream_services = _dedupe(services)
        if owner.downstream_consumers and report.risk_level == ImpactRisk.HIGH:
            report.runtime_warnings.append(
                f"Service has {len(owner.downstream_consumers)} downstream consumer(s) in catalog ({', '.join(owner.downstream_consumers[:3])}); coordinate staging validation."
            )

    def _attach_verification_and_blind_spots(
        self,
        fix_unit: FixUnit,
        verification: VerificationResult | None,
        report: ImpactReport,
    ) -> None:
        if verification is not None:
            if verification.policy_passed:
                report.verified_checks.append("Policy & anti-cheat guard passed")
            if verification.build_passed:
                report.verified_checks.append("Local build/syntax verification passed")
            if verification.tests_passed:
                report.verified_checks.append("Repository unit test suite passed")
            if verification.rescan_cleared:
                report.verified_checks.append("Post-patch vulnerability rescan cleared target finding(s)")
        else:
            report.verified_checks.append("Plan-time pre-patch static analysis only")

        # Explicit blind spots so reviewers never assume full production proof
        if fix_unit.domain == Domain.PACKAGE:
            report.blind_spots.append("End-to-end staging integration tests & transitive runtime behavior in production images were not executed.")
        elif fix_unit.domain == Domain.CODE:
            report.blind_spots.append("Full staging integration/E2E tests and external API contract tests were not executed.")
        elif fix_unit.domain == Domain.CONTAINER:
            report.blind_spots.append("Container was not booted with live production volumes, secrets, or ingress traffic.")
        elif fix_unit.domain == Domain.IAC:
            report.blind_spots.append("Live cloud state (`terraform plan` / cluster dry-run) and production traffic routing were not executed.")

        if report.downstream_services:
            report.blind_spots.append("Downstream consumer services were not tested against this branch.")

        report.verified_checks = _dedupe(report.verified_checks)
        report.blind_spots = _dedupe(report.blind_spots)

    def _finalize_summary_and_checklist(self, fix_unit: FixUnit, report: ImpactReport) -> None:
        checklist: list[str] = []
        for conflict in report.peer_conflicts:
            checklist.append(f"Resolve peer/sibling compatibility conflict: {conflict}")
        for warning in report.runtime_warnings[:4]:
            checklist.append(f"Verify runtime effect: {warning}")
        if report.sibling_manifests:
            checklist.append(
                f"Check version alignment across sibling manifest(s): {', '.join(report.sibling_manifests[:3])}"
            )
        if report.code_call_sites:
            checklist.append(
                f"Review impacted code call-sites ({len(report.code_call_sites)} found, e.g. `{report.code_call_sites[0]}`)"
            )
        if report.related_infra_refs:
            checklist.append(
                f"Validate linked infrastructure/deployment config(s): {', '.join(report.related_infra_refs[:3])}"
            )
        if report.downstream_services:
            checklist.append(
                f"Notify/validate with downstream service owners: {', '.join(report.downstream_services[:3])}"
            )
        if not checklist:
            checklist.append("Confirm CI checks pass and review diff before merging.")

        report.review_checklist = _dedupe(checklist, limit=8)

        parts = [f"Risk: {report.risk_level.value.upper()}"]
        if report.peer_conflicts:
            parts.append(f"{len(report.peer_conflicts)} peer conflict(s)")
        if report.code_call_sites:
            parts.append(f"{len(report.code_call_sites)} call-site(s)")
        if report.runtime_warnings:
            parts.append(f"{len(report.runtime_warnings)} runtime warning(s)")
        if report.downstream_services:
            parts.append(f"{len(report.downstream_services)} linked service(s)")
        report.summary = " · ".join(parts)


# ----------------------------------------------------------------------
# Helper analyzers (offline lockfiles, AST call-sites, infra cross-refs)
# ----------------------------------------------------------------------
def _is_dockerfile_unit(paths: list[str]) -> bool:
    return any(Path(p).name.lower().startswith("dockerfile") for p in paths)


def _inspect_manifests_for_package(
    workspace_dir: Path,
    files: list[Path],
    pkg: str,
    fixed_version: str,
    edited_paths: list[str],
    co_upgraded_targets: dict[str, str] | None = None,
) -> tuple[str, list[str], dict[str, str], list[str], list[str]]:
    if not pkg:
        return "", [], {}, [], []

    pkg_l = pkg.lower()
    co_targets = {k.lower(): v for k, v in (co_upgraded_targets or {}).items()}
    dep_type = ""
    parents: list[str] = []
    siblings: dict[str, str] = {}
    conflicts: list[str] = []
    resolved_notes: list[str] = []
    new_tuple = parse_semver_tuple(fixed_version) if fixed_version else None

    # 1. Python requirements.txt / pyproject.toml
    for f in files:
        name = f.name.lower()
        if name.startswith("requirements") and name.endswith(".txt"):
            text = _safe_read(f)
            for line in text.splitlines():
                m = _REQ_LINE_RE.match(line)
                if m:
                    s_name = m.group(1).lower()
                    s_ver = m.group(2)
                    siblings[s_name] = s_ver
                    if s_name == pkg_l:
                        dep_type = "direct"
        elif name == "pyproject.toml":
            text = _safe_read(f)
            if re.search(rf'["\']{re.escape(pkg_l)}(?:\[.*?\])?\s*[=<>~!]?', text, re.IGNORECASE):
                dep_type = "direct"

    # 2. Node package.json + package-lock.json
    for f in files:
        if f.name == "package.json":
            try:
                data = json.loads(_safe_read(f))
            except Exception:
                continue
            for sec in ("dependencies", "devDependencies", "peerDependencies"):
                block = data.get(sec)
                if isinstance(block, dict):
                    for k, v in block.items():
                        siblings[k.lower()] = str(v)
                        if k.lower() == pkg_l:
                            dep_type = "direct"
        elif f.name == "package-lock.json":
            try:
                lock = json.loads(_safe_read(f))
            except Exception:
                continue
            packages_map = lock.get("packages")
            if isinstance(packages_map, dict):
                root_deps = (packages_map.get("") or {}).get("dependencies") or {}
                if pkg_l in {k.lower() for k in root_deps}:
                    dep_type = "direct"
                for path_key, meta in packages_map.items():
                    if not path_key or not isinstance(meta, dict):
                        continue
                    parent_name = path_key.rsplit("node_modules/", 1)[-1]
                    if parent_name.lower() == pkg_l:
                        continue
                    for dep_sec in ("dependencies", "peerDependencies"):
                        sub = meta.get(dep_sec)
                        if isinstance(sub, dict):
                            for dep_k, dep_range in sub.items():
                                if dep_k.lower() == pkg_l:
                                    parents.append(f"{parent_name} ({dep_sec}: {dep_range})")
                                    if new_tuple and _npm_range_conflicts_major(str(dep_range), new_tuple[0]):
                                        conflicts.append(
                                            f"`{parent_name}` requires `{pkg} {dep_range}` ({dep_sec}), incompatible with `{fixed_version}`."
                                        )

    # 3. Go go.mod
    for f in files:
        if f.name == "go.mod":
            text = _safe_read(f)
            for line in text.splitlines():
                if pkg_l in line.lower():
                    dep_type = "transitive" if "// indirect" in line else "direct"

    # 4. Ruby Gemfile.lock (parent specs indented 4 spaces, child deps indented 6 spaces)
    for f in files:
        if f.name == "Gemfile.lock":
            cur_parent = ""
            for line in _safe_read(f).splitlines():
                m4 = re.match(r"^    ([A-Za-z0-9_.\-]+)\s+\(", line)
                if m4:
                    cur_parent = m4.group(1)
                    continue
                m6 = re.match(r"^      ([A-Za-z0-9_.\-]+)", line)
                if m6 and cur_parent and m6.group(1).lower() == pkg_l:
                    parents.append(cur_parent)

    # 5. Built-in offline peer/sibling compatibility rules (aware of co-upgraded siblings in the same PR)
    if new_tuple:
        for rule_pkg, min_major, sib_pkg, max_incompat, guidance in _KNOWN_PEER_CONFLICTS:
            if pkg_l == rule_pkg and new_tuple[0] >= min_major and sib_pkg in siblings:
                co_ver_str = co_targets.get(sib_pkg)
                co_ver = parse_semver_tuple(co_ver_str) if co_ver_str else None
                if co_ver is not None and co_ver > max_incompat:
                    parents.append(f"{sib_pkg}->{co_ver_str} (co-upgraded)")
                    resolved_notes.append(
                        f"Co-upgraded sibling `{sib_pkg}` to `{co_ver_str}` in this PR (resolves `{pkg}` {fixed_version} constraint)."
                    )
                    continue
                sib_ver = parse_semver_tuple(siblings[sib_pkg])
                if sib_ver is not None and sib_ver <= max_incompat:
                    parents.append(f"{sib_pkg}=={siblings[sib_pkg]}")
                    conflicts.append(f"`{sib_pkg}=={siblings[sib_pkg]}` — {guidance}")

    if not dep_type:
        dep_type = "transitive" if parents else ("direct" if edited_paths else "")

    return dep_type, parents, siblings, conflicts, resolved_notes


def _npm_range_conflicts_major(dep_range: str, new_major: int) -> bool:
    m = re.match(r"^\s*[\^~]?(\d+)\.", dep_range)
    if m and not dep_range.strip().startswith(">="):
        req_major = int(m.group(1))
        return new_major > req_major
    return False


def _find_sibling_manifests(
    workspace_dir: Path,
    files: list[Path],
    pkg: str,
    edited_norm: set[str],
) -> list[str]:
    if not pkg:
        return []
    manifest_names = {
        "requirements.txt",
        "pyproject.toml",
        "package.json",
        "pom.xml",
        "go.mod",
        "cargo.toml",
        "gemfile",
        "composer.json",
    }
    hits: list[str] = []
    pkg_l = pkg.lower()
    for f in files:
        if f.name.lower() not in manifest_names:
            continue
        rel = f.relative_to(workspace_dir).as_posix()
        if rel in edited_norm:
            continue
        if pkg_l in _safe_read(f).lower():
            hits.append(rel)
    return hits


def _find_package_call_sites_and_downstream(
    workspace_dir: Path,
    files: list[Path],
    pkg: str,
) -> tuple[list[str], list[str]]:
    if not pkg:
        return [], []
    pkg_l = pkg.lower()
    py_names = set(_PY_IMPORT_ALIASES.get(pkg_l, (pkg_l.replace("-", "_"),)))
    call_sites: list[str] = []
    hit_py_modules: set[str] = set()
    py_internal_imports: dict[str, list[str]] = {}

    for f in files:
        rel = f.relative_to(workspace_dir).as_posix()
        suffix = f.suffix.lower()
        if suffix == ".py":
            text = _safe_read(f)
            try:
                tree = ast.parse(text)
            except SyntaxError:
                continue
            mod_name = rel.removesuffix(".py").replace("/", ".").removesuffix(".__init__")
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if top in py_names:
                            call_sites.append(f"{rel}:{node.lineno} (`import {alias.name}`)")
                            hit_py_modules.add(mod_name)
                        py_internal_imports.setdefault(alias.name, []).append(f"{rel}:{node.lineno}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    if top in py_names:
                        call_sites.append(f"{rel}:{node.lineno} (`from {node.module} import ...`)")
                        hit_py_modules.add(mod_name)
                    py_internal_imports.setdefault(node.module, []).append(f"{rel}:{node.lineno}")
        elif suffix in {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"}:
            text = _safe_read(f)
            for idx, line in enumerate(text.splitlines(), start=1):
                for m in _JS_IMPORT_RE.finditer(line):
                    target = (m.group(1) or m.group(2) or "").strip()
                    if target == pkg or target.startswith(f"{pkg}/"):
                        call_sites.append(f"{rel}:{idx} (`{target}`)")
        elif suffix == ".java":
            text = _safe_read(f)
            short_pkg = pkg_l.split(":")[-1].replace("-", "")
            for idx, line in enumerate(text.splitlines(), start=1):
                if line.lstrip().startswith("import ") and short_pkg and short_pkg in line.lower():
                    call_sites.append(f"{rel}:{idx} (`{line.strip()}`)")
        elif suffix == ".go":
            text = _safe_read(f)
            for idx, line in enumerate(text.splitlines(), start=1):
                for m in _GO_IMPORT_RE.finditer(line):
                    if pkg_l in m.group(1).lower():
                        call_sites.append(f"{rel}:{idx} (`{m.group(1)}`)")

    downstream: list[str] = []
    for mod in hit_py_modules:
        short = mod.rsplit(".", 1)[-1]
        for imp_target, locs in py_internal_imports.items():
            if imp_target == mod or imp_target.endswith(f".{short}"):
                for loc in locs:
                    if not loc.startswith(mod.replace(".", "/")):
                        downstream.append(f"{loc} (imports `{mod}`)")

    return call_sites, downstream


def _extract_modified_symbols(file_path: str, original: str, new: str) -> tuple[list[str], bool]:
    symbols: list[str] = []
    sig_changed = False
    if file_path.endswith(".py"):
        orig_funcs = _python_func_signatures(original)
        new_funcs = _python_func_signatures(new)
        for name, (body, sig) in new_funcs.items():
            if name not in orig_funcs:
                symbols.append(name)
            elif orig_funcs[name][0] != body:
                symbols.append(name)
                if orig_funcs[name][1] != sig:
                    sig_changed = True
        for name in orig_funcs:
            if name not in new_funcs:
                symbols.append(name)
                sig_changed = True
        return symbols, sig_changed

    # Fallback for JS/TS/Java/Go
    orig_syms = set(_SYMBOL_DEF_RE.findall(original))
    new_syms = set(_SYMBOL_DEF_RE.findall(new))
    return sorted(orig_syms | new_syms)[:10], False


def _python_func_signatures(source: str) -> dict[str, tuple[str, tuple[str, ...]]]:
    result: dict[str, tuple[str, tuple[str, ...]]] = {}
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return result
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = tuple(a.arg for a in node.args.args + node.args.kwonlyargs)
            body_dump = ast.dump(node)
            result[node.name] = (body_dump, args)
    return result


def _symbol_at_line(path: Path, line_no: int) -> str | None:
    if path.suffix.lower() != ".py":
        return None
    try:
        tree = ast.parse(_safe_read(path))
    except SyntaxError:
        return None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            start = getattr(node, "lineno", 0)
            end = getattr(node, "end_lineno", start)
            if start <= line_no <= end:
                return node.name
    return None


def _find_symbol_callers(
    workspace_dir: Path,
    files: list[Path],
    symbols: list[str],
    edited_paths: list[str],
) -> list[str]:
    if not symbols:
        return []
    edited_norm = {p.replace("\\", "/").lstrip("./") for p in edited_paths}
    callers: list[str] = []
    code_suffixes = {".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go"}
    patterns = {sym: re.compile(rf"\b{re.escape(sym)}\s*\(") for sym in symbols if len(sym) >= 2}

    for f in files:
        if f.suffix.lower() not in code_suffixes:
            continue
        rel = f.relative_to(workspace_dir).as_posix()
        for idx, line in enumerate(_safe_read(f).splitlines(), start=1):
            stripped = line.lstrip()
            if stripped.startswith(("def ", "async def ", "function ", "func ", "class ")):
                continue
            for sym, pat in patterns.items():
                if pat.search(line):
                    tag = "same file" if rel in edited_norm else "caller"
                    callers.append(f"{rel}:{idx} (`{sym}()` — {tag})")
    return callers


def _find_test_references(
    workspace_dir: Path,
    files: list[Path],
    edited_paths: list[str],
    symbols: list[str],
) -> list[str]:
    stems = {Path(p).stem for p in edited_paths if p}
    hits: list[str] = []
    for f in files:
        rel = f.relative_to(workspace_dir).as_posix()
        low = rel.lower()
        is_test = (
            "/tests/" in f"/{low}"
            or f.name.lower().startswith("test_")
            or f.name.lower().endswith(("_test.py", "_test.go", ".test.js", ".test.ts", "test.java"))
        )
        if not is_test:
            continue
        text = _safe_read(f)
        if any(s and s in text for s in stems) or any(sym and sym in text for sym in symbols):
            hits.append(rel)
    return hits


def _find_container_infra_refs(workspace_dir: Path, files: list[Path], edited_paths: list[str]) -> list[str]:
    edited_norm = {p.replace("\\", "/").lstrip("./") for p in edited_paths}
    refs: list[str] = []
    for f in files:
        rel = f.relative_to(workspace_dir).as_posix()
        if rel in edited_norm:
            continue
        low = rel.lower()
        if low.endswith((".yml", ".yaml")) or "docker-compose" in low or "compose" in low:
            text = _safe_read(f)
            if any(tok in text.lower() for tok in ("dockerfile", "docker/build", "image:", "build:")):
                refs.append(rel)
    return refs


def _find_terraform_refs(workspace_dir: Path, files: list[Path], edited_paths: list[str]) -> list[str]:
    edited_norm = {p.replace("\\", "/").lstrip("./") for p in edited_paths}
    resource_addrs: set[str] = set()
    for p in edited_paths:
        fpath = workspace_dir / p
        if fpath.exists():
            for r_type, r_name in _TF_RESOURCE_RE.findall(_safe_read(fpath)):
                resource_addrs.add(f"{r_type}.{r_name}")

    refs: list[str] = []
    if not resource_addrs:
        return refs
    for f in files:
        if f.suffix.lower() != ".tf":
            continue
        rel = f.relative_to(workspace_dir).as_posix()
        if rel in edited_norm:
            continue
        text = _safe_read(f)
        for addr in resource_addrs:
            if addr in text:
                refs.append(f"{rel} (references `{addr}`)")
    return refs


def _find_k8s_linked_resources(workspace_dir: Path, files: list[Path], edited_paths: list[str]) -> list[str]:
    edited_norm = {p.replace("\\", "/").lstrip("./") for p in edited_paths}
    app_labels: set[str] = set()
    for p in edited_paths:
        fpath = workspace_dir / p
        if fpath.exists():
            try:
                for doc in yaml.safe_load_all(_safe_read(fpath)):
                    if isinstance(doc, dict):
                        meta = doc.get("metadata") or {}
                        labels = meta.get("labels") or {}
                        if isinstance(labels, dict) and labels.get("app"):
                            app_labels.add(str(labels["app"]))
                        spec = doc.get("spec") or {}
                        tmpl_labels = ((spec.get("template") or {}).get("metadata") or {}).get("labels") or {}
                        if isinstance(tmpl_labels, dict) and tmpl_labels.get("app"):
                            app_labels.add(str(tmpl_labels["app"]))
            except Exception:
                continue

    if not app_labels:
        return []

    refs: list[str] = []
    for f in files:
        if f.suffix.lower() not in {".yaml", ".yml"}:
            continue
        rel = f.relative_to(workspace_dir).as_posix()
        if rel in edited_norm:
            continue
        text = _safe_read(f)
        for lbl in app_labels:
            if lbl in text and any(
                k in text for k in ("kind: Service", "kind: Ingress", "kind: HorizontalPodAutoscaler", "kind: NetworkPolicy")
            ):
                refs.append(f"{rel} (matches `app: {lbl}`)")
    return refs


def _safe_read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def render_impact_markdown(impact: ImpactReport | None, draft: bool = False) -> str:
    """Render a structured Blast Radius & Dependency Impact section for GitHub/GitLab PR bodies."""
    if impact is None:
        return ""

    badge = impact.risk_level.value.upper()
    draft_note = " *(Opened as Draft PR per blast-radius policy)*" if draft else ""
    lines = [
        f"### Blast Radius & Dependency Impact — `{badge}`{draft_note}",
        "",
    ]
    if impact.change_type:
        lines.append(f"- **Change Type:** {impact.change_type}")
    if impact.parent_dependencies:
        lines.append(f"- **Parent / Dependent Packages:** {', '.join(f'`{p}`' for p in impact.parent_dependencies[:6])}")
    if impact.peer_conflicts:
        lines.append("- **Peer / Sibling Compatibility Conflicts:**")
        for c in impact.peer_conflicts:
            lines.append(f"  - ⚠️ {c}")
    if impact.modified_symbols:
        lines.append(f"- **Modified Symbols:** {', '.join(f'`{s}`' for s in impact.modified_symbols[:8])}")
    if impact.code_call_sites:
        lines.append(f"- **Impacted Code Call-Sites ({len(impact.code_call_sites)}):** {', '.join(impact.code_call_sites[:6])}")
    if impact.downstream_modules:
        lines.append(f"- **Downstream Internal Modules ({len(impact.downstream_modules)}):** {', '.join(impact.downstream_modules[:5])}")
    if impact.sibling_manifests:
        lines.append(f"- **Monorepo Sibling Manifests:** {', '.join(f'`{m}`' for m in impact.sibling_manifests[:5])}")
    if impact.related_infra_refs:
        lines.append(f"- **Linked Infrastructure / Deployments:** {', '.join(impact.related_infra_refs[:5])}")
    if impact.downstream_services:
        lines.append(f"- **Cross-Service Consumers (Catalog):** {', '.join(impact.downstream_services[:5])}")

    if impact.runtime_warnings:
        lines.extend(["", "#### Potential Runtime & Breaking Effects"])
        for w in impact.runtime_warnings:
            lines.append(f"- ⚠️ {w}")

    if impact.verified_checks or impact.blind_spots:
        lines.extend(["", "#### Verified vs. Blind Spots"])
        for v in impact.verified_checks:
            lines.append(f"- ✅ {v}")
        for b in impact.blind_spots:
            lines.append(f"- ⚠️ **Not verified:** {b}")

    if impact.review_checklist:
        lines.extend(["", "#### Pre-Merge Review Checklist"])
        for item in impact.review_checklist:
            lines.append(f"- [ ] {item}")

    return "\n".join(lines)
