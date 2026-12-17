"""Deterministic manifest package bumper for requirements.txt, package.json, pom.xml, and go.mod."""

from __future__ import annotations

import difflib
import json
import re
from pathlib import Path

from openremedy.core.models import Domain, FileEdit, FixUnit, PatchProposal


def make_unified_diff(rel_path: str, old_text: str, new_text: str) -> str:
    return "".join(
        difflib.unified_diff(
            old_text.splitlines(keepends=True),
            new_text.splitlines(keepends=True),
            fromfile=f"a/{rel_path}",
            tofile=f"b/{rel_path}",
        )
    )


class DeterministicBumpFixer:
    """Zero-LLM deterministic package version bumper for common manifest formats."""

    name = "deterministic_bump"

    def can_handle(self, fix_unit: FixUnit) -> bool:
        return fix_unit.domain == Domain.PACKAGE and any(
            f.package_name and f.fixed_version for f in fix_unit.findings
        )

    def propose_fix(
        self,
        fix_unit: FixUnit,
        workspace_dir: Path,
        feedback: str | None = None,
    ) -> PatchProposal | None:
        edits: list[FileEdit] = []
        diffs: list[str] = []

        # Collect highest requested fixed version per (manifest_path, package_name)
        upgrades: dict[tuple[str, str], tuple[str | None, str]] = {}
        for f in fix_unit.findings:
            if not f.package_name or not f.fixed_version:
                continue
            manifest = f.manifest_path or _guess_manifest(workspace_dir, f.ecosystem)
            if not manifest:
                continue
            upgrades[(manifest, f.package_name)] = (f.installed_version, f.fixed_version)

        # Group edits by manifest file so multiple bumps in one file combine cleanly
        by_file: dict[str, list[tuple[str, str | None, str]]] = {}
        for (manifest, pkg), (old_ver, new_ver) in upgrades.items():
            by_file.setdefault(manifest, []).append((pkg, old_ver, new_ver))

        for rel_manifest, pkg_updates in by_file.items():
            full_path = workspace_dir / rel_manifest
            if not full_path.exists():
                continue
            original = full_path.read_text(encoding="utf-8")
            updated = original

            lower_name = full_path.name.lower()
            for pkg, old_ver, new_ver in pkg_updates:
                if lower_name == "requirements.txt" or lower_name.endswith(".txt"):
                    updated = _bump_requirements_txt(updated, pkg, new_ver)
                elif lower_name == "package.json":
                    updated = _bump_package_json(updated, pkg, new_ver)
                elif lower_name == "pom.xml":
                    updated = _bump_pom_xml(updated, pkg, old_ver, new_ver)
                elif lower_name == "go.mod":
                    updated = _bump_go_mod(updated, pkg, new_ver)

            if updated != original:
                rel_posix = Path(rel_manifest).as_posix()
                edits.append(
                    FileEdit(
                        file_path=rel_posix,
                        original_content=original,
                        new_content=updated,
                    )
                )
                diffs.append(make_unified_diff(rel_posix, original, updated))

        if not edits:
            return None

        return PatchProposal(
            fix_unit_id=fix_unit.id,
            fixer_name=self.name,
            summary=fix_unit.summary or "Deterministic dependency security upgrade",
            diff="\n".join(diffs),
            edits=edits,
            rationale="Applied deterministic manifest version upgrade to minimum fixed version.",
            confidence=0.95,
        )


def _guess_manifest(workspace_dir: Path, ecosystem: str | None) -> str | None:
    candidates = {
        "pip": ["requirements.txt", "pyproject.toml"],
        "python": ["requirements.txt", "pyproject.toml"],
        "npm": ["package.json"],
        "node": ["package.json"],
        "maven": ["pom.xml"],
        "pom": ["pom.xml"],
        "gomod": ["go.mod"],
        "go": ["go.mod"],
    }.get((ecosystem or "").lower(), ["requirements.txt", "package.json", "pom.xml", "go.mod"])
    for rel in candidates:
        if (workspace_dir / rel).exists():
            return rel
    return None


def _bump_requirements_txt(content: str, package: str, fixed_version: str) -> str:
    pattern = re.compile(
        rf"^(\s*{re.escape(package)}\s*)(==|>=|~=)\s*([^\s;#]+)",
        flags=re.IGNORECASE | re.MULTILINE,
    )
    updated, count = pattern.subn(rf"\g<1>\g<2>{fixed_version}", content)
    if count > 0:
        return updated
    # Transitive dependency not directly listed: add minimum safe security pin
    sep = "" if (not content or content.endswith("\n")) else "\n"
    return f"{content}{sep}{package}>={fixed_version}\n"


def _bump_package_json(content: str, package: str, fixed_version: str) -> str:
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return content

    changed = False
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(section)
        if isinstance(deps, dict) and package in deps:
            prefix = "^" if str(deps[package]).startswith("^") else ""
            deps[package] = f"{prefix}{fixed_version}"
            changed = True

    if not changed:
        # Transitive vulnerability: add npm `overrides` resolution pin
        overrides = data.setdefault("overrides", {})
        if isinstance(overrides, dict):
            overrides[package] = fixed_version
            changed = True

    if not changed:
        return content
    return json.dumps(data, indent=2) + "\n"


def _bump_pom_xml(
    content: str, package: str, installed_version: str | None, fixed_version: str
) -> str:
    # Maven package from Trivy is typically "groupId:artifactId"
    parts = package.split(":")
    group_id = parts[0] if len(parts) == 2 else ""
    artifact_id = parts[-1]
    pattern = re.compile(
        rf"(<artifactId>\s*{re.escape(artifact_id)}\s*</artifactId>\s*<version>\s*)([^<\s]+)(\s*</version>)",
        flags=re.DOTALL,
    )
    updated, count = pattern.subn(rf"\g<1>{fixed_version}\g<3>", content)
    if count > 0:
        return updated
    if installed_version:
        # Fallback for property-defined version matching installed_version
        prop_pattern = re.compile(
            rf"(<\S*version\S*>\s*){re.escape(installed_version)}(\s*</\S*version\S*>)",
            flags=re.IGNORECASE,
        )
        updated, prop_count = prop_pattern.subn(rf"\g<1>{fixed_version}\g<2>", content, count=1)
        if prop_count > 0:
            return updated

    # Transitive Maven dependency: pin via <dependencyManagement>
    if group_id and "</project>" in content:
        dep_xml = (
            "      <dependency>\n"
            f"        <groupId>{group_id}</groupId>\n"
            f"        <artifactId>{artifact_id}</artifactId>\n"
            f"        <version>{fixed_version}</version>\n"
            "      </dependency>\n"
        )
        if "<dependencyManagement>" in content and "</dependencies>" in content:
            return re.sub(
                r"(<dependencyManagement>\s*<dependencies>)",
                rf"\1\n{dep_xml.rstrip()}",
                content,
                count=1,
            )
        mgmt_block = (
            "  <dependencyManagement>\n"
            "    <dependencies>\n"
            f"{dep_xml}"
            "    </dependencies>\n"
            "  </dependencyManagement>\n"
        )
        return content.replace("</project>", f"{mgmt_block}</project>", 1)
    return updated


def _bump_go_mod(content: str, package: str, fixed_version: str) -> str:
    ver = fixed_version if fixed_version.startswith("v") else f"v{fixed_version}"
    pattern = re.compile(
        rf"^(\s*(?:require\s+)?{re.escape(package)}\s+)(v[^\s]+)",
        flags=re.MULTILINE,
    )
    updated, count = pattern.subn(rf"\g<1>{ver}", content)
    if count > 0:
        return updated
    sep = "" if (not content or content.endswith("\n")) else "\n"
    return f"{content}{sep}require {package} {ver}\n"
