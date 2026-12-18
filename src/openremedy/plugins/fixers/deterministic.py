"""Deterministic manifest package bumper for requirements.txt, package.json, pom.xml, and go.mod."""

from __future__ import annotations

import difflib
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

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

    def __init__(self, sync_lockfiles: bool = False, lockfile_timeout: int = 90) -> None:
        self.sync_lockfiles = sync_lockfiles
        self.lockfile_timeout = lockfile_timeout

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
            key = (manifest, f.package_name)
            prev = upgrades.get(key)
            if prev is None or _version_key(f.fixed_version) > _version_key(prev[1]):
                upgrades[key] = (f.installed_version, f.fixed_version)

        # Group edits by manifest file so multiple bumps in one file combine cleanly
        by_file: dict[str, list[tuple[str, str | None, str]]] = {}
        for (manifest, pkg), (old_ver, new_ver) in upgrades.items():
            by_file.setdefault(manifest, []).append((pkg, old_ver, new_ver))

        # Track modified file contents across child/parent manifests
        file_originals: dict[str, str] = {}
        file_updated: dict[str, str] = {}

        def _get_content(rel_path: str) -> str | None:
            rel_posix = Path(rel_path).as_posix()
            if rel_posix in file_updated:
                return file_updated[rel_posix]
            fp = workspace_dir / rel_posix
            if not fp.exists():
                return None
            text = fp.read_text(encoding="utf-8")
            file_originals[rel_posix] = text
            file_updated[rel_posix] = text
            return text

        for rel_manifest, pkg_updates in by_file.items():
            rel_posix = Path(rel_manifest).as_posix()
            content = _get_content(rel_posix)
            if content is None:
                continue

            lower_name = Path(rel_posix).name.lower()
            for pkg, old_ver, new_ver in pkg_updates:
                current = file_updated[rel_posix]
                if lower_name == "requirements.txt" or lower_name.endswith(".txt"):
                    file_updated[rel_posix] = _bump_requirements_txt(current, pkg, new_ver)
                elif lower_name == "pyproject.toml":
                    file_updated[rel_posix] = _bump_pyproject_toml(current, pkg, new_ver)
                elif lower_name in {"package-lock.json", "yarn.lock", "pnpm-lock.yaml"}:
                    # Update sibling package.json (direct dep or override) AND sync package-lock.json entries
                    pkg_json_rel = (Path(rel_posix).parent / "package.json").as_posix().lstrip("./")
                    pkg_json_content = _get_content(pkg_json_rel)
                    if pkg_json_content is not None:
                        updated_child, applied_direct = _bump_package_json_direct(pkg_json_content, pkg, new_ver)
                        if applied_direct:
                            file_updated[pkg_json_rel] = updated_child
                        else:
                            root_rel = _find_node_workspace_root(workspace_dir, pkg_json_rel)
                            target_rel = root_rel or pkg_json_rel
                            target_content = _get_content(target_rel)
                            if target_content is not None:
                                use_pnpm = (workspace_dir / "pnpm-workspace.yaml").exists()
                                file_updated[target_rel] = _add_package_json_override(
                                    target_content, pkg, new_ver, use_pnpm=use_pnpm
                                )
                    if lower_name == "package-lock.json":
                        file_updated[rel_posix] = _bump_package_lock_json(current, pkg, new_ver)
                elif lower_name == "package.json":
                    updated_child, applied_direct = _bump_package_json_direct(current, pkg, new_ver)
                    if applied_direct:
                        file_updated[rel_posix] = updated_child
                    else:
                        # Transitive dep: prefer workspace root package.json overrides/pnpm.overrides
                        root_rel = _find_node_workspace_root(workspace_dir, rel_posix)
                        target_rel = root_rel or rel_posix
                        target_content = _get_content(target_rel)
                        if target_content is not None:
                            use_pnpm = (workspace_dir / "pnpm-workspace.yaml").exists()
                            file_updated[target_rel] = _add_package_json_override(
                                target_content, pkg, new_ver, use_pnpm=use_pnpm
                            )
                elif lower_name == "pom.xml":
                    prop_name = _extract_pom_property_ref(current, pkg)
                    if prop_name:
                        # Update property in current pom or walk up parent pom.xml chain
                        updated_here, hit_here = _bump_pom_property(current, prop_name, new_ver)
                        if hit_here:
                            file_updated[rel_posix] = updated_here
                        else:
                            parent_rel = _find_parent_pom(workspace_dir, rel_posix, current)
                            parent_content = _get_content(parent_rel) if parent_rel else None
                            if parent_rel and parent_content is not None:
                                updated_parent, hit_parent = _bump_pom_property(
                                    parent_content, prop_name, new_ver
                                )
                                if hit_parent:
                                    file_updated[parent_rel] = updated_parent
                                    continue
                            file_updated[rel_posix] = _bump_pom_xml(current, pkg, old_ver, new_ver)
                    else:
                        file_updated[rel_posix] = _bump_pom_xml(current, pkg, old_ver, new_ver)
                elif lower_name == "go.mod":
                    file_updated[rel_posix] = _bump_go_mod(current, pkg, new_ver)
                elif lower_name in {"build.gradle", "build.gradle.kts"}:
                    file_updated[rel_posix] = _bump_gradle(current, pkg, new_ver)
                elif lower_name.endswith(".versions.toml"):
                    file_updated[rel_posix] = _bump_gradle_version_catalog(current, pkg, new_ver)
                elif lower_name == "gradle.lockfile":
                    for cand in ("build.gradle", "build.gradle.kts", "gradle/libs.versions.toml"):
                        sib = (Path(rel_posix).parent / cand).as_posix()
                        while sib.startswith("./"):
                            sib = sib[2:]
                        sib = sib.lstrip("/")
                        sib_content = _get_content(sib)
                        if sib_content is not None:
                            updater = _bump_gradle_version_catalog if sib.endswith(".versions.toml") else _bump_gradle
                            file_updated[sib] = updater(sib_content, pkg, new_ver)
                            break
                elif lower_name == "cargo.toml":
                    file_updated[rel_posix] = _bump_cargo_toml(current, pkg, new_ver)
                elif lower_name == "cargo.lock":
                    sib = (Path(rel_posix).parent / "Cargo.toml").as_posix().lstrip("./")
                    sib_content = _get_content(sib)
                    if sib_content is not None:
                        file_updated[sib] = _bump_cargo_toml(sib_content, pkg, new_ver)
                elif lower_name == "gemfile":
                    file_updated[rel_posix] = _bump_gemfile(current, pkg, new_ver)
                elif lower_name == "gemfile.lock":
                    sib = (Path(rel_posix).parent / "Gemfile").as_posix().lstrip("./")
                    sib_content = _get_content(sib)
                    if sib_content is not None:
                        file_updated[sib] = _bump_gemfile(sib_content, pkg, new_ver)
                    file_updated[rel_posix] = _bump_gemfile_lock(current, pkg, new_ver)
                elif lower_name == "composer.json":
                    file_updated[rel_posix] = _bump_composer_json(current, pkg, new_ver)
                elif lower_name == "composer.lock":
                    sib = (Path(rel_posix).parent / "composer.json").as_posix().lstrip("./")
                    sib_content = _get_content(sib)
                    if sib_content is not None:
                        file_updated[sib] = _bump_composer_json(sib_content, pkg, new_ver)
                elif lower_name.endswith(".csproj") or lower_name == "directory.packages.props":
                    file_updated[rel_posix] = _bump_csproj(current, pkg, new_ver)
                elif lower_name == "packages.lock.json":
                    parent_dir = workspace_dir / Path(rel_posix).parent
                    for csproj in sorted(parent_dir.glob("*.csproj")):
                        sib = csproj.relative_to(workspace_dir).as_posix()
                        sib_content = _get_content(sib)
                        if sib_content is not None:
                            file_updated[sib] = _bump_csproj(sib_content, pkg, new_ver)
                            break

        lockfile_notes: list[str] = []
        if self.sync_lockfiles:
            lockfile_notes = _sync_native_lockfiles(
                workspace_dir=workspace_dir,
                file_originals=file_originals,
                file_updated=file_updated,
                timeout=self.lockfile_timeout,
            )

        for rel_posix, original in file_originals.items():
            updated = file_updated[rel_posix]
            if updated != original:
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

        rationale = "Applied deterministic manifest version upgrade to minimum fixed version."
        if lockfile_notes:
            rationale += " " + " ".join(lockfile_notes)

        return PatchProposal(
            fix_unit_id=fix_unit.id,
            fixer_name=self.name,
            summary=fix_unit.summary or "Deterministic dependency security upgrade",
            diff="\n".join(diffs),
            edits=edits,
            rationale=rationale,
            confidence=0.95,
        )


def _sync_native_lockfiles(
    *,
    workspace_dir: Path,
    file_originals: dict[str, str],
    file_updated: dict[str, str],
    timeout: int = 90,
) -> list[str]:
    """Regenerate native lockfiles in an isolated temp dir when the ecosystem toolchain is installed."""
    notes: list[str] = []
    changed_manifests = [p for p, orig in file_originals.items() if file_updated.get(p) != orig]
    if not changed_manifests:
        return notes

    processed_dirs: set[tuple[str, str]] = set()
    for rel_path in changed_manifests:
        name = Path(rel_path).name.lower()
        parent_rel = Path(rel_path).parent.as_posix()
        parent_dir = workspace_dir if parent_rel in {"", "."} else workspace_dir / parent_rel

        # 1. Node.js (npm -> package-lock.json with valid resolved URLs & SHA-512 integrity hashes)
        if name == "package.json" and ("npm", parent_rel) not in processed_dirs:
            processed_dirs.add(("npm", parent_rel))
            lock_rel = (Path(rel_path).parent / "package-lock.json").as_posix().lstrip("./")
            lock_path = workspace_dir / lock_rel
            npm_bin = shutil.which("npm")
            if npm_bin and lock_path.exists():
                regenerated = _run_npm_lockfile_sync(
                    npm_bin=npm_bin,
                    parent_dir=parent_dir,
                    pkg_json_text=file_updated[rel_path],
                    orig_lock_text=file_originals.get(lock_rel) or lock_path.read_text(encoding="utf-8", errors="ignore"),
                    timeout=timeout,
                )
                if regenerated is not None:
                    file_originals.setdefault(lock_rel, lock_path.read_text(encoding="utf-8", errors="ignore"))
                    file_updated[lock_rel] = regenerated
                    notes.append(f"Regenerated `{lock_rel}` via native npm (`--package-lock-only`).")

        # 2. Go (go mod tidy -> go.sum checksums)
        elif name == "go.mod" and ("go", parent_rel) not in processed_dirs:
            processed_dirs.add(("go", parent_rel))
            go_bin = shutil.which("go")
            sum_rel = (Path(rel_path).parent / "go.sum").as_posix().lstrip("./")
            sum_path = workspace_dir / sum_rel
            if go_bin and sum_path.exists():
                res = _run_isolated_lockfile_cmd(
                    cmd=[go_bin, "mod", "tidy"],
                    src_files={
                        "go.mod": file_updated[rel_path],
                        "go.sum": sum_path.read_text(encoding="utf-8", errors="ignore"),
                    },
                    output_file="go.sum",
                    timeout=timeout,
                )
                if res is not None:
                    file_originals.setdefault(sum_rel, sum_path.read_text(encoding="utf-8", errors="ignore"))
                    file_updated[sum_rel] = res
                    notes.append(f"Regenerated `{sum_rel}` via `go mod tidy`.")

        # 3. Python (uv.lock or poetry.lock)
        elif name == "pyproject.toml" and ("py", parent_rel) not in processed_dirs:
            processed_dirs.add(("py", parent_rel))
            for tool_name, lock_name, args in (
                ("uv", "uv.lock", ["lock"]),
                ("poetry", "poetry.lock", ["lock", "--no-update"]),
            ):
                tool_bin = shutil.which(tool_name)
                lock_rel = (Path(rel_path).parent / lock_name).as_posix().lstrip("./")
                lock_path = workspace_dir / lock_rel
                if tool_bin and lock_path.exists():
                    res = _run_isolated_lockfile_cmd(
                        cmd=[tool_bin, *args],
                        src_files={
                            "pyproject.toml": file_updated[rel_path],
                            lock_name: lock_path.read_text(encoding="utf-8", errors="ignore"),
                        },
                        output_file=lock_name,
                        timeout=timeout,
                    )
                    if res is not None:
                        file_originals.setdefault(lock_rel, lock_path.read_text(encoding="utf-8", errors="ignore"))
                        file_updated[lock_rel] = res
                        notes.append(f"Regenerated `{lock_rel}` via native `{tool_name}`.")
                        break

        # 4. Ruby (bundle lock -> Gemfile.lock)
        elif name == "gemfile" and ("ruby", parent_rel) not in processed_dirs:
            processed_dirs.add(("ruby", parent_rel))
            bundle_bin = shutil.which("bundle")
            lock_rel = (Path(rel_path).parent / "Gemfile.lock").as_posix().lstrip("./")
            lock_path = workspace_dir / lock_rel
            if bundle_bin and lock_path.exists():
                res = _run_isolated_lockfile_cmd(
                    cmd=[bundle_bin, "lock"],
                    src_files={
                        "Gemfile": file_updated[rel_path],
                        "Gemfile.lock": lock_path.read_text(encoding="utf-8", errors="ignore"),
                    },
                    output_file="Gemfile.lock",
                    timeout=timeout,
                )
                if res is not None:
                    file_originals.setdefault(lock_rel, lock_path.read_text(encoding="utf-8", errors="ignore"))
                    file_updated[lock_rel] = res
                    notes.append(f"Regenerated `{lock_rel}` via `bundle lock`.")

    return notes


def _run_npm_lockfile_sync(
    *,
    npm_bin: str,
    parent_dir: Path,
    pkg_json_text: str,
    orig_lock_text: str,
    timeout: int,
) -> str | None:
    with tempfile.TemporaryDirectory(prefix="openremedy-npm-lock-") as td:
        tmp = Path(td)
        (tmp / "package.json").write_text(pkg_json_text, encoding="utf-8")
        (tmp / "package-lock.json").write_text(orig_lock_text, encoding="utf-8")
        npmrc = parent_dir / ".npmrc"
        if npmrc.exists():
            shutil.copy2(npmrc, tmp / ".npmrc")

        base_cmd = [npm_bin, "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"]
        for extra in ([], ["--legacy-peer-deps"]):
            try:
                proc = subprocess.run(
                    [*base_cmd, *extra],
                    cwd=tmp,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired):
                return None
            if proc.returncode == 0 and (tmp / "package-lock.json").exists():
                text = (tmp / "package-lock.json").read_text(encoding="utf-8", errors="ignore")
                try:
                    json.loads(text)
                    return text
                except json.JSONDecodeError:
                    return None
    return None


def _run_isolated_lockfile_cmd(
    *,
    cmd: list[str],
    src_files: dict[str, str],
    output_file: str,
    timeout: int,
) -> str | None:
    with tempfile.TemporaryDirectory(prefix="openremedy-lock-") as td:
        tmp = Path(td)
        for fname, ftext in src_files.items():
            (tmp / fname).write_text(ftext, encoding="utf-8")
        try:
            proc = subprocess.run(
                cmd,
                cwd=tmp,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        out = tmp / output_file
        if proc.returncode == 0 and out.exists():
            return out.read_text(encoding="utf-8", errors="ignore")
    return None


def _version_key(ver: str) -> tuple[int, ...]:
    nums = [int(part) for part in re.findall(r"\d+", ver)]
    return tuple(nums) if nums else (0,)


def _guess_manifest(workspace_dir: Path, ecosystem: str | None) -> str | None:
    candidates = {
        "pip": ["requirements.txt", "pyproject.toml"],
        "python": ["requirements.txt", "pyproject.toml"],
        "npm": ["package.json"],
        "node": ["package.json"],
        "maven": ["pom.xml"],
        "pom": ["pom.xml"],
        "gradle": ["build.gradle", "build.gradle.kts"],
        "gomod": ["go.mod"],
        "go": ["go.mod"],
        "cargo": ["Cargo.toml"],
        "rust": ["Cargo.toml"],
        "bundler": ["Gemfile"],
        "ruby": ["Gemfile"],
        "composer": ["composer.json"],
        "php": ["composer.json"],
    }.get(
        (ecosystem or "").lower(),
        ["requirements.txt", "package.json", "pom.xml", "build.gradle", "go.mod", "Cargo.toml", "Gemfile", "composer.json"],
    )
    for rel in candidates:
        if (workspace_dir / rel).exists():
            return rel
    if (ecosystem or "").lower() in {"nuget", "dotnet", "csharp", ""}:
        for csproj in sorted(workspace_dir.glob("*.csproj")):
            return csproj.name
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


def _bump_pyproject_toml(content: str, package: str, fixed_version: str) -> str:
    """Bump a PEP 621 or Poetry dependency pin inside pyproject.toml."""
    # Match quoted PEP 508 entries like "requests>=2.28.0" or 'urllib3==1.26.5'
    pep_pattern = re.compile(
        rf"""(["']\s*{re.escape(package)}(?:\[[^\]]+\])?\s*)(==|>=|~=|<=)([^"'\s,;]+)(["',;\s])""",
        flags=re.IGNORECASE,
    )
    updated, count = pep_pattern.subn(rf"\g<1>\g<2>{fixed_version}\g<4>", content)
    if count > 0:
        return updated

    # Match Poetry table entries like `requests = "^2.28.0"`
    poetry_pattern = re.compile(
        rf"""^(\s*{re.escape(package)}\s*=\s*["'][\^~>=<]*)([^"']+)(["'])""",
        flags=re.IGNORECASE | re.MULTILINE,
    )
    updated, p_count = poetry_pattern.subn(rf"\g<1>{fixed_version}\g<3>", content)
    if p_count > 0:
        return updated
    return content


def _bump_package_lock_json(content: str, package: str, fixed_version: str) -> str:
    """Update resolved version entries for `package` inside npm lockfile v1/v2/v3."""
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return content

    changed = False

    # npm lockfile v2/v3: `packages` map keyed by "node_modules/<pkg>" or nested ".../node_modules/<pkg>"
    packages = data.get("packages")
    if isinstance(packages, dict):
        suffix = f"node_modules/{package}"
        for key, entry in packages.items():
            if not isinstance(entry, dict):
                continue
            if (
                (key == suffix or key.endswith(f"/{suffix}"))
                and entry.get("version")
                and _version_key(fixed_version) > _version_key(str(entry["version"]))
            ):
                entry["version"] = fixed_version
                changed = True

    # npm lockfile v1/v2: nested `dependencies` tree
    def _walk_deps(deps_map: Any) -> None:
        nonlocal changed
        if not isinstance(deps_map, dict):
            return
        for name, entry in deps_map.items():
            if not isinstance(entry, dict):
                continue
            if name == package and entry.get("version") and _version_key(fixed_version) > _version_key(str(entry["version"])):
                entry["version"] = fixed_version
                changed = True
            if "dependencies" in entry:
                _walk_deps(entry["dependencies"])

    _walk_deps(data.get("dependencies"))

    if not changed:
        return content
    return json.dumps(data, indent=2) + "\n"


def _bump_package_json_direct(content: str, package: str, fixed_version: str) -> tuple[str, bool]:
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return content, False

    changed = False
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(section)
        if isinstance(deps, dict) and package in deps:
            prefix = "^" if str(deps[package]).startswith("^") else ""
            deps[package] = f"{prefix}{fixed_version}"
            changed = True

    if not changed:
        return content, False
    return json.dumps(data, indent=2) + "\n", True


def _add_package_json_override(
    content: str,
    package: str,
    fixed_version: str,
    use_pnpm: bool = False,
) -> str:
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return content

    if use_pnpm or isinstance(data.get("pnpm"), dict):
        pnpm_cfg = data.setdefault("pnpm", {})
        if isinstance(pnpm_cfg, dict):
            overrides = pnpm_cfg.setdefault("overrides", {})
            if isinstance(overrides, dict):
                overrides[package] = fixed_version
    else:
        overrides = data.setdefault("overrides", {})
        if isinstance(overrides, dict):
            overrides[package] = fixed_version
    return json.dumps(data, indent=2) + "\n"


def _find_node_workspace_root(workspace_dir: Path, rel_manifest: str) -> str | None:
    """Walk upward from a child package.json to locate a monorepo workspace root package.json."""
    cur = Path(rel_manifest).parent
    while str(cur) not in ("", "."):
        cur = cur.parent
        candidate = workspace_dir / cur / "package.json"
        if candidate.exists():
            try:
                data = json.loads(candidate.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                continue
            if "workspaces" in data or (workspace_dir / cur / "pnpm-workspace.yaml").exists():
                return (cur / "package.json").as_posix().lstrip("./")
    return None


def _bump_package_json(content: str, package: str, fixed_version: str) -> str:
    updated, changed = _bump_package_json_direct(content, package, fixed_version)
    if changed:
        return updated
    return _add_package_json_override(content, package, fixed_version)


def _extract_pom_property_ref(content: str, package: str) -> str | None:
    artifact_id = package.split(":")[-1]
    pattern = re.compile(
        rf"<artifactId>\s*{re.escape(artifact_id)}\s*</artifactId>\s*<version>\s*\$\{{([^}}]+)\}}\s*</version>",
        flags=re.DOTALL,
    )
    match = pattern.search(content)
    return match.group(1).strip() if match else None


def _bump_pom_property(content: str, prop_name: str, fixed_version: str) -> tuple[str, bool]:
    pattern = re.compile(
        rf"(<{re.escape(prop_name)}>\s*)([^<\s]+)(\s*</{re.escape(prop_name)}>)",
    )
    updated, count = pattern.subn(rf"\g<1>{fixed_version}\g<3>", content, count=1)
    return updated, count > 0


def _find_parent_pom(workspace_dir: Path, rel_manifest: str, content: str) -> str | None:
    parent_match = re.search(
        r"<parent>.*?<relativePath>\s*([^<\s]+)\s*</relativePath>.*?</parent>",
        content,
        flags=re.DOTALL,
    )
    rel_parent = parent_match.group(1) if parent_match else "../pom.xml"
    candidate = (workspace_dir / rel_manifest).parent.joinpath(rel_parent).resolve()
    ws_resolved = workspace_dir.resolve()
    try:
        rel_resolved = candidate.relative_to(ws_resolved)
    except ValueError:
        return None
    if candidate.is_file():
        return rel_resolved.as_posix()
    return None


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


def _bump_gradle(content: str, package: str, fixed_version: str) -> str:
    """Bump Gradle dependency declarations (Groovy & Kotlin DSL, map syntax, and $var/ext properties)."""
    # 1. Resolve Groovy/Kotlin interpolated version variable: "group:artifact:${myVersion}" or "$myVersion"
    var_pat = re.compile(rf"""["']{re.escape(package)}:\$\{{?([A-Za-z_][A-Za-z0-9_]*)\}}?["']""")
    var_m = var_pat.search(content)
    if var_m:
        var_name = var_m.group(1)
        assign_pat = re.compile(
            rf"""^(\s*(?:val\s+|var\s+|def\s+|ext\.)?{re.escape(var_name)}\s*=\s*["'])([^"']+)(["'])""",
            flags=re.MULTILINE,
        )
        updated, v_count = assign_pat.subn(rf"\g<1>{fixed_version}\g<3>", content)
        if v_count > 0:
            return updated

    # 2. Direct string coordinate: implementation 'group:artifact:1.2.3'
    pattern = re.compile(
        rf"""(["']{re.escape(package)}:)([^"':\s$]+)(["'])""",
    )
    updated, count = pattern.subn(rf"\g<1>{fixed_version}\g<3>", content)
    if count > 0:
        return updated

    # 3. Map syntax (Groovy `group: 'g', name: 'a', version: '1.2.3'` or Kotlin `group = "g", ...`)
    parts = package.split(":")
    if len(parts) == 2:
        group_id, artifact_id = parts
        map_pat = re.compile(
            rf"""(group\s*[:=]\s*["']{re.escape(group_id)}["']\s*,\s*name\s*[:=]\s*["']{re.escape(artifact_id)}["']\s*,\s*version\s*[:=]\s*["'])([^"']+)(["'])"""
        )
        updated, m_count = map_pat.subn(rf"\g<1>{fixed_version}\g<3>", content)
        if m_count > 0:
            return updated
    return content


def _bump_gradle_version_catalog(content: str, package: str, fixed_version: str) -> str:
    """Bump Gradle Version Catalog (`gradle/libs.versions.toml`) inline versions and `version.ref` entries."""
    # Case 1: version.ref = "grpc" -> update `grpc = "..."` in [versions]
    ref_pat = re.compile(
        rf"""(?:module\s*=\s*["']{re.escape(package)}["'][^}}]*?version\.ref\s*=\s*["']([^"']+)["']"""
        rf"""|version\.ref\s*=\s*["']([^"']+)["'][^}}]*?module\s*=\s*["']{re.escape(package)}["'])"""
    )
    ref_m = ref_pat.search(content)
    if ref_m:
        ver_key = ref_m.group(1) or ref_m.group(2)
        ver_assign = re.compile(
            rf"""^(\s*{re.escape(ver_key)}\s*=\s*["'])([^"']+)(["'])""",
            flags=re.MULTILINE,
        )
        updated, v_cnt = ver_assign.subn(rf"\g<1>{fixed_version}\g<3>", content)
        if v_cnt > 0:
            return updated

    # Case 2: Direct module coordinate `foo = "group:artifact:1.2.3"`
    direct_pat = re.compile(rf"""(["']{re.escape(package)}:)([^"':\s]+)(["'])""")
    updated, d_cnt = direct_pat.subn(rf"\g<1>{fixed_version}\g<3>", content)
    if d_cnt > 0:
        return updated

    # Case 3: Inline table `{ module = "group:artifact", version = "1.2.3" }`
    inline_pat = re.compile(
        rf"""(module\s*=\s*["']{re.escape(package)}["'][^}}]*?\bversion\s*=\s*["'])([^"']+)(["'])"""
    )
    updated, i_cnt = inline_pat.subn(rf"\g<1>{fixed_version}\g<3>", content)
    if i_cnt > 0:
        return updated
    return content


def _bump_cargo_toml(content: str, package: str, fixed_version: str) -> str:
    """Bump Rust Cargo.toml string or inline-table dependency pins."""
    simple = re.compile(
        rf"""^(\s*{re.escape(package)}\s*=\s*["'][\^~>=<]*)([^"']+)(["'])""",
        flags=re.MULTILINE,
    )
    updated, count = simple.subn(rf"\g<1>{fixed_version}\g<3>", content)
    if count > 0:
        return updated
    inline_tbl = re.compile(
        rf"""^(\s*{re.escape(package)}\s*=\s*\{{[^}}]*\bversion\s*=\s*["'][\^~>=<]*)([^"']+)(["'])""",
        flags=re.MULTILINE,
    )
    updated, t_count = inline_tbl.subn(rf"\g<1>{fixed_version}\g<3>", content)
    if t_count > 0:
        return updated
    return content


def _bump_gemfile(content: str, package: str, fixed_version: str) -> str:
    """Bump Ruby Gemfile dependency constraints like `gem 'rails', '~> 6.1.0'`."""
    pattern = re.compile(
        rf"""^(\s*gem\s+["']{re.escape(package)}["']\s*,\s*["'](?:~>|>=|==)?\s*)([^"']+)(["'])""",
        flags=re.MULTILINE,
    )
    updated, count = pattern.subn(rf"\g<1>{fixed_version}\g<3>", content)
    if count > 0:
        return updated
    # Unpinned gem line: `gem 'rack'` -> `gem 'rack', '>= <fixed_version>'`
    unpinned = re.compile(
        rf"""^(\s*gem\s+["']{re.escape(package)}["'])\s*$""",
        flags=re.MULTILINE,
    )
    updated, u_count = unpinned.subn(rf"\g<1>, '>= {fixed_version}'", content)
    if u_count > 0:
        return updated
    return content


def _bump_gemfile_lock(content: str, package: str, fixed_version: str) -> str:
    """Update resolved gem spec line `    <pkg> (<old_ver>)` inside Gemfile.lock."""
    pattern = re.compile(rf"^(\s{{4}}{re.escape(package)}\s+\()([^)\s]+)(\))", flags=re.MULTILINE)

    def _repl(m: re.Match[str]) -> str:
        old_v = m.group(2)
        if _version_key(fixed_version) > _version_key(old_v):
            return f"{m.group(1)}{fixed_version}{m.group(3)}"
        return m.group(0)

    return pattern.sub(_repl, content)


def _bump_composer_json(content: str, package: str, fixed_version: str) -> str:
    """Bump PHP composer.json require / require-dev constraints."""
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return content

    changed = False
    for section in ("require", "require-dev"):
        deps = data.get(section)
        if isinstance(deps, dict) and package in deps:
            prefix = "^" if str(deps[package]).startswith("^") else ""
            deps[package] = f"{prefix}{fixed_version}"
            changed = True
    if not changed:
        return content
    return json.dumps(data, indent=2) + "\n"


def _bump_csproj(content: str, package: str, fixed_version: str) -> str:
    """Bump .NET PackageReference (`.csproj`) or PackageVersion (`Directory.Packages.props`)."""
    pat1 = re.compile(
        rf"""(<Package(?:Reference|Version)\b[^>]*\bInclude=["']{re.escape(package)}["'][^>]*\bVersion=["'])([^"']+)(["'])""",
        flags=re.IGNORECASE,
    )
    updated, count = pat1.subn(rf"\g<1>{fixed_version}\g<3>", content)
    if count > 0:
        return updated
    pat2 = re.compile(
        rf"""(<Package(?:Reference|Version)\b[^>]*\bVersion=["'])([^"']+)(["'][^>]*\bInclude=["']{re.escape(package)}["'])""",
        flags=re.IGNORECASE,
    )
    updated, c2 = pat2.subn(rf"\g<1>{fixed_version}\g<3>", content)
    if c2 > 0:
        return updated
    return content
