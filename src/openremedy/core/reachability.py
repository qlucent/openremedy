"""Native OSS reachability analyzer (govulncheck JSON + Python/JS/TS/Java/Go static import graph)."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path

from pydantic import BaseModel, Field

from openremedy.core.models import Domain, Finding

SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    "dist",
    "build",
    "target",
    ".tox",
    ".pytest_cache",
}

# Well-known PyPI distribution -> import module name mappings
PYPI_TO_MODULE: dict[str, set[str]] = {
    "pyyaml": {"yaml"},
    "pillow": {"pil"},
    "beautifulsoup4": {"bs4"},
    "scikit-learn": {"sklearn"},
    "python-dateutil": {"dateutil"},
    "python-jose": {"jose"},
    "pyjwt": {"jwt"},
    "pycryptodome": {"crypto"},
    "opencv-python": {"cv2"},
    "python-dotenv": {"dotenv"},
    "psycopg2-binary": {"psycopg2"},
    "pymysql": {"pymysql"},
    "cryptography": {"cryptography"},
    "urllib3": {"urllib3"},
    "requests": {"requests"},
    "jinja2": {"jinja2"},
    "markupsafe": {"markupsafe"},
    "werkzeug": {"werkzeug"},
}

JS_IMPORT_RE = re.compile(
    r"""(?:import\s+(?:[^'"]+\s+from\s+)?|require\s*\(\s*|import\s*\(\s*)['"]([^'"./][^'"]*)['"]"""
)
JAVA_IMPORT_RE = re.compile(r"^\s*import\s+(?:static\s+)?([a-zA-Z0-9_.]+)\s*;", re.MULTILINE)
GO_IMPORT_SINGLE_RE = re.compile(r'^\s*import\s+(?:[a-zA-Z0-9_.]+\s+)?"([^"]+)"', re.MULTILINE)
GO_IMPORT_BLOCK_RE = re.compile(r"import\s*\((.*?)\)", re.DOTALL)
GO_QUOTED_RE = re.compile(r'"([^"]+)"')


class ReachabilitySummary(BaseModel):
    analyzed: int = 0
    reachable: int = 0
    unreachable: int = 0
    unknown: int = 0
    findings: list[Finding] = Field(default_factory=list)


def parse_govulncheck_json(raw_text: str) -> dict[str, bool]:
    """Parse `govulncheck -json` concatenated JSON stream into {CVE/GO-ID: is_call_reachable}."""
    decoder = json.JSONDecoder()
    idx = 0
    length = len(raw_text)
    osv_aliases: dict[str, list[str]] = {}
    reachable_by_id: dict[str, bool] = {}

    while idx < length:
        while idx < length and raw_text[idx].isspace():
            idx += 1
        if idx >= length:
            break
        try:
            obj, end = decoder.raw_decode(raw_text, idx)
        except json.JSONDecodeError:
            break
        idx = end
        if not isinstance(obj, dict):
            continue

        osv = obj.get("osv")
        if isinstance(osv, dict) and osv.get("id"):
            oid = str(osv["id"])
            aliases = [str(a) for a in (osv.get("aliases") or [])]
            osv_aliases[oid] = [oid, *aliases]

        finding = obj.get("finding")
        if isinstance(finding, dict) and finding.get("osv"):
            oid = str(finding["osv"])
            trace = finding.get("trace") or []
            # In govulncheck JSON, a symbol/function frame in trace proves call-graph reachability
            is_called = any(bool(frame.get("function")) for frame in trace if isinstance(frame, dict))
            for key in osv_aliases.get(oid, [oid]):
                # Reachable wins over unreachable if multiple traces exist
                reachable_by_id[key] = reachable_by_id.get(key, False) or is_called

    return reachable_by_id


def _iter_source_files(workspace_dir: Path, suffixes: tuple[str, ...]) -> list[Path]:
    files: list[Path] = []
    if not workspace_dir.exists():
        return files
    for path in workspace_dir.rglob("*"):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_file() and path.suffix.lower() in suffixes:
            files.append(path)
    return files


def _collect_python_imports(workspace_dir: Path) -> tuple[int, set[str]]:
    py_files = _iter_source_files(workspace_dir, (".py",))
    imports: set[str] = set()
    for path in py_files:
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="ignore"))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports.add(alias.name.split(".")[0].lower())
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.add(node.module.split(".")[0].lower())
    return len(py_files), imports


def _collect_js_imports(workspace_dir: Path) -> tuple[int, set[str]]:
    js_files = _iter_source_files(workspace_dir, (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"))
    imports: set[str] = set()
    for path in js_files:
        text = path.read_text(encoding="utf-8", errors="ignore")
        for match in JS_IMPORT_RE.finditer(text):
            spec = match.group(1)
            if spec.startswith("@"):
                parts = spec.split("/")
                if len(parts) >= 2:
                    imports.add(f"{parts[0]}/{parts[1]}".lower())
            else:
                imports.add(spec.split("/")[0].lower())
    return len(js_files), imports


def _collect_java_imports(workspace_dir: Path) -> tuple[int, set[str]]:
    java_files = _iter_source_files(workspace_dir, (".java",))
    imports: set[str] = set()
    for path in java_files:
        text = path.read_text(encoding="utf-8", errors="ignore")
        for match in JAVA_IMPORT_RE.finditer(text):
            imports.add(match.group(1).lower())
    return len(java_files), imports


def _collect_go_imports(workspace_dir: Path) -> tuple[int, set[str]]:
    go_files = _iter_source_files(workspace_dir, (".go",))
    imports: set[str] = set()
    for path in go_files:
        text = path.read_text(encoding="utf-8", errors="ignore")
        for match in GO_IMPORT_SINGLE_RE.finditer(text):
            imports.add(match.group(1).lower())
        for block in GO_IMPORT_BLOCK_RE.finditer(text):
            for quoted in GO_QUOTED_RE.finditer(block.group(1)):
                imports.add(quoted.group(1).lower())
    return len(go_files), imports


def _python_candidate_modules(pkg_name: str) -> set[str]:
    norm = pkg_name.strip().lower()
    candidates = {norm, norm.replace("-", "_"), norm.replace(".", "_")}
    candidates.update(PYPI_TO_MODULE.get(norm, set()))
    return candidates


def _java_import_matches(pkg_name: str, java_imports: set[str]) -> bool:
    # Maven coords typically look like "groupId:artifactId"
    parts = [p.strip().lower() for p in pkg_name.split(":") if p.strip()]
    group_id = parts[0] if len(parts) >= 2 else ""
    artifact = parts[-1] if parts else ""
    artifact_tokens = {
        tok for tok in re.split(r"[-_.]", artifact) if len(tok) >= 4 and tok not in {"java", "core", "api", "client"}
    }
    for imp in java_imports:
        if group_id and imp.startswith(group_id):
            return True
        if any(tok in imp for tok in artifact_tokens):
            return True
    return False


class StaticReachabilityAnalyzer:
    """Enriches package findings with static import / govulncheck call-graph reachability."""

    def analyze(
        self,
        findings: list[Finding],
        workspace_dir: Path,
        govulncheck_report: Path | None = None,
    ) -> ReachabilitySummary:
        govuln_map: dict[str, bool] = {}
        if govulncheck_report and govulncheck_report.exists():
            govuln_map = parse_govulncheck_json(govulncheck_report.read_text(encoding="utf-8", errors="ignore"))

        py_count, py_imports = _collect_python_imports(workspace_dir)
        js_count, js_imports = _collect_js_imports(workspace_dir)
        java_count, java_imports = _collect_java_imports(workspace_dir)
        go_count, go_imports = _collect_go_imports(workspace_dir)

        updated: list[Finding] = []
        analyzed = reachable = unreachable = unknown = 0

        for f in findings:
            if f.domain != Domain.PACKAGE or f.reachable is True:
                if f.reachable is True:
                    reachable += 1
                elif f.reachable is False:
                    unreachable += 1
                else:
                    unknown += 1
                updated.append(f)
                continue

            analyzed += 1
            eco = (f.ecosystem or "").lower()
            pkg = (f.package_name or "").strip()
            verdict: bool | None = None
            evidence = ""

            # 1. Exact govulncheck call-graph verdict (highest precision for Go)
            if f.cve_id and f.cve_id in govuln_map:
                verdict = govuln_map[f.cve_id]
                evidence = f"govulncheck call-graph: {'called' if verdict else 'not called'} ({f.cve_id})"
            elif eco in {"pip", "pypi", "python", "poetry"} and pkg and py_count > 0:
                cands = _python_candidate_modules(pkg)
                hit = sorted(cands & py_imports)
                verdict = bool(hit)
                evidence = (
                    f"Python AST import match: {', '.join(hit)}"
                    if hit
                    else f"No Python AST import of {pkg} across {py_count} file(s)"
                )
            elif eco in {"npm", "yarn", "pnpm", "node", "javascript", "typescript"} and pkg and js_count > 0:
                norm_pkg = pkg.lower()
                verdict = norm_pkg in js_imports
                evidence = (
                    f"JS/TS import match: {norm_pkg}"
                    if verdict
                    else f"No JS/TS import of {norm_pkg} across {js_count} file(s)"
                )
            elif eco in {"maven", "gradle", "java", "pom"} and pkg and java_count > 0:
                verdict = _java_import_matches(pkg, java_imports)
                evidence = (
                    f"Java import match for {pkg}"
                    if verdict
                    else f"No Java import matching {pkg} across {java_count} file(s)"
                )
            elif eco in {"go", "gomod", "golang"} and pkg and go_count > 0:
                norm_pkg = pkg.lower()
                verdict = any(imp == norm_pkg or imp.startswith(f"{norm_pkg}/") for imp in go_imports)
                evidence = (
                    f"Go import match for {norm_pkg}"
                    if verdict
                    else f"No Go import matching {norm_pkg} across {go_count} file(s)"
                )

            if verdict is True:
                reachable += 1
            elif verdict is False:
                unreachable += 1
            else:
                unknown += 1

            if verdict is not None:
                meta = {**f.raw_metadata, "reachability_evidence": evidence}
                updated.append(f.model_copy(update={"reachable": verdict, "raw_metadata": meta}))
            else:
                updated.append(f)

        return ReachabilitySummary(
            analyzed=analyzed,
            reachable=reachable,
            unreachable=unreachable,
            unknown=unknown,
            findings=updated,
        )
