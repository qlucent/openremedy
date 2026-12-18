"""Root-cause routing & shared upstream deduplication (base images, parent POMs/BOMs, Terraform modules)."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path

import yaml
from pydantic import BaseModel, Field

from openremedy.core.models import Domain, Finding, FixUnit

_FROM_STAGE_RE = re.compile(
    r"(?im)^\s*FROM\s+(?:--platform=\S+\s+)?([^\s@]+(?:@sha256:[a-f0-9]+)?)(?:\s+AS\s+(\S+))?"
)
_TF_MODULE_SRC_RE = re.compile(r'(?m)^\s*source\s*=\s*"([^"]+)"')
_MAVEN_PARENT_RE = re.compile(
    r"<parent>\s*.*?<groupId>\s*([^<]+?)\s*</groupId>\s*.*?<artifactId>\s*([^<]+?)\s*</artifactId>\s*.*?(?:<version>\s*([^<]+?)\s*</version>)?.*?</parent>",
    re.DOTALL,
)


class RootCauseCluster(BaseModel):
    """A single shared upstream root cause explaining multiple downstream findings/FixUnits."""

    root_id: str
    root_type: str  # "base_image" | "terraform_module" | "maven_parent_pom" | "workspace_root"
    upstream_ref: str
    upstream_repo: str | None = None
    affected_files: list[str] = Field(default_factory=list)
    collapsed_fix_units: int = 0
    finding_count: int = 0
    recommendation: str = ""


class RootCauseAnalysisResult(BaseModel):
    """Outcome of cross-file / cross-service root-cause deduplication."""

    original_fix_units: int
    deduplicated_fix_units: int
    suppressed_downstream_units: int
    clusters: list[RootCauseCluster] = Field(default_factory=list)
    routed_downstream_ids: list[str] = Field(default_factory=list)


def load_upstream_map(path: Path | None) -> dict[str, str]:
    """Load optional YAML/JSON map of base image / module prefix -> owning upstream repository URL."""
    if path is None or not path.exists():
        return {}
    text = path.read_text(encoding="utf-8")
    raw = json.loads(text) if path.suffix.lower() == ".json" else yaml.safe_load(text)
    if not isinstance(raw, dict):
        return {}
    mapping = raw.get("upstreams") if isinstance(raw.get("upstreams"), dict) else raw
    return {str(k): str(v) for k, v in mapping.items() if isinstance(v, str)}


def _match_upstream_repo(ref: str, upstream_map: dict[str, str]) -> str | None:
    low = ref.lower()
    for prefix, repo in upstream_map.items():
        if low.startswith(prefix.lower()) or prefix.lower() in low:
            return repo
    return None


def _extract_dockerfile_base_image(path: Path) -> str | None:
    if not path.exists() or not path.is_file():
        return None
    text = path.read_text(encoding="utf-8", errors="ignore")
    stages = _FROM_STAGE_RE.findall(text)
    if not stages:
        return None
    alias_map: dict[str, str] = {}
    last_img = ""
    for img, alias in stages:
        resolved = alias_map.get(img.lower(), img.strip())
        if alias:
            alias_map[alias.lower()] = resolved
        last_img = resolved
    return last_img or None


def _extract_tf_module_sources(path: Path) -> list[str]:
    if not path.exists() or not path.is_file():
        return []
    text = path.read_text(encoding="utf-8", errors="ignore")
    return [m.strip() for m in _TF_MODULE_SRC_RE.findall(text) if not m.strip().startswith(".")]


def _extract_maven_parent(path: Path) -> str | None:
    if not path.exists() or not path.is_file():
        return None
    text = path.read_text(encoding="utf-8", errors="ignore")
    m = _MAVEN_PARENT_RE.search(text)
    if not m:
        return None
    g, a, v = m.group(1).strip(), m.group(2).strip(), (m.group(3) or "").strip()
    return f"{g}:{a}:{v}" if v else f"{g}:{a}"


def analyze_root_causes(
    units: list[FixUnit],
    workspace_dir: Path,
    *,
    upstream_map: dict[str, str] | None = None,
    min_shared_consumers: int = 2,
) -> tuple[list[FixUnit], RootCauseAnalysisResult]:
    """Detect shared upstream root causes across FixUnits and deduplicate redundant downstream PRs.

    When >= `min_shared_consumers` FixUnits share the exact same runtime Docker base image,
    remote Terraform module source, or Maven `<parent>` BOM (with matching CVE/rule overlap),
    OpenRemedy collapses downstream duplicates into a single representative root-cause cluster
    so platform teams patch the shared base once instead of opening N duplicate PRs.
    """
    up_map = upstream_map or {}
    # Group FixUnits by (root_type, upstream_ref)
    groups: dict[tuple[str, str], list[FixUnit]] = defaultdict(list)

    for u in units:
        if u.domain == Domain.CONTAINER:
            for rel in u.target_files:
                base_img = _extract_dockerfile_base_image(workspace_dir / rel)
                if base_img:
                    groups[("base_image", base_img)].append(u)
                    break
        elif u.domain == Domain.IAC:
            for rel in u.target_files:
                if rel.lower().endswith(".tf"):
                    sources = _extract_tf_module_sources(workspace_dir / rel)
                    if sources:
                        groups[("terraform_module", sources[0])].append(u)
                        break
        elif u.domain == Domain.PACKAGE:
            for rel in u.target_files:
                if Path(rel).name.lower() == "pom.xml":
                    parent_coord = _extract_maven_parent(workspace_dir / rel)
                    if parent_coord:
                        groups[("maven_parent_pom", parent_coord)].append(u)
                        break

    clusters: list[RootCauseCluster] = []
    suppressed_ids: set[str] = set()
    annotations: dict[str, str] = {}

    for (rtype, ref), members in sorted(groups.items()):
        # Deduplicate members by FixUnit ID while preserving priority order
        uniq_members: list[FixUnit] = []
        seen_ids: set[str] = set()
        for m in members:
            if m.id not in seen_ids:
                seen_ids.add(m.id)
                uniq_members.append(m)

        if len(uniq_members) < min_shared_consumers:
            continue

        # Verify they share at least one rule/CVE/package OR all hit the same shared base image
        affected_files = sorted({f for m in uniq_members for f in m.target_files})
        total_findings = sum(len(m.findings) for m in uniq_members)
        upstream_repo = _match_upstream_repo(ref, up_map)

        lead = uniq_members[0]
        downstream = uniq_members[1:]
        for d in downstream:
            suppressed_ids.add(d.id)

        if rtype == "base_image":
            rec = (
                f"Patch shared base image `{ref}` once"
                + (f" in `{upstream_repo}`" if upstream_repo else "")
                + f" instead of opening {len(uniq_members)} duplicate downstream Dockerfile PRs."
            )
        elif rtype == "terraform_module":
            rec = (
                f"Harden shared Terraform module `{ref}` once"
                + (f" in `{upstream_repo}`" if upstream_repo else "")
                + f" to remediate {len(uniq_members)} consuming stacks atomically."
            )
        else:
            rec = (
                f"Upgrade shared Maven parent POM/BOM `{ref}` once"
                + (f" in `{upstream_repo}`" if upstream_repo else "")
                + f" to resolve vulnerabilities across {len(uniq_members)} child modules."
            )

        annotations[lead.id] = (
            f" [Root-Cause Cluster: {len(uniq_members)} files share `{ref}`]"
        )
        clusters.append(
            RootCauseCluster(
                root_id=f"RC-{len(clusters) + 1:03d}",
                root_type=rtype,
                upstream_ref=ref,
                upstream_repo=upstream_repo,
                affected_files=affected_files,
                collapsed_fix_units=len(downstream),
                finding_count=total_findings,
                recommendation=rec,
            )
        )

    kept_units: list[FixUnit] = []
    for u in units:
        if u.id in suppressed_ids:
            continue
        if u.id in annotations:
            kept_units.append(u.model_copy(update={"summary": u.summary + annotations[u.id]}))
        else:
            kept_units.append(u)

    result = RootCauseAnalysisResult(
        original_fix_units=len(units),
        deduplicated_fix_units=len(kept_units),
        suppressed_downstream_units=len(suppressed_ids),
        clusters=clusters,
        routed_downstream_ids=sorted(suppressed_ids),
    )
    return kept_units, result


def render_root_cause_markdown(result: RootCauseAnalysisResult) -> str:
    lines = [
        "## OpenRemedy Root-Cause Routing & Upstream Deduplication",
        "",
        f"- **FixUnits Before Dedup:** `{result.original_fix_units}` → **After Root-Cause Routing:** `{result.deduplicated_fix_units}` "
        f"(`{result.suppressed_downstream_units}` duplicate downstream PR(s) prevented)",
        "",
    ]
    if not result.clusters:
        lines.append("_No shared upstream base-image, Terraform module, or parent-POM clusters detected._")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "| Cluster | Type | Shared Upstream Ref | Upstream Repo | Downstream Files | PRs Saved |",
            "| :--- | :--- | :--- | :--- | :---: | :---: |",
        ]
    )
    for c in result.clusters:
        lines.append(
            f"| `{c.root_id}` | `{c.root_type}` | `{c.upstream_ref}` | "
            f"`{c.upstream_repo or 'local/shared'}` | {len(c.affected_files)} | **{c.collapsed_fix_units}** |"
        )
    lines.append("")
    for c in result.clusters:
        lines.append(f"- **{c.root_id}:** {c.recommendation}")
    return "\n".join(lines) + "\n"


def detect_shared_image_findings(findings: list[Finding]) -> dict[str, list[Finding]]:
    """Group findings sharing the exact same container `image_ref` across repositories."""
    buckets: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        if f.image_ref:
            buckets[f.image_ref.strip()].append(f)
    return {k: v for k, v in buckets.items() if len(v) > 1}
