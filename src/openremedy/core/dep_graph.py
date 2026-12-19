"""Interactive Dependency & Blast-Radius Graph Builder (Lockfiles, Base Images, Impact & Fleet Topology)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from openremedy.core.crown_jewels import CrownJewelAsset, match_crown_jewel


class GraphNode(BaseModel):
    id: str
    label: str
    kind: str  # cve | package | transitive | file | conflict | base_image | service | crown_jewel
    risk: str = "low"  # low | medium | high | critical
    metadata: dict[str, Any] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    source: str
    target: str
    relation: str  # affects | depends_on | conflicts_with | imports | consumed_by | shared_base | protects
    label: str = ""
    breaking: bool = False


class DependencyGraph(BaseModel):
    title: str = "Blast Radius Dependency Graph"
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)

    def add_node(self, node: GraphNode) -> None:
        if not any(n.id == node.id for n in self.nodes):
            self.nodes.append(node)

    def add_edge(self, edge: GraphEdge) -> None:
        if not any(
            e.source == edge.source and e.target == edge.target and e.relation == edge.relation for e in self.edges
        ):
            self.edges.append(edge)

    def to_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "node_count": len(self.nodes),
            "edge_count": len(self.edges),
            "breaking_edges": sum(1 for e in self.edges if e.breaking),
            "nodes": [n.model_dump() for n in self.nodes],
            "edges": [e.model_dump() for e in self.edges],
            "mermaid": self.to_mermaid(),
        }

    def to_mermaid(self, max_nodes: int = 24) -> str:
        """Render a color-coded Mermaid flowchart LR diagram safe for GitHub/GitLab PR descriptions."""
        subset_nodes = self.nodes[:max_nodes]
        allowed_ids = {n.id for n in subset_nodes}
        lines = ["flowchart LR"]
        for n in subset_nodes:
            nid = _safe_mermaid_id(n.id)
            lbl = n.label.replace('"', "'").replace("\n", " ")
            lines.append(f'  {nid}["{lbl}"]:::{n.kind}_{n.risk}')
        for e in self.edges:
            if e.source not in allowed_ids or e.target not in allowed_ids:
                continue
            sid = _safe_mermaid_id(e.source)
            tid = _safe_mermaid_id(e.target)
            arrow = "-.->|" if e.breaking else "-->|"
            edge_lbl = (e.label or e.relation).replace("|", "/")
            lines.append(f"  {sid} {arrow}{edge_lbl}| {tid}")

        # Compact class definitions for clean rendering in GitHub/GitLab Mermaid
        used_classes = {f"{n.kind}_{n.risk}" for n in subset_nodes}
        for cls in sorted(used_classes):
            kind, risk = cls.rsplit("_", 1)
            if kind == "crown_jewel":
                style = "fill:#fef3c7,stroke:#d97706,stroke-width:2px,color:#78350f"
            elif kind == "conflict" or risk == "critical":
                style = "fill:#fee2e2,stroke:#dc2626,stroke-width:2px,color:#7f1d1d"
            elif risk == "high" or kind == "service":
                style = "fill:#ffedd5,stroke:#ea580c,stroke-width:1.5px,color:#7c2d12"
            elif risk == "medium" or kind == "file":
                style = "fill:#e0e7ff,stroke:#4f46e5,stroke-width:1.5px,color:#1e1b4b"
            else:
                style = "fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px,color:#14532d"
            lines.append(f"  classDef {cls} {style}")
        return "\n".join(lines)


def _safe_mermaid_id(raw: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_]", "_", raw)
    if not cleaned or cleaned[0].isdigit():
        cleaned = f"n_{cleaned}"
    return cleaned[:48]


def build_repo_dependency_graph(workspace_dir: Path, max_packages: int = 40) -> DependencyGraph:
    """Offline-parse lockfiles/manifests (`package-lock.json`, `requirements.txt`, `go.mod`, `Dockerfile`) into a graph."""
    graph = DependencyGraph(title=f"Repository Dependency Graph ({workspace_dir.name})")
    root_id = f"svc:{workspace_dir.name}"
    graph.add_node(GraphNode(id=root_id, label=workspace_dir.name, kind="service", risk="low"))

    # 1. package-lock.json (npm v2/v3)
    pkg_lock = workspace_dir / "package-lock.json"
    if pkg_lock.is_file():
        try:
            data = json.loads(pkg_lock.read_text(encoding="utf-8", errors="ignore"))
            packages = data.get("packages") or {}
            root_deps = (packages.get("") or {}).get("dependencies") or data.get("dependencies") or {}
            for dep_name in list(root_deps.keys())[:max_packages]:
                dep_id = f"pkg:{dep_name}"
                graph.add_node(GraphNode(id=dep_id, label=dep_name, kind="package", risk="low"))
                graph.add_edge(GraphEdge(source=root_id, target=dep_id, relation="depends_on", label="depends"))
                # Transitive children from lockfile
                lock_entry = packages.get(f"node_modules/{dep_name}") or {}
                for trans_name in list((lock_entry.get("dependencies") or {}).keys())[:6]:
                    tid = f"pkg:{trans_name}"
                    graph.add_node(GraphNode(id=tid, label=trans_name, kind="transitive", risk="low"))
                    graph.add_edge(GraphEdge(source=dep_id, target=tid, relation="depends_on", label="transitive"))
        except Exception:
            pass

    # 2. requirements.txt
    req_txt = workspace_dir / "requirements.txt"
    if req_txt.is_file():
        for line in req_txt.read_text(encoding="utf-8", errors="ignore").splitlines():
            clean = line.strip()
            if not clean or clean.startswith("#"):
                continue
            m = re.match(r"^([A-Za-z0-9_.-]+)\s*([=<>!~]+.+)?", clean)
            if m:
                pkg = m.group(1)
                pid = f"pkg:{pkg.lower()}"
                graph.add_node(GraphNode(id=pid, label=clean[:40], kind="package", risk="low"))
                graph.add_edge(GraphEdge(source=root_id, target=pid, relation="depends_on", label="pip"))

    # 3. go.mod
    go_mod = workspace_dir / "go.mod"
    if go_mod.is_file():
        for line in go_mod.read_text(encoding="utf-8", errors="ignore").splitlines():
            m = re.match(r"^\s*([a-zA-Z0-9.-]+/[a-zA-Z0-9._/-]+)\s+(v[0-9][^\s]+)", line)
            if m:
                mod = m.group(1)
                mid = f"pkg:{mod}"
                graph.add_node(GraphNode(id=mid, label=f"{mod.split('/')[-1]} {m.group(2)}", kind="package", risk="low"))
                graph.add_edge(GraphEdge(source=root_id, target=mid, relation="depends_on", label="go.mod"))

    # 4. Dockerfile base images
    dockerfile = workspace_dir / "Dockerfile"
    if dockerfile.is_file():
        for line in dockerfile.read_text(encoding="utf-8", errors="ignore").splitlines():
            m = re.match(r"^\s*FROM\s+([^\s]+)", line, re.IGNORECASE)
            if m:
                img = m.group(1)
                iid = f"img:{img}"
                graph.add_node(GraphNode(id=iid, label=f"FROM {img}", kind="base_image", risk="medium"))
                graph.add_edge(GraphEdge(source=iid, target=root_id, relation="shared_base", label="base image"))

    return graph


def build_pr_blast_graph(
    pr_record: dict[str, Any],
    jewels: list[CrownJewelAsset] | None = None,
) -> DependencyGraph:
    """Build a focused Dependency & Blast-Radius Graph for a single Remediation PR or FixUnit."""
    fix_id = str(pr_record.get("fix_unit_id") or "FIX")
    repo_url = str(pr_record.get("repo_url") or "repository")
    repo_short = repo_url.rstrip("/").split("/")[-1]
    sev = str(pr_record.get("severity") or "medium").lower()
    risk = str(pr_record.get("risk_level") or "low").lower()
    domain = str(pr_record.get("domain") or "package").lower()

    impact = pr_record.get("impact") or {}
    if isinstance(impact, str):
        try:
            impact = json.loads(impact)
        except Exception:
            impact = {}

    graph = DependencyGraph(title=f"Blast Radius: {fix_id} ({repo_short})")

    # Root FixUnit node
    root_node_id = f"fix:{fix_id}"
    graph.add_node(
        GraphNode(
            id=root_node_id,
            label=f"{fix_id} ({domain.upper()} / {sev.upper()})",
            kind="cve" if sev in {"critical", "high"} else "package",
            risk=sev if sev in {"critical", "high", "medium", "low"} else risk,
            metadata={"repo_url": repo_url, "pr_url": pr_record.get("pr_url"), "draft": bool(pr_record.get("draft"))},
        )
    )

    # Target asset / Crown Jewel node
    matched_jewel = match_crown_jewel(repo_url, jewels or [])
    svc_id = f"asset:{repo_short}"
    graph.add_node(
        GraphNode(
            id=svc_id,
            label=f"{matched_jewel.name} ({matched_jewel.tier.label})" if matched_jewel else repo_short,
            kind="crown_jewel" if (matched_jewel and matched_jewel.tier.is_crown_jewel) else "service",
            risk=risk,
            metadata={
                "repo_url": repo_url,
                "tier": matched_jewel.tier.value if matched_jewel else "tier_2",
                "attributes": matched_jewel.attributes if matched_jewel else [],
            },
        )
    )
    graph.add_edge(GraphEdge(source=root_node_id, target=svc_id, relation="affects", label="patches"))

    # Peer / Dependency conflicts (breaking red edges)
    for idx, conflict in enumerate(impact.get("peer_conflicts") or impact.get("dependency_conflicts") or []):
        c_lbl = (
            f"{conflict.get('sibling_package') or conflict.get('package') or 'conflict'}: "
            f"{conflict.get('reason') or conflict.get('guidance') or 'version conflict'}"
            if isinstance(conflict, dict)
            else str(conflict)
        )[:52]
        cid = f"conflict:{idx}"
        graph.add_node(
            GraphNode(
                id=cid,
                label=c_lbl,
                kind="conflict",
                risk="critical",
                metadata={"detail": conflict},
            )
        )
        graph.add_edge(GraphEdge(source=root_node_id, target=cid, relation="conflicts_with", label="BREAKING CONFLICT", breaking=True))

    # Affected code call-sites / files
    for cs in (impact.get("affected_call_sites") or impact.get("call_sites") or [])[:8]:
        fpath = cs.get("file_path") or cs.get("file") if isinstance(cs, dict) else str(cs)
        fid = f"file:{fpath}"
        graph.add_node(
            GraphNode(
                id=fid,
                label=str(fpath).split("/")[-1],
                kind="file",
                risk="medium",
                metadata={"file_path": fpath, "detail": cs},
            )
        )
        graph.add_edge(GraphEdge(source=svc_id, target=fid, relation="imports", label="imports / uses"))

    # Runtime side-effects
    for idx, se in enumerate((impact.get("runtime_side_effects") or [])[:4]):
        se_txt = (se.get("summary") or se.get("category") if isinstance(se, dict) else str(se))[:44]
        sid = f"rt:{idx}"
        graph.add_node(GraphNode(id=sid, label=se_txt, kind="conflict", risk="high", metadata={"detail": se}))
        graph.add_edge(GraphEdge(source=svc_id, target=sid, relation="affects", label="runtime side-effect", breaking=True))

    # Downstream service consumers
    for consumer in (impact.get("downstream_consumers") or impact.get("service_consumers") or [])[:6]:
        cname = consumer.get("name") or consumer.get("service") if isinstance(consumer, dict) else str(consumer)
        cons_id = f"downstream:{cname}"
        graph.add_node(
            GraphNode(
                id=cons_id,
                label=f"Consumer: {cname}",
                kind="service",
                risk="high",
                metadata={"consumer": consumer},
            )
        )
        graph.add_edge(GraphEdge(source=svc_id, target=cons_id, relation="consumed_by", label="consumed by"))

    # Extract changed manifest / base image hints from diff if no call sites were populated
    patch_diff = str(pr_record.get("patch_diff") or "")
    for m in re.finditer(r"^\+\+\+\s+b/([^\s]+)", patch_diff, re.MULTILINE):
        fpath = m.group(1)
        fid = f"file:{fpath}"
        graph.add_node(GraphNode(id=fid, label=fpath, kind="file", risk="low", metadata={"file_path": fpath}))
        graph.add_edge(GraphEdge(source=root_node_id, target=fid, relation="affects", label="modifies"))

    return graph


def build_fleet_topology_graph(
    prs: list[dict[str, Any]],
    jewels: list[CrownJewelAsset] | None = None,
) -> DependencyGraph:
    """Build an org-wide visual graph connecting Domains/Root-Causes -> Repositories -> Crown Jewels & Conflicts."""
    graph = DependencyGraph(title="Organization Dependency & Crown Jewel Topology")
    jewels_list = jewels or []

    # Add registered Crown Jewels first so they are always visible on the topology canvas
    for j in jewels_list:
        aid = f"asset:{j.asset_key}"
        graph.add_node(
            GraphNode(
                id=aid,
                label=f"{j.name} [{j.tier.value.upper()}]",
                kind="crown_jewel" if j.tier.is_crown_jewel else "service",
                risk="high" if j.is_internet_facing else "low",
                metadata={
                    "tier": j.tier.value,
                    "tier_label": j.tier.label,
                    "attributes": j.attributes,
                    "owner": j.owner or j.team,
                },
            )
        )

    for pr in prs[:30]:
        repo_url = str(pr.get("repo_url") or "unknown")
        matched = match_crown_jewel(repo_url, jewels_list)
        asset_id = f"asset:{matched.asset_key}" if matched else f"asset:{repo_url}"
        repo_short = matched.name if matched else repo_url.rstrip("/").split("/")[-1]
        risk = str(pr.get("risk_level") or "low").lower()
        sev = str(pr.get("severity") or "medium").lower()
        domain = str(pr.get("domain") or "package").lower()
        fix_id = str(pr.get("fix_unit_id") or "FIX")

        graph.add_node(
            GraphNode(
                id=asset_id,
                label=f"{repo_short} [{matched.tier.value.upper()}]" if matched else repo_short,
                kind="crown_jewel" if (matched and matched.tier.is_crown_jewel) else "service",
                risk=risk,
                metadata={"repo_url": repo_url, "owner": matched.owner if matched else ""},
            )
        )
        dom_id = f"domain:{domain}"
        graph.add_node(GraphNode(id=dom_id, label=f"Domain: {domain.upper()}", kind="base_image", risk="medium"))
        pr_node_id = f"fix:{fix_id}"
        graph.add_node(
            GraphNode(
                id=pr_node_id,
                label=f"{fix_id} ({sev.upper()})",
                kind="cve" if sev in {"critical", "high"} else "package",
                risk=sev if sev in {"critical", "high", "medium", "low"} else risk,
                metadata={"pr_url": pr.get("pr_url"), "outcome": pr.get("outcome"), "draft": bool(pr.get("draft"))},
            )
        )
        graph.add_edge(GraphEdge(source=dom_id, target=pr_node_id, relation="affects", label=domain))
        graph.add_edge(
            GraphEdge(
                source=pr_node_id,
                target=asset_id,
                relation="affects",
                label="DRAFT" if pr.get("draft") else "READY",
                breaking=risk in {"critical", "high"},
            )
        )

        # Surface peer conflicts right on the fleet graph
        impact = pr.get("impact") or {}
        if isinstance(impact, str):
            try:
                impact = json.loads(impact)
            except Exception:
                impact = {}
        for idx, conflict in enumerate((impact.get("peer_conflicts") or impact.get("dependency_conflicts") or [])[:2]):
            c_name = (
                conflict.get("sibling_package") or conflict.get("package")
                if isinstance(conflict, dict)
                else str(conflict)[:24]
            )
            cid = f"conflict:{fix_id}:{idx}"
            graph.add_node(GraphNode(id=cid, label=f"Conflict: {c_name}", kind="conflict", risk="critical"))
            graph.add_edge(GraphEdge(source=pr_node_id, target=cid, relation="conflicts_with", label="breaking", breaking=True))

    return graph
