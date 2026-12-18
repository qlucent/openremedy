"""Enterprise Service Catalog & Ownership Graph (OCI labels -> Backstage catalog-info.yaml -> asset-map.yaml)."""

from __future__ import annotations

from fnmatch import fnmatch
from pathlib import Path

import yaml
from pydantic import BaseModel, Field

from openremedy.core.models import Finding


class AssetOwner(BaseModel):
    """Resolved ownership and routing metadata for a repository, container image, or service."""

    asset_id: str
    repo_url: str = ""
    service_name: str = ""
    team: str = ""
    reviewers: list[str] = Field(default_factory=list)
    slack_channel: str | None = None
    jira_project: str | None = None
    sla_days: dict[str, int] = Field(
        default_factory=lambda: {"critical": 7, "high": 14, "medium": 30, "low": 90}
    )
    depends_on: list[str] = Field(default_factory=list)
    provides_apis: list[str] = Field(default_factory=list)
    consumes_apis: list[str] = Field(default_factory=list)
    downstream_consumers: list[str] = Field(default_factory=list)
    source: str = "unknown"


class AssetMapEntry(BaseModel):
    pattern: str
    repo_url: str = ""
    service_name: str = ""
    team: str = ""
    reviewers: list[str] = Field(default_factory=list)
    slack_channel: str | None = None
    jira_project: str | None = None
    sla_days: dict[str, int] = Field(default_factory=dict)
    depends_on: list[str] = Field(default_factory=list)
    downstream_consumers: list[str] = Field(default_factory=list)


class OwnershipResolver:
    """Layered ownership graph mapping container images, repos, and services to teams/reviewers/Jira/Slack."""

    def __init__(
        self,
        backstage_entries: list[AssetOwner] | None = None,
        asset_map_entries: list[AssetMapEntry] | None = None,
    ) -> None:
        self.backstage_entries = backstage_entries or []
        self.asset_map_entries = asset_map_entries or []

    @classmethod
    def from_files(
        cls,
        backstage_paths: list[Path] | None = None,
        asset_map_path: Path | None = None,
    ) -> OwnershipResolver:
        backstage: list[AssetOwner] = []
        for path in backstage_paths or []:
            if path.exists():
                backstage.extend(_parse_backstage_catalog(path))

        asset_entries: list[AssetMapEntry] = []
        if asset_map_path and asset_map_path.exists():
            asset_entries = _parse_asset_map(asset_map_path)

        return cls(backstage_entries=backstage, asset_map_entries=asset_entries)

    def resolve(
        self,
        *,
        image_ref: str = "",
        repo_url: str = "",
        service_name: str = "",
        oci_labels: dict[str, str] | None = None,
    ) -> AssetOwner | None:
        """Resolve asset ownership using layered priority: OCI labels -> Backstage -> asset-map.yaml."""
        labels = oci_labels or {}
        resolved_repo = (
            labels.get("org.opencontainers.image.source")
            or labels.get("org.label-schema.vcs-url")
            or repo_url
            or ""
        )
        resolved_team = labels.get("openremedy.team") or labels.get("org.opencontainers.image.authors") or ""
        resolved_reviewers = _split_reviewers(labels.get("openremedy.reviewers", ""))
        resolved_slack = labels.get("openremedy.slack") or None
        resolved_jira = labels.get("openremedy.jira") or None
        resolved_service = service_name or labels.get("org.opencontainers.image.title") or ""
        sources: list[str] = []
        if any(k in labels for k in ("org.opencontainers.image.source", "openremedy.team", "openremedy.reviewers")):
            sources.append("oci_labels")

        sla_days: dict[str, int] = {"critical": 7, "high": 14, "medium": 30, "low": 90}
        depends_on: list[str] = []
        provides_apis: list[str] = []
        consumes_apis: list[str] = []
        downstream_consumers: list[str] = []

        # Layer 2: Backstage catalog-info.yaml
        bs_match = self._match_backstage(resolved_repo, resolved_service, image_ref)
        if bs_match is not None:
            sources.append("backstage")
            resolved_repo = resolved_repo or bs_match.repo_url
            resolved_service = resolved_service or bs_match.service_name
            resolved_team = resolved_team or bs_match.team
            resolved_reviewers = resolved_reviewers or list(bs_match.reviewers)
            resolved_slack = resolved_slack or bs_match.slack_channel
            resolved_jira = resolved_jira or bs_match.jira_project
            depends_on.extend(bs_match.depends_on)
            provides_apis.extend(bs_match.provides_apis)
            consumes_apis.extend(bs_match.consumes_apis)
            downstream_consumers.extend(bs_match.downstream_consumers)

        # Layer 3: Declarative asset-map.yaml
        am_match = self._match_asset_map(image_ref, resolved_repo, resolved_service)
        if am_match is not None:
            sources.append("asset_map")
            resolved_repo = resolved_repo or am_match.repo_url
            resolved_service = resolved_service or am_match.service_name
            resolved_team = resolved_team or am_match.team
            resolved_reviewers = resolved_reviewers or list(am_match.reviewers)
            resolved_slack = resolved_slack or am_match.slack_channel
            resolved_jira = resolved_jira or am_match.jira_project
            if am_match.sla_days:
                sla_days.update(am_match.sla_days)
            depends_on.extend(am_match.depends_on)
            downstream_consumers.extend(am_match.downstream_consumers)

        if not sources:
            return None

        return AssetOwner(
            asset_id=image_ref or resolved_repo or resolved_service or "unknown",
            repo_url=resolved_repo,
            service_name=resolved_service,
            team=resolved_team,
            reviewers=resolved_reviewers,
            slack_channel=resolved_slack,
            jira_project=resolved_jira,
            sla_days=sla_days,
            depends_on=_dedupe(depends_on),
            provides_apis=_dedupe(provides_apis),
            consumes_apis=_dedupe(consumes_apis),
            downstream_consumers=_dedupe(downstream_consumers),
            source="+".join(sources),
        )

    def resolve_for_finding(self, finding: Finding) -> AssetOwner | None:
        oci_labels = finding.raw_metadata.get("oci_labels")
        labels_dict = oci_labels if isinstance(oci_labels, dict) else {}
        return self.resolve(
            image_ref=finding.image_ref or "",
            repo_url=finding.repo_url,
            service_name=str(finding.raw_metadata.get("service_name") or ""),
            oci_labels={str(k): str(v) for k, v in labels_dict.items()},
        )

    def _match_backstage(self, repo_url: str, service_name: str, image_ref: str) -> AssetOwner | None:
        norm_repo = _normalize_repo(repo_url)
        for entry in self.backstage_entries:
            if norm_repo and _normalize_repo(entry.repo_url) == norm_repo:
                return entry
            if service_name and entry.service_name.lower() == service_name.lower():
                return entry
            if image_ref and entry.service_name and entry.service_name.lower() in image_ref.lower():
                return entry
        return None

    def _match_asset_map(self, image_ref: str, repo_url: str, service_name: str) -> AssetMapEntry | None:
        candidates = [c for c in (image_ref, repo_url, _normalize_repo(repo_url), service_name) if c]
        for entry in self.asset_map_entries:
            for cand in candidates:
                if fnmatch(cand.lower(), entry.pattern.lower()):
                    return entry
        return None


def _normalize_repo(url: str) -> str:
    cleaned = url.strip().lower().removesuffix(".git").rstrip("/")
    for prefix in ("https://github.com/", "http://github.com/", "ssh://git@github.com/"):
        if cleaned.startswith(prefix):
            return cleaned[len(prefix) :]
    return cleaned


def _split_reviewers(raw: str) -> list[str]:
    return [r.strip() for r in raw.split(",") if r.strip()]


def _dedupe(items: list[str]) -> list[str]:
    seen: list[str] = []
    for item in items:
        val = str(item).strip()
        if val and val not in seen:
            seen.append(val)
    return seen


def _clean_ref(ref: str) -> str:
    return ref.strip().removeprefix("component:").removeprefix("api:").removeprefix("resource:").removeprefix("default/")


def _parse_backstage_catalog(path: Path) -> list[AssetOwner]:
    owners: list[AssetOwner] = []
    docs = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
    for doc in docs:
        if not isinstance(doc, dict):
            continue
        meta = doc.get("metadata") or {}
        spec = doc.get("spec") or {}
        annotations = meta.get("annotations") or {}
        service_name = str(meta.get("name") or "")
        slug = str(annotations.get("github.com/project-slug") or annotations.get("gitlab.com/project-slug") or "")
        team = str(spec.get("owner") or "").removeprefix("group:").removeprefix("default/")
        reviewers = [f"@{team}"] if team else []
        depends_on = [_clean_ref(str(x)) for x in (spec.get("dependsOn") or []) if x]
        provides_apis = [_clean_ref(str(x)) for x in (spec.get("providesApis") or []) if x]
        consumes_apis = [_clean_ref(str(x)) for x in (spec.get("consumesApis") or []) if x]
        owners.append(
            AssetOwner(
                asset_id=slug or service_name,
                repo_url=slug,
                service_name=service_name,
                team=team,
                reviewers=reviewers,
                slack_channel=annotations.get("slack/channel"),
                jira_project=annotations.get("jira/project-key"),
                depends_on=_dedupe(depends_on),
                provides_apis=_dedupe(provides_apis),
                consumes_apis=_dedupe(consumes_apis),
                source="backstage",
            )
        )

    # Infer reverse downstream consumers across multi-component catalogs
    for provider in owners:
        if not provider.service_name:
            continue
        pname = provider.service_name.lower()
        p_apis = {a.lower() for a in provider.provides_apis}
        consumers: list[str] = []
        for other in owners:
            if other is provider or not other.service_name:
                continue
            dep_hit = any(d.lower() == pname for d in other.depends_on)
            api_hit = bool(p_apis and any(c.lower() in p_apis for c in other.consumes_apis))
            if dep_hit or api_hit:
                consumers.append(other.service_name)
        provider.downstream_consumers = _dedupe(consumers)

    return owners


def _parse_asset_map(path: Path) -> list[AssetMapEntry]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    raw_items = data.get("assets") if isinstance(data, dict) else []
    entries: list[AssetMapEntry] = []
    for item in raw_items or []:
        if isinstance(item, dict) and item.get("pattern"):
            entries.append(AssetMapEntry(**item))
    return entries
