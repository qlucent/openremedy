"""Runtime reachability & production exposure enrichment (eBPF/runtime SBOM + K8s Ingress/LoadBalancer)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from openremedy.core.models import Finding


class RuntimeContext(BaseModel):
    """Normalized production runtime telemetry (CycloneDX runtime SBOM, eBPF/Tetragon, or custom JSON/YAML)."""

    environment: str = "production"
    internet_exposed: bool = False
    exposed_services: list[str] = Field(default_factory=list)
    loaded_packages: list[str] = Field(default_factory=list)
    unloaded_packages: list[str] = Field(default_factory=list)
    loaded_binaries: list[str] = Field(default_factory=list)
    strict_loaded_sbom: bool = False


class ExposureEnrichmentResult(BaseModel):
    findings: list[Finding] = Field(default_factory=list)
    runtime_exposed_count: int = 0
    runtime_loaded_count: int = 0
    runtime_unloaded_count: int = 0
    k8s_exposed_endpoints: list[str] = Field(default_factory=list)


def load_runtime_context(path: Path) -> RuntimeContext:
    """Load runtime telemetry from OpenRemedy JSON/YAML, CycloneDX runtime SBOM, or eBPF/Tetragon snapshots."""
    text = path.read_text(encoding="utf-8")
    raw = json.loads(text) if path.suffix.lower() == ".json" else (yaml.safe_load(text) or {})
    if not isinstance(raw, dict):
        return RuntimeContext()

    # Format 1: CycloneDX Runtime SBOM
    if str(raw.get("bomFormat", "")).lower() == "cyclonedx":
        pkgs = sorted(
            {
                str(comp.get("name", "")).strip()
                for comp in (raw.get("components") or [])
                if isinstance(comp, dict) and comp.get("name")
            }
        )
        return RuntimeContext(
            environment="production",
            loaded_packages=pkgs,
            strict_loaded_sbom=True,
        )

    # Format 2: Tetragon / Falco / eBPF process_exec events wrapper
    if "process_exec" in raw or "events" in raw:
        events = raw.get("events") if isinstance(raw.get("events"), list) else [raw]
        bins: set[str] = set()
        pkgs_ev: set[str] = set()
        for ev in events:
            if not isinstance(ev, dict):
                continue
            pexec = ev.get("process_exec") if isinstance(ev.get("process_exec"), dict) else ev
            proc = pexec.get("process") if isinstance(pexec.get("process"), dict) else pexec
            binary = str(proc.get("binary") or "").strip()
            if binary:
                bins.add(binary)
            for pkg in proc.get("loaded_packages") or []:
                pkgs_ev.add(str(pkg))
        return RuntimeContext(
            environment=str(raw.get("environment") or "production"),
            internet_exposed=bool(raw.get("internet_exposed", False)),
            exposed_services=[str(s) for s in (raw.get("exposed_services") or [])],
            loaded_packages=sorted(pkgs_ev),
            loaded_binaries=sorted(bins),
        )

    # Format 3: Declarative OpenRemedy RuntimeContext JSON/YAML
    return RuntimeContext.model_validate(raw)


def infer_k8s_internet_exposure(workspace_dir: Path | None) -> list[str]:
    """Scan Kubernetes manifests in workspace for Ingress or LoadBalancer/NodePort Services."""
    if workspace_dir is None or not workspace_dir.exists():
        return []
    endpoints: list[str] = []
    for yml_path in sorted(workspace_dir.rglob("*.y*ml")):
        if any(part in {".git", "node_modules", ".venv", "venv"} for part in yml_path.parts):
            continue
        if yml_path.stat().st_size > 512_000:
            continue
        try:
            docs = list(yaml.safe_load_all(yml_path.read_text(encoding="utf-8", errors="ignore")))
        except yaml.YAMLError:
            continue
        for doc in docs:
            if not isinstance(doc, dict):
                continue
            kind = str(doc.get("kind") or "")
            name = str((doc.get("metadata") or {}).get("name") or yml_path.stem)
            if kind == "Ingress":
                endpoints.append(f"Ingress/{name}")
            elif kind == "Service":
                svc_type = str((doc.get("spec") or {}).get("type") or "")
                if svc_type in {"LoadBalancer", "NodePort"}:
                    endpoints.append(f"{svc_type}/{name}")
    return sorted(set(endpoints))


class RuntimeExposureEnricher:
    """Enriches findings with production runtime reachability and internet exposure signals."""

    def enrich(
        self,
        findings: list[Finding],
        *,
        workspace_dir: Path | None = None,
        runtime_context: RuntimeContext | None = None,
        runtime_context_path: Path | None = None,
    ) -> ExposureEnrichmentResult:
        ctx = runtime_context
        if ctx is None and runtime_context_path is not None and runtime_context_path.exists():
            ctx = load_runtime_context(runtime_context_path)
        ctx = ctx or RuntimeContext()

        k8s_endpoints = infer_k8s_internet_exposure(workspace_dir)
        exposed_svc_tokens = {s.strip().lower() for s in ctx.exposed_services if s.strip()}
        for ep in k8s_endpoints:
            exposed_svc_tokens.add(ep.split("/", 1)[-1].lower())

        loaded_pkgs = {p.strip().lower() for p in ctx.loaded_packages if p.strip()}
        unloaded_pkgs = {p.strip().lower() for p in ctx.unloaded_packages if p.strip()}

        enriched: list[Finding] = []
        exposed_cnt = loaded_cnt = unloaded_cnt = 0

        for f in findings:
            signals: list[str] = list(f.raw_metadata.get("runtime_signals") or [])
            is_exposed = bool(f.runtime_exposed or ctx.internet_exposed)
            reachable = f.reachable

            if ctx.internet_exposed:
                signals.append(f"runtime_env_exposed:{ctx.environment}")

            # Match service path / repo against K8s Ingress/LoadBalancer or declared exposed services
            path_blob = " ".join(
                filter(
                    None,
                    [
                        f.manifest_path,
                        f.location.file_path if f.location else None,
                        f.image_ref,
                    ],
                )
            ).lower()
            for ep in k8s_endpoints:
                ep_name = ep.split("/", 1)[-1].lower()
                if not path_blob or ep_name in path_blob or len(k8s_endpoints) > 0 and ctx.internet_exposed:
                    is_exposed = True
                    signals.append(f"k8s_exposed:{ep}")
                    break
            if not is_exposed and exposed_svc_tokens:
                for tok in exposed_svc_tokens:
                    if tok and tok in path_blob:
                        is_exposed = True
                        signals.append(f"service_exposed:{tok}")
                        break

            # Package runtime-loaded reachability check
            pkg_low = (f.package_name or "").strip().lower()
            if pkg_low:
                if pkg_low in loaded_pkgs:
                    reachable = True
                    loaded_cnt += 1
                    signals.append(f"runtime_loaded:{pkg_low}")
                elif pkg_low in unloaded_pkgs or (ctx.strict_loaded_sbom and loaded_pkgs and pkg_low not in loaded_pkgs):
                    reachable = False
                    unloaded_cnt += 1
                    signals.append(f"runtime_unloaded:{pkg_low}")

            if is_exposed:
                exposed_cnt += 1

            meta: dict[str, Any] = dict(f.raw_metadata)
            if signals:
                meta["runtime_signals"] = sorted(set(signals))
            enriched.append(
                f.model_copy(
                    update={
                        "runtime_exposed": is_exposed,
                        "reachable": reachable,
                        "raw_metadata": meta,
                    }
                )
            )

        return ExposureEnrichmentResult(
            findings=enriched,
            runtime_exposed_count=exposed_cnt,
            runtime_loaded_count=loaded_cnt,
            runtime_unloaded_count=unloaded_cnt,
            k8s_exposed_endpoints=k8s_endpoints,
        )
