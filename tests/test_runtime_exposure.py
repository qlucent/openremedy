"""Tests for Runtime Reachability & Production Exposure Enrichment (CycloneDX, eBPF, K8s Ingress)."""

from __future__ import annotations

import json
from pathlib import Path

from openremedy.core.grouper import group_findings
from openremedy.core.models import Domain, Finding, Severity
from openremedy.core.runtime_exposure import (
    RuntimeExposureEnricher,
    infer_k8s_internet_exposure,
    load_runtime_context,
)


def test_cyclonedx_runtime_sbom_and_k8s_loadbalancer_reprioritizes_exposed_loaded_vulns(tmp_path: Path) -> None:
    # K8s manifest exposing `frontend` via LoadBalancer
    k8s_dir = tmp_path / "k8s"
    k8s_dir.mkdir()
    (k8s_dir / "frontend-svc.yaml").write_text(
        "apiVersion: v1\nkind: Service\nmetadata:\n  name: frontend\nspec:\n  type: LoadBalancer\n",
        encoding="utf-8",
    )
    endpoints = infer_k8s_internet_exposure(tmp_path)
    assert endpoints == ["LoadBalancer/frontend"]

    # Runtime CycloneDX SBOM showing ONLY `urllib3` is actually loaded in production
    sbom = tmp_path / "runtime-sbom.cdx.json"
    sbom.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [{"type": "library", "name": "urllib3", "version": "1.26.5"}],
            }
        ),
        encoding="utf-8",
    )

    findings = [
        Finding(
            scanner="trivy", domain=Domain.PACKAGE, severity=Severity.HIGH, cve_id="CVE-2024-0001",
            title="Dormant build-time dep", package_name="sphinx", installed_version="5.0.0", fixed_version="5.3.0",
            manifest_path="services/batch/requirements.txt",
        ),
        Finding(
            scanner="trivy", domain=Domain.PACKAGE, severity=Severity.HIGH, cve_id="CVE-2024-0002",
            title="Runtime-loaded exposed dep", package_name="urllib3", installed_version="1.26.5", fixed_version="1.26.19",
            manifest_path="services/frontend/requirements.txt",
        ),
    ]

    res = RuntimeExposureEnricher().enrich(findings, workspace_dir=tmp_path, runtime_context_path=sbom)
    assert res.runtime_loaded_count == 1
    assert res.runtime_unloaded_count == 1
    assert res.runtime_exposed_count == 1

    # Prioritization boosts exposed + runtime-loaded urllib3 far above unloaded sphinx
    units = group_findings(res.findings, min_severity=Severity.HIGH)
    assert len(units) == 2
    assert units[0].findings[0].package_name == "urllib3"
    assert units[0].priority_score > units[1].priority_score

    # With skip_unreachable=True, confirmed unloaded build-time dependency `sphinx` is skipped!
    reachable_only = group_findings(res.findings, min_severity=Severity.HIGH, skip_unreachable=True)
    assert len(reachable_only) == 1
    assert reachable_only[0].findings[0].package_name == "urllib3"


def test_tetragon_ebpf_runtime_snapshot_parsing(tmp_path: Path) -> None:
    snap = tmp_path / "tetragon.json"
    snap.write_text(
        json.dumps(
            {
                "environment": "prod-us-east",
                "internet_exposed": True,
                "events": [
                    {
                        "process_exec": {
                            "process": {
                                "binary": "/usr/bin/python3",
                                "loaded_packages": ["flask", "werkzeug"],
                            }
                        }
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    ctx = load_runtime_context(snap)
    assert ctx.internet_exposed is True
    assert ctx.loaded_binaries == ["/usr/bin/python3"]
    assert set(ctx.loaded_packages) == {"flask", "werkzeug"}
