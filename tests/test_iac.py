"""Tests for Checkov JSON scanner and deterministic Terraform/Kubernetes IaC hardening fixer."""

from pathlib import Path

from openremedy.core.grouper import group_findings
from openremedy.core.models import Domain, FixStrategy
from openremedy.plugins.fixers.iac import IaCHardeningFixer
from openremedy.plugins.scanners.checkov import CheckovScanner

BENCHMARKS = Path(__file__).resolve().parents[1] / "benchmarks"


def test_checkov_ingests_and_hardens_terraform_s3_and_ebs() -> None:
    bench = BENCHMARKS / "terraform-iac-s3"
    findings = CheckovScanner().ingest(bench / "checkov.json", repo_url="example/infra")
    assert len(findings) == 3
    assert all(f.domain == Domain.IAC for f in findings)

    units = group_findings(findings)
    assert len(units) == 1  # All 3 misconfigs in main.tf collapse into 1 PR!
    assert units[0].recommended_strategy == FixStrategy.IAC_FIX

    patch = IaCHardeningFixer().propose_fix(units[0], bench)
    assert patch is not None
    updated = patch.edits[0].new_content
    assert 'acl    = "private"' in updated
    assert "block_public_acls       = true" in updated
    assert "encrypted         = true" in updated


def test_checkov_ingests_and_hardens_kubernetes_deployment() -> None:
    bench = BENCHMARKS / "k8s-iac-pod"
    findings = CheckovScanner().ingest(bench / "checkov.json", repo_url="example/k8s")
    assert len(findings) == 4

    units = group_findings(findings)
    assert len(units) == 1  # All 4 pod securityContext fixes collapse into 1 PR!
    patch = IaCHardeningFixer().propose_fix(units[0], bench)
    assert patch is not None
    updated = patch.edits[0].new_content
    assert "privileged: false" in updated
    assert "allowPrivilegeEscalation: false" in updated
    assert "runAsNonRoot: true" in updated
    assert "readOnlyRootFilesystem: true" in updated
