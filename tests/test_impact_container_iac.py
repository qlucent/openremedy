"""Unit tests for Container, IaC (Kubernetes & Terraform), and Backstage Service Graph Impact Analysis."""

from pathlib import Path

from openremedy.core.impact import ImpactAnalyzer
from openremedy.core.models import (
    Domain,
    FileEdit,
    Finding,
    FixStrategy,
    FixUnit,
    ImpactRisk,
    PatchProposal,
    Severity,
)
from openremedy.core.ownership import OwnershipResolver


def test_dockerfile_impact_detects_non_root_user_runtime_warning_and_compose_refs(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text("FROM python:3.12-slim\nCMD ['python']\n", encoding="utf-8")
    (tmp_path / "docker-compose.yml").write_text("services:\n  web:\n    build: .\n    dockerfile: Dockerfile\n", encoding="utf-8")

    unit = FixUnit(
        id="FIX-DOCKER",
        repo_url="acme/demo",
        domain=Domain.CONTAINER,
        findings=[Finding(scanner="trivy", domain=Domain.CONTAINER, severity=Severity.HIGH, rule_id="DS-0002", title="root user")],
        recommended_strategy=FixStrategy.DOCKERFILE_FIX,
        target_files=["Dockerfile"],
    )
    patch = PatchProposal(
        fix_unit_id="FIX-DOCKER",
        fixer_name="dockerfile_fix",
        summary="Add non-root user and healthcheck",
        diff="--- a/Dockerfile\n+++ b/Dockerfile\n+HEALTHCHECK CMD exit 0\n+USER appuser\n",
        edits=[FileEdit(file_path="Dockerfile", original_content="", new_content="")],
    )
    report = ImpactAnalyzer().analyze(tmp_path, unit, patch)
    assert report.risk_level == ImpactRisk.HIGH
    assert any("non-root" in w.lower() for w in report.runtime_warnings)
    assert any("healthcheck" in w.lower() for w in report.runtime_warnings)
    assert "docker-compose.yml" in report.related_infra_refs


def test_k8s_iac_impact_flags_readonly_fs_capabilities_and_linked_service(tmp_path: Path) -> None:
    (tmp_path / "k8s").mkdir()
    (tmp_path / "k8s" / "deployment.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  labels:\n    app: demo-web\n",
        encoding="utf-8",
    )
    (tmp_path / "k8s" / "service.yaml").write_text(
        "apiVersion: v1\nkind: Service\nmetadata:\n  name: web-svc\nspec:\n  selector:\n    app: demo-web\n",
        encoding="utf-8",
    )

    unit = FixUnit(
        id="FIX-K8S",
        repo_url="acme/demo",
        domain=Domain.IAC,
        findings=[Finding(scanner="checkov", domain=Domain.IAC, severity=Severity.HIGH, rule_id="CKV_K8S_22", title="readonly fs")],
        recommended_strategy=FixStrategy.IAC_FIX,
        target_files=["k8s/deployment.yaml"],
    )
    patch = PatchProposal(
        fix_unit_id="FIX-K8S",
        fixer_name="iac_fix",
        summary="Harden k8s",
        diff=(
            "--- a/k8s/deployment.yaml\n+++ b/k8s/deployment.yaml\n"
            "+          readOnlyRootFilesystem: true\n"
            "+          capabilities:\n"
            "+            drop:\n"
            "+            - ALL\n"
            "+          livenessProbe:\n"
            "+            tcpSocket:\n"
            "+              port: 8080\n"
        ),
        edits=[FileEdit(file_path="k8s/deployment.yaml", original_content="", new_content="")],
    )
    report = ImpactAnalyzer().analyze(tmp_path, unit, patch)
    assert report.risk_level == ImpactRisk.HIGH
    assert any("readonlyrootfilesystem" in w.lower() for w in report.runtime_warnings)
    assert any("capabilities" in w.lower() for w in report.runtime_warnings)
    assert any("k8s/service.yaml" in r for r in report.related_infra_refs)


def test_terraform_impact_flags_acl_private_critical_and_backstage_consumers(tmp_path: Path) -> None:
    (tmp_path / "infra").mkdir()
    (tmp_path / "infra" / "main.tf").write_text(
        'resource "aws_s3_bucket" "demo_assets" {\n  acl = "public-read"\n}\n',
        encoding="utf-8",
    )
    (tmp_path / "infra" / "cdn.tf").write_text(
        'output "bucket_id" {\n  value = aws_s3_bucket.demo_assets.id\n}\n',
        encoding="utf-8",
    )
    catalog = tmp_path / "catalog-info.yaml"
    catalog.write_text(
        """apiVersion: backstage.io/v1alpha1
kind: Component
metadata:
  name: demo-service
  annotations:
    github.com/project-slug: acme/demo
spec:
  owner: group:platform-sec
  providesApis:
    - demo-api
---
apiVersion: backstage.io/v1alpha1
kind: Component
metadata:
  name: checkout-worker
spec:
  owner: group:checkout
  dependsOn:
    - component:default/demo-service
""",
        encoding="utf-8",
    )
    resolver = OwnershipResolver.from_files(backstage_paths=[catalog])
    owner = resolver.resolve(repo_url="acme/demo")
    assert owner is not None
    assert "checkout-worker" in owner.downstream_consumers

    unit = FixUnit(
        id="FIX-TF",
        repo_url="acme/demo",
        domain=Domain.IAC,
        findings=[Finding(scanner="checkov", domain=Domain.IAC, severity=Severity.HIGH, rule_id="CKV_AWS_20", title="S3 ACL")],
        recommended_strategy=FixStrategy.IAC_FIX,
        target_files=["infra/main.tf"],
    )
    patch = PatchProposal(
        fix_unit_id="FIX-TF",
        fixer_name="iac_fix",
        summary="Restrict S3 ACL",
        diff='--- a/infra/main.tf\n+++ b/infra/main.tf\n-  acl = "public-read"\n+  acl = "private"\n',
        edits=[FileEdit(file_path="infra/main.tf", original_content="", new_content="")],
    )
    report = ImpactAnalyzer().analyze(tmp_path, unit, patch, owner=owner)
    assert report.risk_level == ImpactRisk.CRITICAL
    assert any("403" in w for w in report.runtime_warnings)
    assert any("infra/cdn.tf" in r for r in report.related_infra_refs)
    assert any("checkout-worker" in s for s in report.downstream_services)
