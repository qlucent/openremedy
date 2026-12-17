"""Tests for structural Terraform HCL and Kubernetes YAML IaC hardening."""

from pathlib import Path

import yaml

from openremedy.core.models import Domain, Finding, FixStrategy, FixUnit, Severity
from openremedy.plugins.fixers.iac import IaCHardeningFixer


def test_terraform_structural_injection_across_multiple_resources(tmp_path: Path) -> None:
    tf_file = tmp_path / "infra.tf"
    tf_file.write_text(
        'resource "aws_s3_bucket" "data" {\n'
        '  bucket = "demo-data"\n'
        '}\n\n'
        'resource "aws_instance" "web" {\n'
        '  ami           = "ami-123456"\n'
        '  instance_type = "t3.micro"\n'
        '  user_data = <<EOF\n'
        '#!/bin/bash\n'
        'echo "hello {braces}"\n'
        'EOF\n'
        '}\n\n'
        'resource "aws_rds_cluster" "db" {\n'
        '  cluster_identifier      = "app1"\n'
        '  backup_retention_period = 0\n'
        '}\n\n'
        'resource "aws_kms_key" "logs" {\n'
        '  description = "logs key"\n'
        '}\n',
        encoding="utf-8",
    )

    rules = [
        "CKV_AWS_19",
        "CKV_AWS_21",
        "CKV_AWS_79",
        "CKV_AWS_135",
        "CKV_AWS_126",
        "CKV_AWS_8",
        "CKV_AWS_96",
        "CKV_AWS_133",
        "CKV_AWS_139",
        "CKV_AWS_7",
    ]
    unit = FixUnit(
        id="FU-TF-STRUCT",
        repo_url="example/infra",
        domain=Domain.IAC,
        findings=[
            Finding(
                scanner="checkov",
                domain=Domain.IAC,
                severity=Severity.HIGH,
                rule_id=r,
                title=f"Check {r}",
                manifest_path="infra.tf",
            )
            for r in rules
        ],
        recommended_strategy=FixStrategy.IAC_FIX,
        target_files=["infra.tf"],
    )

    proposal = IaCHardeningFixer().propose_fix(unit, tmp_path)
    assert proposal is not None
    out = proposal.edits[0].new_content

    assert "server_side_encryption_configuration" in out
    assert "versioning {" in out
    assert 'http_tokens = "required"' in out
    assert "ebs_optimized = true" in out
    assert "monitoring = true" in out
    assert "root_block_device" in out
    assert "backup_retention_period = 7" in out
    assert "storage_encrypted = true" in out
    assert "deletion_protection = true" in out
    assert "enable_key_rotation = true" in out


def test_kubernetes_structural_yaml_hardening_preserves_multi_doc(tmp_path: Path) -> None:
    k8s_file = tmp_path / "deploy.yaml"
    k8s_file.write_text(
        "apiVersion: apps/v1\n"
        "kind: Deployment\n"
        "metadata:\n"
        "  name: web\n"
        "spec:\n"
        "  template:\n"
        "    spec:\n"
        "      hostPID: true\n"
        "      containers:\n"
        "      - name: app\n"
        "        image: nginx:1.25\n"
        "        ports:\n"
        "        - containerPort: 8080\n"
        "        securityContext:\n"
        "          privileged: true\n"
        "          capabilities:\n"
        "            add: [AUDIT_CONTROL]\n"
        "---\n"
        "apiVersion: v1\n"
        "kind: Service\n"
        "metadata:\n"
        "  name: web-svc\n"
        "spec:\n"
        "  ports:\n"
        "  - port: 80\n",
        encoding="utf-8",
    )

    rules = [
        "CKV_K8S_8",
        "CKV_K8S_9",
        "CKV_K8S_10",
        "CKV_K8S_11",
        "CKV_K8S_15",
        "CKV_K8S_16",
        "CKV_K8S_17",
        "CKV_K8S_20",
        "CKV_K8S_22",
        "CKV_K8S_23",
        "CKV_K8S_25",
        "CKV_K8S_31",
        "CKV_K8S_38",
        "CKV_K8S_40",
    ]
    unit = FixUnit(
        id="FU-K8S-STRUCT",
        repo_url="example/k8s",
        domain=Domain.IAC,
        findings=[
            Finding(
                scanner="checkov",
                domain=Domain.IAC,
                severity=Severity.HIGH,
                rule_id=r,
                title=f"Check {r}",
                manifest_path="deploy.yaml",
            )
            for r in rules
        ],
        recommended_strategy=FixStrategy.IAC_FIX,
        target_files=["deploy.yaml"],
    )

    proposal = IaCHardeningFixer().propose_fix(unit, tmp_path)
    assert proposal is not None
    docs = list(yaml.safe_load_all(proposal.edits[0].new_content))
    assert len(docs) == 2
    assert docs[1]["kind"] == "Service"

    pod_spec = docs[0]["spec"]["template"]["spec"]
    assert pod_spec["hostPID"] is False
    assert pod_spec["automountServiceAccountToken"] is False
    assert pod_spec["securityContext"]["seccompProfile"]["type"] == "RuntimeDefault"

    c = pod_spec["containers"][0]
    sc = c["securityContext"]
    assert sc["privileged"] is False
    assert sc["allowPrivilegeEscalation"] is False
    assert sc["readOnlyRootFilesystem"] is True
    assert sc["runAsNonRoot"] is True
    assert sc["runAsUser"] == 10001
    assert sc["capabilities"]["drop"] == ["ALL"]
    assert "add" not in sc["capabilities"]
    assert c["resources"]["requests"]["cpu"] == "100m"
    assert c["resources"]["limits"]["memory"] == "256Mi"
    assert c["imagePullPolicy"] == "Always"
    assert c["livenessProbe"]["tcpSocket"]["port"] == 8080
    assert c["readinessProbe"]["tcpSocket"]["port"] == 8080
