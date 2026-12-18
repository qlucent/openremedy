"""Tests for cross-scanner file deduplication, atomic co-upgrade grouping, and anchor-free K8s YAML."""

from pathlib import Path

from openremedy.core.grouper import group_findings
from openremedy.core.impact import ImpactAnalyzer
from openremedy.core.models import (
    CodeLocation,
    Domain,
    Finding,
    FixStrategy,
    ImpactRisk,
    Severity,
)
from openremedy.plugins.fixers.deterministic import DeterministicBumpFixer
from openremedy.plugins.fixers.dockerfile import DockerfileFixer
from openremedy.plugins.fixers.iac import IaCHardeningFixer


def test_cross_scanner_deduplicates_dockerfile_and_k8s_into_one_pr_each(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text(
        "FROM python:3.12-slim\nADD requirements.txt /app/\nRUN apt-get update && apt-get install -y curl\nCMD ['python']\n",
        encoding="utf-8",
    )
    (tmp_path / "k8s").mkdir()
    (tmp_path / "k8s" / "deploy.yaml").write_text(
        """# Keep this inline comment intact when ruamel.yaml is available
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      containers:
        - name: web
          image: python:3.12-slim
          ports:
            - containerPort: 8080
""",
        encoding="utf-8",
    )

    findings = [
        # 3 different scanners all flagging Dockerfile!
        Finding(scanner="trivy", domain=Domain.CONTAINER, severity=Severity.HIGH, rule_id="DS-0029", title="no-install-recommends", manifest_path="Dockerfile"),
        Finding(scanner="checkov", domain=Domain.IAC, severity=Severity.HIGH, rule_id="CKV_DOCKER_2", title="healthcheck", manifest_path="Dockerfile"),
        Finding(scanner="semgrep", domain=Domain.CODE, severity=Severity.HIGH, rule_id="dockerfile.security.missing-user.missing-user", title="missing user", location=CodeLocation(file_path="Dockerfile", start_line=4)),
        # 2 different scanners flagging k8s/deploy.yaml!
        Finding(scanner="checkov", domain=Domain.IAC, severity=Severity.HIGH, rule_id="CKV_K8S_8", title="liveness", manifest_path="k8s/deploy.yaml"),
        Finding(scanner="checkov", domain=Domain.IAC, severity=Severity.HIGH, rule_id="CKV_K8S_9", title="readiness", manifest_path="k8s/deploy.yaml"),
        Finding(scanner="semgrep", domain=Domain.CODE, severity=Severity.MEDIUM, rule_id="yaml.kubernetes.security.allow-privilege-escalation.allow-privilege-escalation", title="priv esc", location=CodeLocation(file_path="k8s/deploy.yaml", start_line=10)),
    ]

    units = group_findings(findings, min_severity=Severity.MEDIUM)
    # Exactly 2 FixUnits total: 1 for Dockerfile, 1 for k8s/deploy.yaml!
    assert len(units) == 2

    docker_unit = next(u for u in units if "Dockerfile" in u.target_files)
    k8s_unit = next(u for u in units if "k8s/deploy.yaml" in u.target_files)
    assert docker_unit.recommended_strategy == FixStrategy.DOCKERFILE_FIX
    assert len(docker_unit.findings) == 3
    assert k8s_unit.recommended_strategy == FixStrategy.IAC_FIX
    assert len(k8s_unit.findings) == 3

    # DockerfileFixer resolves all 3 scanners in 1 unified edit
    d_patch = DockerfileFixer().propose_fix(docker_unit, tmp_path)
    assert d_patch is not None
    d_new = d_patch.edits[0].new_content
    assert "--no-install-recommends" in d_new
    assert "HEALTHCHECK" in d_new
    assert "USER appuser" in d_new

    # IaCHardeningFixer resolves Checkov + Semgrep in 1 edit with ZERO YAML anchors (&id001 / *id001)!
    k_patch = IaCHardeningFixer().propose_fix(k8s_unit, tmp_path)
    assert k_patch is not None
    k_new = k_patch.edits[0].new_content
    assert "allowPrivilegeEscalation: false" in k_new
    assert "livenessProbe:" in k_new
    assert "readinessProbe:" in k_new
    assert "&id001" not in k_new
    assert "*id001" not in k_new


def test_atomic_co_upgrade_merges_urllib3_and_requests_and_clears_peer_conflict(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("urllib3==1.26.5\nrequests==2.28.0\n", encoding="utf-8")

    findings = [
        Finding(
            scanner="trivy",
            domain=Domain.PACKAGE,
            severity=Severity.HIGH,
            cve_id="CVE-2023-43804",
            title="urllib3 vuln",
            package_name="urllib3",
            installed_version="1.26.5",
            fixed_version="2.8.0",
            manifest_path="requirements.txt",
        ),
        Finding(
            scanner="trivy",
            domain=Domain.PACKAGE,
            severity=Severity.MEDIUM,
            cve_id="CVE-2024-35195",
            title="requests vuln",
            package_name="requests",
            installed_version="2.28.0",
            fixed_version="2.33.0",
            manifest_path="requirements.txt",
        ),
    ]

    units = group_findings(findings, min_severity=Severity.MEDIUM)
    assert len(units) == 1
    unit = units[0]
    assert "Co-upgrade" in unit.summary
    assert "requests to 2.33.0" in unit.summary
    assert "urllib3 to 2.8.0" in unit.summary

    patch = DeterministicBumpFixer().propose_fix(unit, tmp_path)
    assert patch is not None
    assert "urllib3==2.8.0" in patch.edits[0].new_content
    assert "requests==2.33.0" in patch.edits[0].new_content

    # ImpactAnalyzer recognizes requests was co-upgraded -> peer conflict resolved!
    impact = ImpactAnalyzer().analyze(tmp_path, unit, patch)
    assert impact.peer_conflicts == []
    assert impact.risk_level == ImpactRisk.HIGH  # major bump still HIGH (auto-draft), not CRITICAL conflict!
    assert any("Co-upgraded sibling `requests`" in v for v in impact.verified_checks)


def test_checkov_scanner_parses_concatenated_multi_document_json(tmp_path: Path) -> None:
    from openremedy.plugins.scanners.checkov import CheckovScanner

    report = tmp_path / "checkov.json"
    doc1 = '{"check_type": "kubernetes", "results": {"failed_checks": [{"check_id": "CKV_K8S_22", "file_path": "/release/k8s.yaml", "check_name": "readonly fs"}]}}'
    doc2 = '[{"check_type": "terraform", "results": {"failed_checks": [{"check_id": "CKV_AWS_20", "file_path": "/terraform/main.tf", "check_name": "s3 acl"}]}}]'
    report.write_text(doc1 + "\n" + doc2 + "\n", encoding="utf-8")

    findings = CheckovScanner().ingest(report, repo_url="acme/polyglot")
    assert len(findings) == 2
    assert {f.rule_id for f in findings} == {"CKV_K8S_22", "CKV_AWS_20"}


def test_norm_path_preserves_dot_directories_and_k8s_preserves_license_header_and_long_image(
    tmp_path: Path,
) -> None:
    from openremedy.core.grouper import _norm_path

    assert _norm_path(".github/terraform/main.tf") == ".github/terraform/main.tf"
    assert _norm_path("./.github/workflows/ci.yml") == ".github/workflows/ci.yml"

    long_img = "us-central1-docker.pkg.dev/online-boutique-ci/microservices-demo/adservice:v0.10.7"
    k8s_file = tmp_path / "release.yaml"
    k8s_file.write_text(
        "# Copyright 2025 Example Corp\n"
        "# Licensed under Apache 2.0\n"
        "---\n"
        "apiVersion: apps/v1\n"
        "kind: Deployment\n"
        "metadata:\n"
        "  name: adservice\n"
        "spec:\n"
        "  template:\n"
        "    spec:\n"
        "      containers:\n"
        "        - name: server\n"
        f"          image: {long_img}\n",
        encoding="utf-8",
    )
    finding = Finding(
        scanner="checkov",
        domain=Domain.IAC,
        severity=Severity.HIGH,
        rule_id="CKV_K8S_38",
        title="automount token",
        location=CodeLocation(file_path="release.yaml", start_line=1),
    )
    unit = group_findings([finding], min_severity=Severity.LOW)[0]
    patch = IaCHardeningFixer().propose_fix(unit, tmp_path)
    assert patch is not None
    rendered = patch.edits[0].new_content
    assert rendered.startswith("# Copyright 2025 Example Corp\n# Licensed under Apache 2.0\n---\n")
    assert f"image: {long_img}" in rendered
