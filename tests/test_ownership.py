"""Tests for Enterprise Service Catalog & Ownership Graph (OCI -> Backstage -> asset-map.yaml)."""

from pathlib import Path

from openremedy.core.models import Domain, Finding, Severity
from openremedy.core.ownership import OwnershipResolver


def test_layered_ownership_resolution_oci_backstage_and_asset_map(tmp_path: Path) -> None:
    backstage = tmp_path / "catalog-info.yaml"
    backstage.write_text(
        "apiVersion: backstage.io/v1alpha1\n"
        "kind: Component\n"
        "metadata:\n"
        "  name: payments-api\n"
        "  annotations:\n"
        "    github.com/project-slug: acme/payments-api\n"
        "    jira/project-key: PAY\n"
        "    slack/channel: '#payments-sec'\n"
        "spec:\n"
        "  type: service\n"
        "  owner: group:payments-team\n",
        encoding="utf-8",
    )

    asset_map = tmp_path / "asset-map.yaml"
    asset_map.write_text(
        "assets:\n"
        "  - pattern: 'gcr.io/acme/billing-*'\n"
        "    repo_url: 'acme/billing-svc'\n"
        "    service_name: 'billing-svc'\n"
        "    team: 'billing-eng'\n"
        "    reviewers: ['@acme/billing-eng']\n"
        "    jira_project: 'BILL'\n"
        "    slack_channel: '#billing-alerts'\n"
        "    sla_days:\n"
        "      critical: 3\n",
        encoding="utf-8",
    )

    resolver = OwnershipResolver.from_files(backstage_paths=[backstage], asset_map_path=asset_map)

    # 1. Container finding with OCI label resolves repo_url, then enriches Jira/Slack from Backstage!
    finding = Finding(
        scanner="trivy",
        domain=Domain.CONTAINER,
        severity=Severity.CRITICAL,
        cve_id="CVE-2024-0001",
        title="openssl vuln",
        image_ref="gcr.io/acme/payments-api:sha256-abc",
        raw_metadata={
            "oci_labels": {
                "org.opencontainers.image.source": "https://github.com/acme/payments-api",
            }
        },
    )
    owner = resolver.resolve_for_finding(finding)
    assert owner is not None
    assert owner.team == "payments-team"
    assert owner.jira_project == "PAY"
    assert owner.slack_channel == "#payments-sec"
    assert "oci_labels" in owner.source
    assert "backstage" in owner.source

    # 2. Container image without OCI labels falls back to declarative asset-map.yaml glob
    billing_owner = resolver.resolve(image_ref="gcr.io/acme/billing-worker:v2.1")
    assert billing_owner is not None
    assert billing_owner.repo_url == "acme/billing-svc"
    assert billing_owner.jira_project == "BILL"
    assert billing_owner.sla_days["critical"] == 3
    assert billing_owner.reviewers == ["@acme/billing-eng"]

    # 3. Unknown asset returns None cleanly
    assert resolver.resolve(image_ref="docker.io/library/unknown:latest") is None
