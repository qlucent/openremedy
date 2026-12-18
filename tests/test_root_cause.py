"""Tests for Root-Cause Routing & Base-Image / Terraform Module / Maven Parent POM deduplication."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from openremedy.cli.main import app as cli_app
from openremedy.core.grouper import group_findings
from openremedy.core.models import CodeLocation, Domain, Finding, Severity
from openremedy.core.root_cause import (
    analyze_root_causes,
    detect_shared_image_findings,
    load_upstream_map,
    render_root_cause_markdown,
)


def test_root_cause_collapses_shared_docker_base_images_and_maps_upstream_repo(tmp_path: Path) -> None:
    for svc in ("svc-a", "svc-b", "svc-c"):
        d = tmp_path / "services" / svc
        d.mkdir(parents=True)
        (d / "Dockerfile").write_text(
            "FROM gcr.io/corp-platform/python-base:3.12-slim\nCOPY . /app\nCMD ['python']\n",
            encoding="utf-8",
        )
    # One service with a different base image should remain separate
    other = tmp_path / "services" / "svc-go"
    other.mkdir(parents=True)
    (other / "Dockerfile").write_text("FROM golang:1.23-alpine\nCMD ['/app']\n", encoding="utf-8")

    findings = [
        Finding(
            scanner="trivy",
            domain=Domain.CONTAINER,
            severity=Severity.HIGH,
            rule_id="DS-0002",
            title="Root user",
            location=CodeLocation(file_path=f"services/{svc}/Dockerfile", start_line=1),
        )
        for svc in ("svc-a", "svc-b", "svc-c", "svc-go")
    ]
    units = group_findings(findings, min_severity=Severity.LOW)
    assert len(units) == 4

    up_file = tmp_path / "upstreams.yaml"
    up_file.write_text(
        'upstreams:\n  "gcr.io/corp-platform/python-base": "https://github.com/org/base-images"\n',
        encoding="utf-8",
    )
    kept, rc = analyze_root_causes(units, tmp_path, upstream_map=load_upstream_map(up_file))
    assert rc.original_fix_units == 4
    assert rc.deduplicated_fix_units == 2
    assert rc.suppressed_downstream_units == 2
    assert len(rc.clusters) == 1
    assert rc.clusters[0].root_type == "base_image"
    assert rc.clusters[0].upstream_repo == "https://github.com/org/base-images"
    assert len(kept) == 2

    md = render_root_cause_markdown(rc)
    assert "base_image" in md
    assert "https://github.com/org/base-images" in md


def test_root_cause_collapses_shared_terraform_module_and_maven_parent(tmp_path: Path) -> None:
    for env in ("dev", "staging", "prod"):
        d = tmp_path / "infra" / env
        d.mkdir(parents=True)
        (d / "main.tf").write_text(
            'module "s3" {\n  source = "git::https://github.com/org/tf-modules.git//s3?ref=v1.2.0"\n}\n',
            encoding="utf-8",
        )
    for mod in ("mod-a", "mod-b"):
        d = tmp_path / mod
        d.mkdir(parents=True)
        (d / "pom.xml").write_text(
            "<project><parent><groupId>com.corp</groupId><artifactId>corp-parent</artifactId><version>2.0.0</version></parent></project>",
            encoding="utf-8",
        )

    findings = [
        *[
            Finding(
                scanner="checkov",
                domain=Domain.IAC,
                severity=Severity.HIGH,
                rule_id="CKV_AWS_20",
                title="Public S3",
                location=CodeLocation(file_path=f"infra/{env}/main.tf", start_line=1),
            )
            for env in ("dev", "staging", "prod")
        ],
        *[
            Finding(
                scanner="trivy",
                domain=Domain.PACKAGE,
                severity=Severity.HIGH,
                cve_id="CVE-2024-12345",
                title="Shared parent vuln",
                package_name="xstream",
                installed_version="1.4.5",
                fixed_version="1.4.21",
                manifest_path=f"{mod}/pom.xml",
            )
            for mod in ("mod-a", "mod-b")
        ],
    ]
    units = group_findings(findings, min_severity=Severity.LOW)
    assert len(units) == 5

    kept, rc = analyze_root_causes(units, tmp_path)
    assert rc.deduplicated_fix_units == 2
    assert rc.suppressed_downstream_units == 3
    assert {c.root_type for c in rc.clusters} == {"terraform_module", "maven_parent_pom"}
    assert len(kept) == 2

    shared = detect_shared_image_findings(
        [
            Finding(scanner="trivy", domain=Domain.CONTAINER, severity=Severity.HIGH, title="a", image_ref="nginx:1.25"),
            Finding(scanner="trivy", domain=Domain.CONTAINER, severity=Severity.HIGH, title="b", image_ref="nginx:1.25"),
        ]
    )
    assert "nginx:1.25" in shared


def test_root_cause_cli_command(tmp_path: Path) -> None:
    for svc in ("api", "worker"):
        d = tmp_path / svc
        d.mkdir()
        (d / "Dockerfile").write_text("FROM python:3.12-slim\nCMD ['python']\n", encoding="utf-8")

    trivy_rep = tmp_path / "trivy.json"
    trivy_rep.write_text(
        json.dumps(
            {
                "Results": [
                    {
                        "Target": f"{svc}/Dockerfile",
                        "Class": "config",
                        "Misconfigurations": [
                            {
                                "ID": "DS002",
                                "AVDID": "AVD-DS-0002",
                                "Title": "Root user",
                                "Severity": "HIGH",
                                "Status": "FAIL",
                            }
                        ],
                    }
                    for svc in ("api", "worker")
                ]
            }
        ),
        encoding="utf-8",
    )
    md_out = tmp_path / "rc.md"
    res = CliRunner().invoke(
        cli_app,
        ["root-cause", "--repo", str(tmp_path), "--trivy", str(trivy_rep), "--markdown-out", str(md_out)],
    )
    assert res.exit_code == 0, res.output
    assert "1 duplicate downstream PR(s) prevented" in res.output
    assert md_out.exists()


def test_root_cause_resolves_multistage_dockerfile_aliases(tmp_path: Path) -> None:
    for svc, base in (("svc-a", "python:3.12-alpine"), ("svc-b", "python:3.12-alpine"), ("svc-c", "python:3.11-slim")):
        d = tmp_path / svc
        d.mkdir()
        (d / "Dockerfile").write_text(f"FROM {base} AS base\nFROM base AS final\nCMD ['python']\n", encoding="utf-8")

    findings = [
        Finding(
            scanner="trivy", domain=Domain.CONTAINER, severity=Severity.HIGH, rule_id="DS-0002",
            title="Root user", location=CodeLocation(file_path=f"{svc}/Dockerfile", start_line=1),
        )
        for svc in ("svc-a", "svc-b", "svc-c")
    ]
    units = group_findings(findings, min_severity=Severity.LOW)
    kept, rc = analyze_root_causes(units, tmp_path)
    assert len(rc.clusters) == 1
    assert rc.clusters[0].upstream_ref == "python:3.12-alpine"
    assert rc.clusters[0].affected_files == ["svc-a/Dockerfile", "svc-b/Dockerfile"]
    assert len(kept) == 2
