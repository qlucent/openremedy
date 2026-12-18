"""Tests for Pillar #1: Generic OCSF ingestor and declarative YAML mappers (Wiz, Qualys, Tenable, Traceable, Akamai)."""

from __future__ import annotations

import json
from pathlib import Path

from openremedy.core.models import Domain, Severity
from openremedy.plugins.scanners.auto import detect_report_format, ingest_reports_directory
from openremedy.plugins.scanners.mapped import MappedJsonScanner
from openremedy.plugins.scanners.ocsf import OcsfScanner


def test_ocsf_scanner_ingests_vulnerability_and_cloud_findings_in_ndjson(tmp_path: Path) -> None:
    ocsf_file = tmp_path / "wiz-ocsf.json"
    rec1 = {
        "class_uid": 2002,
        "severity_id": 5,
        "status_code": "FAIL",
        "finding_info": {"uid": "WIZ-VULN-1", "title": "Critical urllib3 vulnerability"},
        "vulnerabilities": [
            {
                "cve": {"uid": "CVE-2023-45803", "epss": {"score": 0.42}},
                "cwe": {"uid": "CWE-200"},
                "is_exploit_available": True,
                "affected_packages": [
                    {"name": "urllib3", "version": "1.26.5", "fixed_in_version": "1.26.18", "path": "requirements.txt"}
                ],
            }
        ],
    }
    rec2 = {
        "class_uid": 2004,
        "severity": "High",
        "status_code": "FAIL",
        "finding_info": {"uid": "SECHUB-S3-1", "title": "S3 bucket public read"},
        "cloud": {"provider": "aws", "region": "us-east-1"},
        "resources": [{"uid": "arn:aws:s3:::prod-data", "type": "AWS::S3::Bucket"}],
    }
    rec3 = {"class_uid": 2004, "severity": "Low", "status_code": "PASS", "finding_info": {"uid": "OK", "title": "Pass"}}
    ocsf_file.write_text(json.dumps([rec1, rec2, rec3]), encoding="utf-8")

    assert detect_report_format(ocsf_file) == "ocsf"
    findings = OcsfScanner().ingest(ocsf_file, repo_url="org/prod")
    assert len(findings) == 2
    assert findings[0].domain == Domain.PACKAGE
    assert findings[0].cve_id == "CVE-2023-45803"
    assert findings[0].fixed_version == "1.26.18"
    assert findings[0].is_kev is True
    assert findings[1].domain == Domain.CLOUD
    assert findings[1].severity == Severity.HIGH

    auto_f, counts = ingest_reports_directory(tmp_path, repo_url="org/prod")
    assert counts == {"ocsf": 2}
    assert len(auto_f) == 2


def test_declarative_yaml_mappers_onboard_wiz_qualys_tenable_traceable_and_akamai(tmp_path: Path) -> None:
    mappers_dir = Path("examples/mappers")

    # 1. Wiz GraphQL Issues export
    wiz_rep = tmp_path / "wiz.json"
    wiz_rep.write_text(
        json.dumps(
            {
                "data": {
                    "issues": {
                        "nodes": [
                            {
                                "id": "iss-1",
                                "status": "OPEN",
                                "severity": "CRITICAL",
                                "sourceRule": {"id": "WIZ-001", "name": "Publicly exposed RDS instance"},
                                "entitySnapshot": {"externalId": "arn:aws:rds:us-east-1:123:db:prod", "cloudPlatform": "AWS"},
                            },
                            {"id": "iss-2", "status": "RESOLVED", "severity": "HIGH", "sourceRule": {"name": "Resolved"}},
                        ]
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    wiz_f = MappedJsonScanner.from_yaml(mappers_dir / "wiz.yaml").ingest(wiz_rep)
    assert len(wiz_f) == 1
    assert wiz_f[0].domain == Domain.CLOUD
    assert wiz_f[0].severity == Severity.CRITICAL

    # 2. Qualys VMDR 1-5 severity export
    qualys_rep = tmp_path / "qualys.json"
    qualys_rep.write_text(
        json.dumps(
            {
                "detections": [
                    {
                        "qid": "38910",
                        "status": "Active",
                        "severity": "5",
                        "title": "OpenSSL Critical RCE",
                        "cveList": ["CVE-2024-5535"],
                        "hostId": "i-0abc1234",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    qualys_f = MappedJsonScanner.from_yaml(mappers_dir / "qualys.yaml").ingest(qualys_rep)
    assert len(qualys_f) == 1
    assert qualys_f[0].severity == Severity.CRITICAL
    assert qualys_f[0].cve_id == "CVE-2024-5535"

    # 3. Tenable.io JSON export
    tenable_rep = tmp_path / "tenable.json"
    tenable_rep.write_text(
        json.dumps(
            {
                "vulnerabilities": [
                    {
                        "state": "OPEN",
                        "severity": "high",
                        "plugin": {"id": "192001", "name": "Unencrypted EBS volume", "cve": ["CVE-2024-0001"]},
                        "asset": {"uuid": "asset-1", "cloud_provider": "aws"},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    ten_f = MappedJsonScanner.from_yaml(mappers_dir / "tenable.yaml").ingest(tenable_rep)
    assert len(ten_f) == 1
    assert ten_f[0].severity == Severity.HIGH

    # 4. Traceable AI API Security export
    traceable_rep = tmp_path / "traceable.json"
    traceable_rep.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "id": "TR-101",
                        "status": "OPEN",
                        "category": "API1:2023-BOLA",
                        "title": "Missing auth scheme on /v1/orders",
                        "severity": "HIGH",
                        "openApiSpecPath": "openapi.json",
                        "endpoint": "GET /v1/orders/{id}",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    tr_f = MappedJsonScanner.from_yaml(mappers_dir / "traceable.yaml").ingest(traceable_rep)
    assert len(tr_f) == 1
    assert tr_f[0].domain == Domain.API
    assert tr_f[0].manifest_path == "openapi.json"

    # 5. Akamai API Security (Noname) export
    akamai_rep = tmp_path / "akamai.json"
    akamai_rep.write_text(
        json.dumps(
            {
                "issues": [
                    {
                        "id": "AK-77",
                        "status": "OPEN",
                        "issueType": "UNENCRYPTED_HTTP_ENDPOINT",
                        "summary": "API server allows plaintext HTTP",
                        "severity": "CRITICAL",
                        "specPath": "openapi.yaml",
                        "api": {"endpoint": "http://api.example.com/v1", "environment": "prod"},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    ak_f = MappedJsonScanner.from_yaml(mappers_dir / "akamai-api.yaml").ingest(akamai_rep)
    assert len(ak_f) == 1
    assert ak_f[0].domain == Domain.API
    assert ak_f[0].severity == Severity.CRITICAL
