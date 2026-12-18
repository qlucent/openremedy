"""Tests for Pillar #2: Enterprise Event Sinks (Splunk HEC, Datadog, Elastic, HMAC Webhook, Partitioned NDJSON/OCSF)."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

import httpx

from openremedy.core.models import (
    Domain,
    Finding,
    FixStrategy,
    FixUnit,
    ImpactReport,
    ImpactRisk,
    RemediationOutcome,
    Severity,
)
from openremedy.telemetry.sinks import (
    EventSinkConfig,
    build_remediation_event,
    dispatch_events_to_sinks,
)


def _sample_outcome() -> RemediationOutcome:
    f = Finding(
        scanner="trivy",
        domain=Domain.PACKAGE,
        severity=Severity.HIGH,
        cve_id="CVE-2024-47072",
        title="xstream vuln",
        package_name="xstream",
        manifest_path="pom.xml",
    )
    fu = FixUnit(
        id="FIX-SINK-01",
        repo_url="https://github.com/org/payments",
        domain=Domain.PACKAGE,
        findings=[f],
        recommended_strategy=FixStrategy.DETERMINISTIC_BUMP,
        target_files=["pom.xml"],
        summary="Upgrade xstream to 1.4.21",
    )
    return RemediationOutcome(
        fix_unit=fu,
        status="pr_opened",
        pr_url="https://github.com/org/payments/pull/42",
        draft=False,
        impact=ImpactReport(risk_level=ImpactRisk.LOW, summary="Risk: LOW"),
        message="Verified cleanly",
    )


def test_event_sinks_stream_to_splunk_datadog_hmac_webhook_and_partitioned_ocsf_ndjson(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("TEST_SPLUNK_TOK", "splunk-hec-123")
    monkeypatch.setenv("TEST_DD_KEY", "dd-api-456")
    monkeypatch.setenv("TEST_HMAC_SEC", "webhook-hmac-secret")

    captured: list[tuple[str, dict[str, str], bytes]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        captured.append((str(request.url), dict(request.headers), request.content))
        return httpx.Response(200, json={"ok": True})

    client = httpx.Client(transport=httpx.MockTransport(_handler))
    out_dir = tmp_path / "lake-export"
    sinks = [
        EventSinkConfig(type="splunk_hec", url="https://splunk.internal/services/collector", token_env="TEST_SPLUNK_TOK"),
        EventSinkConfig(type="datadog", url="https://http-intake.logs.datadoghq.com/api/v2/logs", token_env="TEST_DD_KEY"),
        EventSinkConfig(type="generic_webhook", url="https://spm.internal/ingest", hmac_secret_env="TEST_HMAC_SEC"),
        EventSinkConfig(type="ndjson_file", path=str(out_dir), format="ocsf"),
    ]

    delivered = dispatch_events_to_sinks(
        [_sample_outcome()],
        repo_url="https://github.com/org/payments",
        sinks=sinks,
        http_client=client,
    )
    assert sum(delivered.values()) == 4
    assert len(captured) == 3

    # 1. Splunk HEC envelope & auth
    assert captured[0][1]["authorization"] == "Splunk splunk-hec-123"
    splunk_body = json.loads(captured[0][2])
    assert splunk_body["sourcetype"] == "openremedy:remediation"
    assert splunk_body["event"]["specversion"] == "1.0"

    # 2. Datadog API key header
    assert captured[1][1]["dd-api-key"] == "dd-api-456"

    # 3. Generic HMAC webhook signature matches exact payload
    sig_hdr = captured[2][1]["x-openremedy-signature-256"]
    expected_sig = "sha256=" + hmac.new(b"webhook-hmac-secret", captured[2][2], hashlib.sha256).hexdigest()
    assert sig_hdr == expected_sig

    # 4. Partitioned OCSF NDJSON file ready for S3/Snowflake/BigQuery
    ndjson_files = list(out_dir.rglob("*.jsonl"))
    assert len(ndjson_files) == 1
    ocsf_row = json.loads(ndjson_files[0].read_text(encoding="utf-8").strip())
    assert ocsf_row["class_uid"] == 2002
    assert ocsf_row["finding_info"]["uid"] == "FIX-SINK-01"
    assert ocsf_row["unmapped"]["pr_url"] == "https://github.com/org/payments/pull/42"


def test_event_builder_redacts_secrets_before_streaming() -> None:
    o = _sample_outcome()
    o.message = "Leaked key AKIAIOSFODNN7EXAMPLE detected"
    ev = build_remediation_event(o, repo_url="org/app", event_format="cloudevents")
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(ev)
