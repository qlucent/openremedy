"""Pluggable enterprise event sinks (Splunk HEC, Datadog, Elastic, Generic Webhook, Partitioned NDJSON/OCSF).

Allows enterprises to stream OpenRemedy remediation events directly into existing SIEMs,
data lakes (Snowflake, BigQuery, Databricks, S3/GCS), or internal security posture pipelines
with zero siloed database required.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from pydantic import BaseModel, Field

from openremedy.core.models import RemediationOutcome
from openremedy.core.redactor import SecretRedactor


class EventSinkConfig(BaseModel):
    """Declarative event sink configuration for `openremedy.yaml` `sinks:`."""

    type: str = "generic_webhook"  # generic_webhook | splunk_hec | datadog | elastic | ndjson_file
    url: str | None = None
    path: str | None = None  # directory or file path for ndjson_file sink
    token_env: str | None = None
    hmac_secret_env: str | None = None
    format: str = "cloudevents"  # cloudevents | ocsf
    headers: dict[str, str] = Field(default_factory=dict)
    sourcetype: str = "openremedy:remediation"
    timeout_seconds: float = 10.0


def build_remediation_event(
    outcome: RemediationOutcome,
    *,
    repo_url: str,
    event_format: str = "cloudevents",
) -> dict[str, Any]:
    """Serialize a RemediationOutcome into redacted CloudEvents v1.0 or OCSF JSON."""
    redactor = SecretRedactor(redact_pii=True)
    fu = outcome.fix_unit
    now = datetime.now(UTC)
    safe_msg = redactor.redact(outcome.message or "").redacted_text
    safe_summary = redactor.redact(fu.summary or "").redacted_text
    cves = sorted({f.cve_id for f in fu.findings if f.cve_id})
    rules = sorted({f.rule_id for f in fu.findings if f.rule_id})

    if event_format.lower() == "ocsf":
        sev_map = {"critical": 5, "high": 4, "medium": 3, "low": 2, "unknown": 1}
        sev_val = fu.max_severity.value
        return {
            "class_uid": 2002,
            "class_name": "Vulnerability Finding",
            "category_uid": 2,
            "activity_id": 2,
            "activity_name": outcome.status,
            "time": int(now.timestamp() * 1000),
            "severity": sev_val.upper(),
            "severity_id": sev_map.get(sev_val, 3),
            "status": "RESOLVED" if outcome.status in {"pr_opened", "dry_run_verified"} else "OPEN",
            "status_detail": safe_msg,
            "metadata": {"product": {"name": "OpenRemedy", "vendor_name": "OpenRemedy"}},
            "finding_info": {
                "uid": fu.id,
                "title": safe_summary,
                "types": [fu.domain.value],
            },
            "resources": [{"name": repo_url, "type": "repository", "data": {"target_files": fu.target_files}}],
            "unmapped": {
                "pr_url": outcome.pr_url,
                "draft": outcome.draft,
                "blast_risk": outcome.impact.risk_level.value if outcome.impact else "low",
                "cves": cves,
                "rules": rules,
            },
        }

    # Default: CloudEvents v1.0 envelope
    return {
        "specversion": "1.0",
        "id": f"evt-{uuid.uuid4().hex[:12]}",
        "source": f"openremedy://{repo_url or 'local'}",
        "type": f"io.openremedy.remediation.{outcome.status}",
        "time": now.isoformat(),
        "datacontenttype": "application/json",
        "data": {
            "repo_url": repo_url,
            "fix_unit_id": fu.id,
            "domain": fu.domain.value,
            "severity": fu.max_severity.value,
            "status": outcome.status,
            "pr_url": outcome.pr_url,
            "draft": outcome.draft,
            "blast_risk": outcome.impact.risk_level.value if outcome.impact else "low",
            "summary": safe_summary,
            "message": safe_msg,
            "target_files": fu.target_files,
            "cves": cves,
            "rules": rules,
            "findings_count": len(fu.findings),
        },
    }


def _wrap_for_preset(event: dict[str, Any], cfg: EventSinkConfig) -> tuple[Any, dict[str, str]]:
    headers = {"Content-Type": "application/json", **cfg.headers}
    token = os.getenv(cfg.token_env) if cfg.token_env else None
    kind = cfg.type.lower()

    if kind == "splunk_hec":
        if token:
            headers["Authorization"] = f"Splunk {token}"
        body: Any = {
            "time": time.time(),
            "source": "openremedy",
            "sourcetype": cfg.sourcetype,
            "event": event,
        }
        return body, headers

    if kind == "datadog":
        if token:
            headers["DD-API-KEY"] = token
        body = [
            {
                "ddsource": "openremedy",
                "service": "openremedy",
                "message": json.dumps(event),
                "openremedy": event,
            }
        ]
        return body, headers

    if kind == "elastic":
        if token:
            headers["Authorization"] = f"ApiKey {token}"
        return event, headers

    # generic_webhook (Cribl, Kafka REST Proxy, internal SPM/data pipeline)
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return event, headers


def dispatch_events_to_sinks(
    outcomes: list[RemediationOutcome],
    *,
    repo_url: str,
    sinks: list[EventSinkConfig],
    http_client: httpx.Client | None = None,
) -> dict[str, int]:
    """Stream remediation events to all configured enterprise sinks (HTTP/SIEM & partitioned NDJSON)."""
    delivered: dict[str, int] = {}
    if not outcomes or not sinks:
        return delivered

    today_part = datetime.now(UTC).strftime("%Y-%m-%d")
    own_client = http_client is None
    client = http_client or httpx.Client()
    try:
        for idx, sink in enumerate(sinks):
            key = f"{sink.type}:{idx}"
            sent = 0
            events = [
                build_remediation_event(o, repo_url=repo_url, event_format=sink.format)
                for o in outcomes
            ]

            if sink.type.lower() == "ndjson_file":
                if not sink.path:
                    continue
                target = Path(sink.path)
                if target.suffix.lower() in {".jsonl", ".ndjson"}:
                    out_file = target
                else:
                    out_file = target / f"dt={today_part}" / f"openremedy-{sink.format}.jsonl"
                out_file.parent.mkdir(parents=True, exist_ok=True)
                with out_file.open("a", encoding="utf-8") as fh:
                    for ev in events:
                        fh.write(json.dumps(ev) + "\n")
                        sent += 1
                delivered[key] = sent
                continue

            if not sink.url:
                continue
            hmac_secret = os.getenv(sink.hmac_secret_env) if sink.hmac_secret_env else None
            for ev in events:
                body, headers = _wrap_for_preset(ev, sink)
                raw_bytes = json.dumps(body).encode("utf-8")
                if hmac_secret:
                    sig = hmac.new(hmac_secret.encode("utf-8"), raw_bytes, hashlib.sha256).hexdigest()
                    headers["X-OpenRemedy-Signature-256"] = f"sha256={sig}"
                resp = client.post(
                    sink.url,
                    content=raw_bytes,
                    headers=headers,
                    timeout=sink.timeout_seconds,
                )
                if resp.status_code < 400:
                    sent += 1
            delivered[key] = sent
    finally:
        if own_client:
            client.close()

    return delivered
