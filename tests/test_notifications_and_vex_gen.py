"""Tests for Jira/Slack SLA notifications and Rejection-to-OpenVEX v0.2.0 round-trip generation."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx

from openremedy.core.models import Domain, Finding, FixStrategy, FixUnit, RemediationOutcome, Severity
from openremedy.core.vex import apply_vex_filter, load_vex_statements
from openremedy.core.vex_generator import PRRejectionEvent, write_openvex_document
from openremedy.plugins.notifications.jira import JiraNotifier
from openremedy.plugins.notifications.slack import SlackNotifier


def test_jira_notifier_create_comment_and_transition() -> None:
    calls: list[tuple[str, str, dict]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        calls.append((request.method, request.url.path, body))
        if request.url.path.endswith("/issue"):
            return httpx.Response(201, json={"key": "PAY-42"})
        return httpx.Response(204)

    jira = JiraNotifier(
        base_url="https://jira.example.com",
        api_token="secret-token",
        email="sec@example.com",
        transport=httpx.MockTransport(handler),
    )
    unit = FixUnit(
        id="FU-1",
        repo_url="acme/payments",
        domain=Domain.PACKAGE,
        findings=[
            Finding(
                scanner="trivy",
                domain=Domain.PACKAGE,
                severity=Severity.CRITICAL,
                cve_id="CVE-2024-1234",
                title="Critical pkg vuln",
            )
        ],
        recommended_strategy=FixStrategy.DETERMINISTIC_BUMP,
        summary="Upgrade urllib3 to 2.2.2",
    )

    key = jira.create_issue("PAY", unit, pr_url="https://github.com/acme/payments/pull/7")
    assert key == "PAY-42"
    jira.add_comment(key, "Verified in sandbox and merged.")
    jira.transition_issue(key, "31")

    assert len(calls) == 3
    assert calls[0][2]["fields"]["project"]["key"] == "PAY"
    assert "CVE-2024-1234" in calls[0][2]["fields"]["description"]
    assert calls[2][2]["transition"]["id"] == "31"


def test_slack_notifier_summary_and_sla_breach_evaluator() -> None:
    posted: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        posted.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, text="ok")

    slack = SlackNotifier("https://hooks.slack.com/services/T00/B00/XXX", transport=httpx.MockTransport(handler))
    unit = FixUnit(
        id="FU-SLACK-1",
        repo_url="acme/api",
        domain=Domain.CODE,
        findings=[Finding(scanner="semgrep", domain=Domain.CODE, severity=Severity.HIGH, title="SQLi")],
        recommended_strategy=FixStrategy.LLM_AGENT,
    )
    outcome = RemediationOutcome(fix_unit=unit, status="pr_opened", pr_url="https://github.com/acme/api/pull/9")
    slack.send_summary([outcome], repo_url="acme/api", channel="#sec-alerts")
    assert len(posted) == 1
    assert posted[0]["channel"] == "#sec-alerts"
    assert "FU-SLACK-1" in posted[0]["blocks"][1]["text"]["text"]

    now = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
    breached = slack.evaluate_sla(now - timedelta(days=10), Severity.CRITICAL, now=now)
    assert breached.breached is True
    assert breached.sla_limit_days == 7

    warning = slack.evaluate_sla(now - timedelta(days=6), Severity.CRITICAL, now=now)
    assert warning.breached is False
    assert warning.warning is True


def test_rejection_to_openvex_roundtrip_suppresses_future_findings(tmp_path: Path) -> None:
    vex_path = write_openvex_document(
        events=[
            PRRejectionEvent(
                vuln_id="CVE-2024-7777",
                product="urllib3",
                pr_url="https://github.com/acme/api/pull/55",
                reviewer_comment="Closing: vulnerable code is unreachable in our service.",
                reviewer="alice",
            ),
            PRRejectionEvent(
                vuln_id="CVE-2024-8888",
                product="requests",
                reviewer_comment="Will fix next sprint",  # Not a VEX dismissal -> ignored
            ),
        ],
        output_path=tmp_path / "generated.openvex.json",
    )

    statements = load_vex_statements(vex_path)
    assert len(statements) == 1
    assert statements[0].vuln_id == "CVE-2024-7777"
    assert statements[0].justification == "vulnerable_code_not_in_execute_path"

    f1 = Finding(
        scanner="trivy",
        domain=Domain.PACKAGE,
        severity=Severity.HIGH,
        cve_id="CVE-2024-7777",
        title="urllib3 vuln",
        package_name="urllib3",
        fixed_version="2.2.2",
    )
    f2 = Finding(
        scanner="trivy",
        domain=Domain.PACKAGE,
        severity=Severity.HIGH,
        cve_id="CVE-2024-8888",
        title="requests vuln",
        package_name="requests",
        fixed_version="2.32.3",
    )
    res = apply_vex_filter([f1, f2], statements)
    assert len(res.suppressed) == 1
    assert res.suppressed[0].finding.cve_id == "CVE-2024-7777"
    assert len(res.active_findings) == 1
    assert res.active_findings[0].cve_id == "CVE-2024-8888"
