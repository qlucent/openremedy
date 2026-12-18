"""Notification & ticketing plugins (Jira + Slack) plus unified dispatcher."""

from __future__ import annotations

from typing import Any

import httpx

from openremedy.core.models import RemediationOutcome, Severity
from openremedy.core.ownership import AssetOwner
from openremedy.plugins.notifications.enterprise import (
    PagerDutyNotifier,
    ServiceNowConnector,
    TeamsNotifier,
)
from openremedy.plugins.notifications.jira import JiraNotifier
from openremedy.plugins.notifications.slack import SLABreachStatus, SlackNotifier


def dispatch_notifications(
    outcomes: list[RemediationOutcome],
    repo_url: str,
    *,
    owner: AssetOwner | None = None,
    slack_webhook: str | None = None,
    slack_channel: str | None = None,
    jira_url: str | None = None,
    jira_token: str | None = None,
    jira_project: str | None = None,
    jira_email: str | None = None,
    teams_webhook: str | None = None,
    servicenow_url: str | None = None,
    servicenow_token: str | None = None,
    servicenow_table: str = "incident",
    servicenow_group: str | None = None,
    pagerduty_routing_key: str | None = None,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    """Dispatch Jira, ServiceNow, Slack, Teams, and PagerDuty notifications for remediation outcomes."""
    jira_issues: list[str] = []
    effective_jira_proj = jira_project or (owner.jira_project if owner else None)
    if jira_url and jira_token and effective_jira_proj:
        jira = JiraNotifier(
            base_url=jira_url,
            api_token=jira_token,
            email=jira_email,
            transport=transport,
        )
        for o in outcomes:
            if o.status in {"pr_opened", "dry_run_verified"}:
                key = jira.create_issue(effective_jira_proj, o.fix_unit, pr_url=o.pr_url)
                jira_issues.append(key)

    servicenow_tickets: list[str] = []
    if servicenow_url and servicenow_token:
        snow = ServiceNowConnector(
            instance_url=servicenow_url,
            api_token=servicenow_token,
            table=servicenow_table,
            transport=transport,
        )
        for o in outcomes:
            if o.status in {"pr_opened", "dry_run_verified"} and o.fix_unit.max_severity in {
                Severity.CRITICAL,
                Severity.HIGH,
            }:
                servicenow_tickets.append(
                    snow.create_ticket(o.fix_unit, pr_url=o.pr_url, assignment_group=servicenow_group)
                )

    slack_sent = False
    effective_channel = slack_channel or (owner.slack_channel if owner else None)
    if slack_webhook:
        slack = SlackNotifier(webhook_url=slack_webhook, transport=transport)
        slack.send_summary(outcomes, repo_url=repo_url, channel=effective_channel)
        slack_sent = True

    teams_sent = False
    if teams_webhook:
        TeamsNotifier(webhook_url=teams_webhook, transport=transport).send_summary(outcomes, repo_url=repo_url)
        teams_sent = True

    pagerduty_alerts: list[str] = []
    if pagerduty_routing_key:
        pd = PagerDutyNotifier(routing_key=pagerduty_routing_key, transport=transport)
        for o in outcomes:
            if o.fix_unit.max_severity == Severity.CRITICAL or any(f.is_kev for f in o.fix_unit.findings):
                dedup = pd.trigger_alert(
                    summary=f"[OpenRemedy CRITICAL] {o.fix_unit.summary}",
                    source=repo_url,
                    severity="critical",
                    dedup_key=f"openremedy-{o.fix_unit.id}",
                    custom_details={"pr_url": o.pr_url, "status": o.status, "domain": o.fix_unit.domain.value},
                )
                pagerduty_alerts.append(dedup)

    return {
        "jira_issues": jira_issues,
        "servicenow_tickets": servicenow_tickets,
        "slack_sent": slack_sent,
        "teams_sent": teams_sent,
        "pagerduty_alerts": pagerduty_alerts,
    }


__all__ = [
    "JiraNotifier",
    "PagerDutyNotifier",
    "SLABreachStatus",
    "ServiceNowConnector",
    "SlackNotifier",
    "TeamsNotifier",
    "dispatch_notifications",
]
