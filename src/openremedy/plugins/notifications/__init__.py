"""Notification & ticketing plugins (Jira + Slack) plus unified dispatcher."""

from __future__ import annotations

from typing import Any

import httpx

from openremedy.core.models import RemediationOutcome
from openremedy.core.ownership import AssetOwner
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
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    """Dispatch Jira issue creation and Slack summary notifications for remediation outcomes."""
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

    slack_sent = False
    effective_channel = slack_channel or (owner.slack_channel if owner else None)
    if slack_webhook:
        slack = SlackNotifier(webhook_url=slack_webhook, transport=transport)
        slack.send_summary(outcomes, repo_url=repo_url, channel=effective_channel)
        slack_sent = True

    return {"jira_issues": jira_issues, "slack_sent": slack_sent}


__all__ = ["JiraNotifier", "SLABreachStatus", "SlackNotifier", "dispatch_notifications"]
