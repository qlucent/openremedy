# Fleet-Scale Remediation Campaigns

OpenRemedy Fleet Campaigns coordinate vulnerability remediation across dozens or hundreds of repositories using **canary-first rollout waves**, **automatic failure-rate circuit breakers**, and **org-wide CVE burn-down tracking**.

## Manifest Format (`examples/fleet-campaign.yaml`)

```yaml
name: "Q4 Container Non-Root & Critical CVE Fleet Burn-Down"
description: "Phased canary-first rollout across production services."
min_severity: high
target_cves: ["CVE-2024-47072", "DS-0002"]
target_domains: ["package", "container"]

rollout:
  canary_count: 1          # Wave 0 canary repo count
  wave_size: 5             # Max repos queued per wave (Wave 1..N)
  max_failure_rate: 0.25   # Auto-pause circuit breaker limit (25%)
  require_canary_pass: true
  max_prs_per_repo: 3

repos:
  - repo_url: "https://github.com/org/canary-service"
    tier: canary
    owner: "@platform-sec"
    findings_count: 23
  - repo_url: "https://github.com/org/checkout-api"
    tier: wave_1
    owner: "@payments"
    findings_count: 42
```

## Safety Gates

1. **Canary Gate (Wave 0):** When `require_canary_pass: true`, advancing to Wave 1+ is blocked (`409 Conflict` via API / non-zero exit via CLI) until every Wave 0 canary repo has opened verified PRs or merged with zero failures.
2. **Automatic Circuit Breaker:** If `(failed + rejected) / attempted > max_failure_rate`, OpenRemedy automatically transitions the campaign to `PAUSED` with an audit reason so broken fixes never fan out across the organization.
3. **Per-Repo PR Cap:** Respects `max_prs_per_repo` before enqueuing jobs for any target repository.

## CLI & REST API

```bash
openremedy campaign create --manifest examples/fleet-campaign.yaml --db openremedy.db
openremedy campaign advance <CMP-ID> --db openremedy.db
openremedy campaign status <CMP-ID> --db openremedy.db --markdown-out burndown.md
openremedy campaign pause <CMP-ID> --reason "Change freeze" --db openremedy.db
openremedy campaign resume <CMP-ID> --db openremedy.db
```

REST endpoints (mutating endpoints require `Authorization: Bearer $OPENREMEDY_API_TOKEN` when configured):
- `POST /api/v1/campaigns` · `GET /api/v1/campaigns` · `GET /api/v1/campaigns/{id}`
- `POST /api/v1/campaigns/{id}/{advance|pause|resume|abort}`
- Prometheus gauges: `openremedy_campaigns_active`, `openremedy_campaign_burndown_avg_pct`
