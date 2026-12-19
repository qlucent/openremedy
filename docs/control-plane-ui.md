# Enterprise Control Plane UI & REST API

OpenRemedy ships a self-contained, air-gap-friendly FastAPI Control Plane & Web UI with **zero Node.js build step** and **zero external CDN dependencies**.

```bash
openremedy serve --host 127.0.0.1 --port 8080 --db openremedy.db
# Dashboard:  http://127.0.0.1:8080/ui
# OpenAPI:    http://127.0.0.1:8080/docs
# Prometheus: http://127.0.0.1:8080/metrics
```

Set `OPENREMEDY_DATABASE_URL=postgresql://...` for multi-replica PostgreSQL deployments with `FOR UPDATE SKIP LOCKED` job claiming, and `OPENREMEDY_API_TOKEN=<secret>` to require Bearer token authentication on all mutating API endpoints.

---

## C-Level Exec View (`/ui` — Default Landing View)

Track Crown Jewel posture, CTO engineering velocity (`MTTVP` vs. `MTTM`), PR review bottlenecks, waiver debt, and Toxic Combinations—with 1-click Board Brief exports:

![OpenRemedy C-Level Exec View](screenshots/ciso-command-center.png)

## Dedicated War Room (`/ui` → War Room)

Search any CVE, package, app, API, cloud rule, or zero-day across your fleet with 1-click Quick Queries and Canary Fleet Campaign launch:

![OpenRemedy War Room](screenshots/war-room.png)

## Isometric Dependency & Blast-Radius Graph (`/ui` → Dependency Graph)

Factory-style 3D isometric flow with Light Isometric & Dark Factory themes, progressive Fleet Flow collapse/expand, Focused Draft PR 4-stage flow, live syntax-highlighted **Draft PR Diff**, **Impact & Co-Fixes**, and copyable **Mermaid Evidence**:

![OpenRemedy Isometric Dependency Graph](screenshots/dependency-graph.png)

## Zero-Code Enterprise Connectors (`/ui` → Connectors)

Configure, test, and manage commercial scanners (Wiz, Qualys, Tenable, Traceable, Akamai), SCM (GitHub/GitLab), SIEM/Data Lake sinks (Splunk HEC, Datadog, Elastic), ITSM/ChatOps (ServiceNow, Jira, Teams, Slack, PagerDuty), and local LLMs directly from the UI:

![OpenRemedy Enterprise Connectors](screenshots/connectors.png)

## Pre-PR Blast Radius & Proposed Patch Diff Drawer

Click **Inspect Impact** on any PR to review peer conflicts, runtime warnings, impacted call-sites, verified checks vs. blind spots, an interactive Pre-Merge Checklist, and a syntax-highlighted unified diff:

![OpenRemedy Blast Radius Impact Drawer](screenshots/blast-radius-impact-drawer.png)

## Fleet Remediation Campaigns (`/ui#campaigns`)

Track canary Wave 0 health, phased multi-repo waves, circuit-breaker failure rates, and org-wide CVE burn-down with one-click **Advance Wave**, **Pause**, and **Resume** controls:

![OpenRemedy Fleet Remediation Campaigns](screenshots/fleet-campaigns.png)

## SLA Compliance & Time-Bound Waivers (`/ui#sla`)

Monitor remediation deadlines by severity/KEV and manage auditable expiring risk acceptances:

![OpenRemedy SLA and Waivers](screenshots/sla-waivers.png)

---

## Streaming Live CI Runs to the Control Plane

Any CI job can stream opened PRs, unified diffs, and Blast Radius reports directly into `/ui`:

```bash
openremedy remediate --repo . --reports-dir ./openremedy-reports \
  --open-pr --github-repo org/service \
  --control-plane-url https://openremedy.internal \
  --control-plane-token "$OPENREMEDY_API_TOKEN"
```

## REST API & Webhooks Reference

| Method & Path | Auth | Description |
| :--- | :---: | :--- |
| `GET /ui` · `GET /healthz` · `GET /metrics` | Public | Control Plane UI, health probe, Prometheus metrics |
| `POST /api/v1/jobs` · `GET /api/v1/jobs` | Bearer (POST) | Enqueue rate-limited remediation jobs & list queue |
| `POST /api/v1/prs` · `GET /api/v1/prs` | Bearer (POST) | Record / list tracked PRs with diffs & Blast Radius reports |
| `POST /api/v1/campaigns` · `GET /api/v1/campaigns` | Bearer (POST) | Create & list fleet remediation campaigns |
| `POST /api/v1/campaigns/{id}/{advance\|pause\|resume\|abort}` | Bearer | Control phased rollout waves & circuit breakers |
| `POST /api/v1/waivers` · `GET /api/v1/waivers` · `POST /api/v1/waivers/{id}/revoke` | Bearer (POST) | Manage auditable time-bound waivers |
| `GET /api/v1/sla/summary` | Public | Live SLA compliance & breach summary |
| `GET /api/v1/crown-jewels` · `POST /api/v1/crown-jewels` · `DELETE /api/v1/crown-jewels/{id}` | Operator/Admin | Tag & manage business-critical Crown Jewel assets |
| `GET /api/v1/executive/summary` · `GET /api/v1/executive/brief` | Public | CISO/CTO Command Center KPIs & Board Brief (`html` / `markdown`) |
| `GET /api/v1/executive/zero-day?q=...` · `POST /api/v1/executive/zero-day/launch-campaign` | Operator (POST) | Zero-Day Crown Jewel blast query & 1-click Canary Campaign launch |
| `GET /api/v1/graph/topology` · `GET /api/v1/prs/{fix_unit_id}/graph` | Public | Fleet topology & per-PR blast-radius dependency graph JSON + Mermaid |
| `GET /api/v1/connectors` · `POST /api/v1/connectors` · `POST /api/v1/connectors/{id}/test` · `DELETE /api/v1/connectors/{id}` | Operator/Admin | No-code UI configuration & live validation for scanners, SCM, SIEM sinks, ITSM & LLMs |
| `GET /api/v1/metrics` · `GET /metrics` | Public | JSON & Prometheus telemetry endpoints |
| `GET /api/v1/audit` | Viewer+ | Query immutable enterprise audit trail |
| `POST /webhooks/github` · `POST /webhooks/gitlab` | HMAC / Token | Auto-sync PR merges/rejections & enqueue alert jobs |
