# Changelog

All notable changes to **OpenRemedy** are documented in this file.

## [2.6.0] - 2026-12-19

### Added & Fixed — C-Level Velocity Parity, Zero-Retention GitHub Pages Live Playground & 1-Click Codespaces
- **C-Level Exec View Velocity Parity (`core/crown_jewels.py`, `server/ui.py`):** Added all 4 CTO/CISO velocity metrics (`Automated Patch Generation (MTTVP)`, `Engineering Review / Merge Wait`, `PR Merge Approval Rate`, `Noisy Findings Eliminated (VEX / Dedup)`) directly inside the live **PR Review Bottlenecks & Automation Velocity** panel so the live UI matches the exported Board Brief PDF 1:1.
- **Accurate Team Bottleneck Aging:** Excluded non-pushed `shadow://` and `dry-run://` preview records from engineering PR review-wait aging (`open_prs_waiting_review` vs. `shadow_previews_count`), so teams are only measured on real open PRs awaiting human review.
- **Zero-Retention Live Browser Playground (`docs/playground/index.html`, `docs/playground.md`):** Deployed an interactive, 100% client-side ephemeral sandbox on GitHub Pages (`https://qlucent.github.io/openremedy/playground/`) — paste any public GitHub repository URL for live **OSV.dev** CVE detection + Dockerfile/GitHub Actions hardening, or drop a private local Trivy/SARIF JSON file privately in-browser, with zero backend, zero cookies, zero storage, and 100% session wipe on tab close.
- **1-Click GitHub Codespaces & 1-Line Ephemeral Docker (`.devcontainer/`, `Dockerfile`, `README.md`):** Added `.devcontainer/devcontainer.json` for instant full-backend Codespaces sandboxes and documented 1-line `docker run --rm -p 8080:8080 ghcr.io/qlucent/openremedy:latest serve --host 0.0.0.0 --port 8080 --with-worker` for enterprise local/private repo evaluation.

## [2.5.0] - 2026-12-19

### Added — Dedicated Operations Reports Center, Custom Report Builder & 1:1 Executive Board Brief
- **Dedicated `Reports` Tab under `OPERATIONS` (`core/reports.py`, `/api/v1/reports/presets`, `GET/POST /api/v1/reports/generate`):** Consolidated all report exports out of the global topbar into a clean, dedicated **Reports & Custom Exports** tab (removing `Export Markdown` and `Board Brief (PDF)` from every non-report page header so only `+ Trigger Job` stays global).
- **1:1 UI-Matched Executive Board Brief (`render_executive_brief_html` & `render_report_html`):** Upgraded the printable HTML/PDF Executive Brief to mirror the live **C-Level Exec View** 1:1 — 4 Executive KPI cards, 2-column **PR Review Bottlenecks vs. Automation** + **Risk-Acceptance Debt Ledger**, and **Toxic Combinations Spotlight** with toxicity score bars and color-coded risk pills.
- **4 Ready-to-Export Presets + Custom Report Builder:** Choose from 4 stakeholder presets (**C-Level Executive Board Brief**, **Vulnerability & PR Remediation Ledger**, **Compliance, SLA & Audit Evidence**, **Fleet Campaigns & Blast-Radius Report**) or build custom reports by toggling any of 8 sections, scoping by Domain, Minimum Severity, Business Tier, and CVE/Repo keyword, previewing live in-tab, and exporting as **Printable HTML/PDF**, **Markdown (`.md`)**, **CSV (`.csv`)**, or **JSON (`.json`)**.

## [2.4.0] - 2026-12-19

### Added — Interactive Fleet Campaigns, Execution Mode Selectors (Shadow / Draft / Live) & Embedded Worker
- **Execution Mode Selector Everywhere (`shadow` | `draft_pr` | `live_pr`):** Choose **Shadow Preview** (audit-only, 0 PRs, bypasses open-PR cap), **Draft PR**, or **Live Auto-PR** across `+ Trigger Job`, the War Room `Create Canary Fleet Campaign` confirmation modal, and Fleet Campaigns (with live inline mode switching via `PATCH /api/v1/campaigns/{id}/mode`).
- **War Room Confirmation Modal:** Clicking `Launch Canary Campaign` in the War Room now opens a centered confirmation dialog showing matched repos, Wave 0 canary count, wave size, and Execution Mode (defaulting to safe `Shadow Preview`) rather than immediately creating a campaign on click.
- **Full Interactive Fleet Campaigns (`POST /sync`, `PATCH /mode`, `DELETE`, `+ New Campaign`, `Abort`, `Force Advance`):** Added UI controls to create custom campaigns, reconcile live PR/job status (`Sync` / `Sync All`), promote Shadow campaigns to Draft/Live PRs, abort or permanently delete unwanted/draft campaigns, display explicit rate-limit/canary-gate warnings with 1-click `Force Advance`, and link every repo target to its queued `JOB-...` and filtered Pull Requests.
- **Embedded Control-Plane Worker (`openremedy serve --with-worker`, `POST /api/v1/worker/run-once`, `POST /api/v1/jobs/{id}/cancel`):** Run an optional embedded background worker thread directly inside the control plane (or trigger on-demand via `Run Queued Jobs`), automatically executing queued jobs, reconciling linked campaigns, and cancelling queued jobs cleanly.
- **Campaign Reconciliation Safety Fix:** `CampaignController.sync_campaign()` no longer auto-marks unlaunched `PENDING` targets as `PR_OPENED` from pre-existing unrelated PRs on the same repo.

## [2.3.1] - 2026-12-19

### Fixed — E2E QA Audit Polish, Real CVE Indexing & Full Connector/Crown Jewel CRUD
- **War Room Real CVE Indexing (`findings_json` in SQLite/PostgreSQL, `POST /api/v1/prs`, CLI publish):** Persist per-PR `cve_id`, `rule_id`, `package_name`, `scanner`, and `title` findings so searching any CVE (e.g. `CVE-2024-...`, `CVE-2023-...`) or wildcard (`*`) returns exact matched apps with CVE pills and honest patch status (`DRAFT · CONFLICT` / `DRAFT · REVIEW` / `READY PR`), plus active Quick Query chips and `Reset`.
- **Zero-404 PR Links:** Render `shadow://` and `dry-run://` outcomes as clean `SHADOW PREVIEW` / `DRY-RUN` badges instead of dead external links.
- **Full CRUD on Connectors & Crown Jewels:** Added inline **Edit** (in-place upsert preserving `id`, extra JSON config, and `Enabled` toggle) + `Cancel` on both **Connectors** and **Crown Jewels**, plus `+ Add Waiver` in **SLA & Waivers** and live **Recent Immutable Audit Events** in **Policy & Guardrails**.
- **High-Contrast Sidebar & Zero-Overflow `1440px` Layout:** Brightened left sidebar typography and section headers for crisp readability, made the 4-stage Isometric Dependency Graph fluidly fit `1440px` with zero Stage 04 clipping, scoped `.tbl-wrap` around all tables, added dynamic PR filter counts (`Showing X of Y`), centered `+ Trigger Job` modal, formatted inline `<code>` pills (no raw backticks), and wired URL-hash tab persistence (`hashchange`).

## [2.3.0] - 2026-12-19

### Added & Refined — Enterprise UI Polish, Isometric Dependency Graph, Dedicated War Room & Connectors UI
- **Refined Enterprise Control Plane Design (`server/ui.py`):** Calm, low-fatigue enterprise color palette, clean single-line tables, fixed emerald Blast Radius Guard posture, and consolidated 8-domain **Platform Overview**.
- **C-Level Exec View & Dedicated War Room:** Promoted **C-Level Exec View** as the default landing screen (4 top executive KPIs → PR Review Bottlenecks + Risk-Acceptance Debt Ledger → Toxic Combinations Spotlight) and moved fleet search into its own dedicated **War Room** sidebar tab for any CVE, package, app, API, cloud rule, or zero-day.
- **Factory-Style Isometric Dependency Graph:** Replaced colored boxes with a true 3D isometric architectural flow (`Light Isometric` default + `Dark Factory` toggle), selective Fleet Flow collapse/expand, Focused 4-stage Draft PR flow, clean color-coded legend, and a 3-tab right panel (**Draft PR Diff** with syntax-highlighted code changes, **Impact & Co-Fixes**, and **Mermaid Evidence**).
- **Zero-Code Connectors UI & API (`connectors` table in SQLite/PostgreSQL, `/api/v1/connectors` CRUD + `/test`):** Configure and test Scanners (Wiz, Qualys, Tenable, Traceable, Akamai), SCM (GitHub/GitLab), SIEM/Lake Sinks (Splunk HEC, Datadog, Elastic), ITSM/ChatOps (ServiceNow, Jira, Teams, Slack, PagerDuty), and Local LLMs (Ollama/vLLM) directly in the UI with zero raw secret storage.
- **Split Operations Views:** Dedicated in-app **Documentation** handbook, visual **Metrics & Prometheus** dashboard (`/api/v1/metrics` + PromQL/SIEM setup), and standalone **OpenAPI `/docs`** link.

## [2.2.0] - 2026-12-19

### Added — Executive Intelligence, Crown Jewels & Interactive Dependency Graph
- **Crown Jewels Registry (`core/crown_jewels.py`, `openremedy crown-jewel`, `/api/v1/crown-jewels`, `/ui` Crown Jewels):** Tag business-critical apps, APIs, containers, and cloud assets (`Tier-0`..`Tier-3`) with attributes (`internet-facing`, `pci-dss`, `pii`, `auth-idp`, `revenue-critical`), enforcing mandatory Auto-Draft guardrails and tighter SLAs across SQLite and PostgreSQL.
- **CISO / CTO Executive Command Center (`/api/v1/executive/summary`, `/api/v1/executive/brief`, `/ui` CISO / CTO Command):** Decision-grade executive views beyond BAU coverage: Crown Jewel Posture, **Toxic Combinations Spotlight**, **Zero-Day War Room** (`openremedy zero-day` + 1-click Canary Campaign launch), **CTO Engineering Velocity** (`MTTVP` vs. `MTTM` bottleneck split, merge/revert rate, estimated engineering hours saved), **Waiver Debt Ledger**, and **1-Click Board Brief Export** (printable HTML-to-PDF & Markdown).
- **Interactive Dependency & Blast-Radius Graph (`core/dep_graph.py`, `/api/v1/graph/topology`, `/api/v1/prs/{id}/graph`, `/ui` Dependency Graph):** Air-gapped interactive SVG Dependency Graph Explorer (Fleet Topology + per-PR Blast Radius with zoom, Node Inspector, and copyable Mermaid), offline lockfile/Dockerfile graph parsing, plus automatic **Mermaid Blast-Radius Dependency Graphs** embedded in every GitHub/GitLab Pull Request description.

## [2.1.0] - 2026-12-19

### Added — Enterprise Plug-and-Play Integration Suite (6 Pillars)
- **Universal Commercial Scanner Ingestion (`--ocsf`, `--mapper` + `--mapped-report`):** Native Open Cybersecurity Schema Framework (OCSF `2001`/`2002`) scanner plus zero-code declarative YAML field-mapper engine with ready-to-use templates for **Wiz**, **Qualys**, **Tenable**, **Traceable AI**, and **Akamai API Security** (`examples/mappers/`).
- **Pluggable Enterprise Event Sinks (`sinks:` in `openremedy.yaml`, `--event-sink-url`, `--ndjson-sink`):** Secret-redacted **CloudEvents v1.0** and **OCSF** delivery to **Splunk HEC**, **Datadog Logs**, **Elasticsearch/OpenSearch**, **HMAC-SHA256 webhooks**, and date-partitioned NDJSON (`dt=YYYY-MM-DD/*.jsonl`) for S3/GCS/Snowflake/BigQuery.
- **Enterprise OIDC Reverse-Proxy RBAC & Immutable Audit Trail (`GET /api/v1/audit`):** Three-tier role enforcement (`viewer`/`operator`/`admin`) via `X-Forwarded-Email`/`X-Forwarded-Groups` or Bearer tokens, backed by persistent `audit_events` tables in both SQLite and PostgreSQL.
- **Enterprise ITSM & ChatOps Connectors:** Native **Microsoft Teams** Adaptive Cards v1.4, **ServiceNow Table API** (`incident`/`change_request`), and **PagerDuty Events API v2** alerting alongside Jira and Slack.
- **Corporate Proxy, Custom Root CA & Pre-Flight Diagnostics (`network:` + `openremedy doctor`):** Declarative proxy, PEM CA bundle, and private package registry (`PIP_INDEX_URL`, `NPM_CONFIG_REGISTRY`, `GOPROXY`) propagation into verification sandboxes plus one-command environment diagnostics.
- **Zero-Touch Org Onboarding & Shadow Rollout Mode (`openremedy discover`, `--shadow-mode`, `--shadow-report`):** Auto-discover GitHub Orgs or GitLab Groups into Wave-0 canary `fleet-campaign.yaml` manifests, and run audit-only `--shadow-mode` (0 PRs opened, 0 remote writes) producing executive Markdown readiness reports.
- **First-Class 8-Domain Control Plane & Live Docs:** Promoted `cloud`, `api`, `cicd`, and `secrets` to first-class domains with native **Prowler** (`--prowler`) and **Spectral** (`--spectral`) scanners, `openremedy init`, `--reports-dir` auto-format detection, and MkDocs Material documentation deployed to GitHub Pages.

## [2.0.0] - 2026-12-18

### Added — Enterprise Scale, Supply Chain & Ecosystem Breadth
- **Fleet-Scale Remediation Campaigns (`openremedy campaign`, `/api/v1/campaigns`, `/ui` Fleet Campaigns):** Canary-first Wave 0 gate, phased rollout waves (`wave_size`), automatic failure-rate circuit breaker (`max_failure_rate`), org-wide CVE burn-down tracking, SQLite/PostgreSQL persistence, and Prometheus gauges.
- **SLA Due-Date Enforcement & Time-Bound Waivers (`openremedy waiver`, `openremedy sla-report`, `/api/v1/waivers`, `/ui` SLA & Waivers):** Severity & CISA KEV SLA windows, auditable expiring waivers that automatically re-surface findings on expiry, and CI breach gating (`--fail-on-breach`).
- **Root-Cause Routing & Upstream Deduplication (`openremedy root-cause`, `--dedup-root-cause`):** Clusters shared Docker base images (with multi-stage `AS` alias resolution), remote Terraform modules, and Maven `<parent>` POMs to prevent duplicate downstream PRs.
- **Rollup / Batch PR Mode (`--rollup`, `--rollup-max-packages`):** Batches non-critical, non-major package bumps per manifest into 1 atomic PR while isolating `CRITICAL`, KEV, and breaking major bumps.
- **Runtime Reachability & Production Exposure Enrichment (`--runtime-context`):** Ingests CycloneDX runtime SBOMs, Tetragon/eBPF process snapshots, and repository Kubernetes `Ingress`/`LoadBalancer`/`NodePort` exposure.
- **New Ecosystems & Scanners:** Google **OSV-Scanner** (`--osv`), secret-redacting **Gitleaks** (`--gitleaks`), Gradle `ext`/Kotlin property & Version Catalog (`libs.versions.toml`) bumps, and NuGet Central Package Management (`Directory.Packages.props`).
- **New Security Domains:** Deterministic **GitHub Actions** supply-chain hardening (`.github/workflows/*.yml`), **Helm `values.yaml`** securityContext hardening, and **OpenAPI 3.x** HTTPS & global security scheme hardening.

### Fixed
- Parse concatenated multi-document Checkov JSON output from multi-directory polyglot repositories.
- Preserve leading dot-directories (e.g., `.github/terraform/main.tf`) during path normalization.
- Preserve leading `# Copyright` comment headers before `---` and prevent 80-col image URI wrapping in Kubernetes multi-doc YAML.

## [1.5.0] - 2026-12-18
- Cross-scanner per-file PR deduplication, version-aware atomic co-upgrades (`urllib3 >= 2.0` + `requests`), native lockfile regeneration (`--sync-lockfiles`), Proposed Patch Diff Viewer in `/ui`, and live `OWASP/NodeGoat` E2E verification (5/5 `npm ci` pass).

## [1.4.0] - 2026-12-18
- Offline Pre-PR Blast Radius & Dependency Impact Analyzer (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`), default auto-draft gating (`auto_draft_min_risk: medium`), and Enterprise Control Plane UI (`/ui`).
