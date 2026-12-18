# Changelog

All notable changes to **OpenRemedy** are documented in this file.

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
