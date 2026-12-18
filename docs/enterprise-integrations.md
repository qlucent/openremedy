# Enterprise Plug-and-Play Integrations

OpenRemedy is designed so security and platform teams can adopt it inside existing enterprise ecosystems **without writing custom glue code** or changing their existing security scanners, SIEMs, data lakes, SSO providers, or ITSM workflows.

---

## 1. Universal Commercial Scanner Ingestion (OCSF + Declarative YAML Mappers)

Already running **Wiz**, **Qualys**, **Tenable**, **Traceable AI**, **Akamai API Security**, or **AWS Security Hub**? You do **not** need to replace them or write custom Python adapters.

### Option A: Open Cybersecurity Schema Framework (OCSF)
Drop any OCSF `Vulnerability Finding` (`2002`) or `Security Finding` (`2001`) JSON/NDJSON export into `--reports-dir` (auto-detected) or pass `--ocsf`:

```bash
openremedy remediate --repo . --ocsf ./aws-security-hub-ocsf.jsonl --dry-run
```

### Option B: Zero-Code Declarative YAML Field-Mappers
Ready-to-use mappers ship in [`examples/mappers/`](https://github.com/qlucent/openremedy/tree/main/examples/mappers):

| Vendor | Mapper File | Target Domain |
| :--- | :--- | :--- |
| **Wiz** | `examples/mappers/wiz.yaml` | `cloud` / `package` / `container` |
| **Qualys VMDR** | `examples/mappers/qualys.yaml` | `package` / `container` |
| **Tenable.io / Tenable.sc** | `examples/mappers/tenable.yaml` | `package` / `container` |
| **Traceable AI** | `examples/mappers/traceable.yaml` | `api` |
| **Akamai API Security** | `examples/mappers/akamai-api.yaml` | `api` |

```bash
openremedy remediate \
  --repo . \
  --mapper examples/mappers/wiz.yaml \
  --mapped-report ./wiz-issues.json \
  --dry-run
```

---

## 2. Pluggable Enterprise Event Sinks (SIEM, Data Lakes & Webhooks)

Rather than locking remediation data inside a local SQLite database, OpenRemedy streams **secret-redacted CloudEvents v1.0 or OCSF** events directly into your existing telemetry pipeline via `openremedy.yaml` or CLI flags:

- **Splunk HEC** (`splunk_hec`)
- **Datadog Logs** (`datadog`)
- **Elasticsearch / OpenSearch** (`elastic`)
- **HMAC-SHA256 Signed Generic Webhooks** (`generic_webhook` — Kafka REST Proxy, Cribl, AWS EventBridge)
- **Date-Partitioned NDJSON (`dt=YYYY-MM-DD/events.jsonl`)** (`ndjson_file` — ready for S3, GCS, Snowflake, or BigQuery loaders)

```yaml
# openremedy.yaml
sinks:
  - type: splunk_hec
    url: https://splunk.corp.local:8088/services/collector/event
    token_env: SPLUNK_HEC_TOKEN
    format: ocsf
  - type: generic_webhook
    url: https://events.corp.local/openremedy
    hmac_secret_env: OPENREMEDY_HMAC_SECRET
    format: cloudevents
  - type: ndjson_file
    path: /mnt/security-lake/openremedy
    format: ocsf
```

Or directly via CLI:

```bash
openremedy remediate --repo . --reports-dir ./reports \
  --event-sink-url https://splunk.corp.local:8088/services/collector/event \
  --event-sink-preset splunk_hec \
  --ndjson-sink ./lake-events \
  --event-format ocsf
```

---

## 3. Enterprise SSO / OIDC Proxy RBAC & Immutable Audit Trail

When deploying the Control Plane (`openremedy serve`) behind **Okta, Azure AD / Entra ID, PingFederate, oauth2-proxy, or Envoy**, OpenRemedy supports zero-config reverse-proxy RBAC with three roles:

| Role | Permissions |
| :--- | :--- |
| **`viewer`** | Read-only access to `/ui`, PRs, campaigns, waivers, SLA reports, and `/api/v1/audit` |
| **`operator`** | Trigger scans/jobs, advance/pause/resume campaigns, create waivers |
| **`admin`** | Full access including aborting campaigns and revoking waivers |

Configure via environment variables:

```bash
export OPENREMEDY_OIDC_ENABLED=true
export OPENREMEDY_OIDC_ADMIN_GROUPS="prodsec-admins,secops-leads"
export OPENREMEDY_OIDC_OPERATOR_GROUPS="appsec-engineers,platform-sre"
export OPENREMEDY_OIDC_DEFAULT_ROLE="viewer"
```

Every mutating API request is recorded in the persistent **`audit_events`** table (both SQLite and PostgreSQL) and queryable via:

```bash
curl -H "Authorization: Bearer $OPENREMEDY_API_TOKEN" \
  http://127.0.0.1:8080/api/v1/audit?limit=100
```

---

## 4. Enterprise ITSM & ChatOps Connectors

Alongside **Jira** and **Slack**, OpenRemedy includes built-in connectors for:

- **Microsoft Teams** — Adaptive Card v1.4 remediation summaries (`TEAMS_WEBHOOK_URL`)
- **ServiceNow Table API** — Automated `incident` or `change_request` creation for `CRITICAL`/`HIGH` findings (`SERVICENOW_URL`, `SERVICENOW_API_TOKEN`)
- **PagerDuty Events API v2** — Escalation alerts for `CRITICAL` and CISA KEV vulnerabilities (`PAGERDUTY_ROUTING_KEY`)

```yaml
# openremedy.yaml
notifications:
  teams_webhook_env: TEAMS_WEBHOOK_URL
  servicenow_url: https://corp.service-now.com
  servicenow_table: incident
  servicenow_group: ProdSec-Remediation
  servicenow_token_env: SERVICENOW_API_TOKEN
  pagerduty_routing_key_env: PAGERDUTY_ROUTING_KEY
```

---

## 5. Corporate Proxy, Custom Root CA & Pre-Flight `openremedy doctor`

Enterprise networks with SSL-inspecting proxies, private Root CAs, and internal package mirrors (Artifactory/Nexus) work out of the box via the `network:` block in `openremedy.yaml`:

```yaml
# openremedy.yaml
network:
  http_proxy: http://proxy.corp.local:8080
  https_proxy: http://proxy.corp.local:8443
  no_proxy: localhost,127.0.0.1,.corp.local
  ca_bundle_path: /etc/ssl/certs/corp-root-ca.pem
  private_registries:
    pypi_index_url: https://artifactory.corp.local/api/pypi/simple
    npm_registry: https://artifactory.corp.local/api/npm/npm-virtual/
    goproxy: https://artifactory.corp.local/api/go/go-virtual
```

OpenRemedy propagates `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, and private registry variables into all sandbox verification subprocesses.

Validate your entire environment before running a single scan:

```bash
openremedy doctor --repo . --llm-base-url http://ollama.internal:11434/v1 --json-out doctor.json
```

---

## 6. Zero-Touch Org Onboarding & Shadow / Audit-Only Rollout Mode

### Step 1: Auto-Discover Your GitHub Org or GitLab Group
Enumerate all active repositories (skipping archived repos and forks), auto-classify staging/sandbox/dev repos as **Wave-0 Canary** targets, and generate a ready-to-run `fleet-campaign.yaml`:

```bash
openremedy discover --github-org your-org --canary-count 2 --wave-size 10 --out fleet-campaign.yaml
# or GitLab Group:
openremedy discover --gitlab-group platform-eng --gitlab-url https://gitlab.corp.local --out fleet-campaign.yaml
```

### Step 2: Run in Audit-Only `--shadow-mode` First
Before opening a single Pull Request in production, run OpenRemedy in **`--shadow-mode`**:

```bash
openremedy remediate \
  --repo . \
  --reports-dir ./openremedy-reports \
  --shadow-mode \
  --shadow-report ./shadow-readiness.md
```

**Audit-Only Guarantee:**
- Generates patches and runs full sandbox verification + Blast Radius analysis.
- Opens **0 PRs**, pushes **0 remote branches**, and sends **0 ITSM/ChatOps alerts**.
- Outputs an executive **`shadow-readiness.md`** report for ProdSec and Engineering leadership showing exact verification pass rates, projected Ready vs. Auto-Draft PRs, Blast Radius distribution, and CVEs cleared—so teams can switch to live PR mode with full confidence.
