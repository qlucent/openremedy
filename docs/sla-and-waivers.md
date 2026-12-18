# SLA Due-Date Enforcement & Time-Bound Waivers

OpenRemedy enforces policy-driven remediation SLAs by severity and CISA KEV status, paired with **auditable, time-bound waivers** that automatically re-surface vulnerabilities the moment an exception expires.

## SLA Policy Configuration (`openremedy.yaml`)

```yaml
sla:
  kev_days: 3
  critical_days: 7
  high_days: 30
  medium_days: 90
  low_days: 180
  at_risk_threshold_pct: 0.25
  waiver_expiring_days: 7

waivers_file: ".openremedy/waivers.yaml"
```

## GitOps Waivers File

```yaml
waivers:
  - id: WVR-2026-001
    cve_or_rule_id: CVE-2024-11111
    repo_url: https://github.com/org/service
    package_name: urllib3
    reason: Mitigated at API gateway pending major framework upgrade
    approved_by: "@prodsec-lead"
    ticket_id: SEC-412
    expires_at: "2027-01-15T00:00:00Z"
```

## CLI & Control Plane API

```bash
# Register and audit waivers
openremedy waiver create --cve CVE-2024-11111 --reason "WAF mitigated" \
  --approved-by "@prodsec-lead" --ticket SEC-412 --expires-at 2027-01-15T00:00:00Z
openremedy waiver list
openremedy waiver revoke <WVR-ID>

# Generate SLA compliance report (exit code 2 on breach in CI with --fail-on-breach)
openremedy sla-report --db openremedy.db --markdown-out sla-report.md --fail-on-breach

# Apply waivers during planning or remediation (expired waivers emit warnings and resurface!)
openremedy plan --trivy trivy.json --waivers .openremedy/waivers.yaml
```

REST API & Prometheus:
- `POST /api/v1/waivers` · `GET /api/v1/waivers` · `POST /api/v1/waivers/{id}/revoke` · `GET /api/v1/sla/summary`
- Prometheus gauges: `openremedy_sla_breached_total`, `openremedy_waivers_active`, `openremedy_waivers_expiring_soon`
