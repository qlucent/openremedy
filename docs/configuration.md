# Policy-as-Code Reference (`openremedy.yaml`)

Place an `openremedy.yaml` file at the root of any repository (or pass `--config <path>` to `openremedy remediate`).

## Complete Schema Example

```yaml
# Minimum vulnerability severity to remediate: low | medium | high | critical
min_severity: high

# Maximum PRs/patches created in a single run
max_prs_per_run: 3

# Maximum feedback retry attempts per FixUnit for LLM-based fixes
max_retries: 2

# Diff size & scope guardrails enforced by PatchPolicyGuard
max_diff_lines: 250
max_changed_files: 10

# Noise reduction
skip_unfixed_packages: true
skip_unreachable: false

# Security guardrails
block_hardcoded_secrets: true
auto_assign_codeowners: true

# Glob patterns that OpenRemedy is strictly forbidden from modifying
blocked_paths:
  - ".github/workflows/**"
  - "infra/prod/**"
  - "db/migrations/**"

# Optional allowlist: when non-empty, only files matching these prefixes can be edited
allowed_file_prefixes: []

# Semver upgrade policy for package bumps: open_pr | draft_pr | suggest_only | skip
semver:
  patch: open_pr
  minor: open_pr
  major: draft_pr

# Auto-open PRs as Draft when Blast Radius risk >= threshold: low | medium | high | critical | null
# Default: medium (CRITICAL, HIGH, and MEDIUM blast-radius PRs automatically open as Draft PRs)
auto_draft_min_risk: medium

# Layered service catalog & ownership graph (OCI -> Backstage -> asset-map.yaml -> CODEOWNERS)
ownership:
  backstage_catalogs:
    - "catalog-info.yaml"
  asset_map: "asset-map.yaml"

# Ticketing & notification defaults (tokens are read from environment variables)
notifications:
  slack_webhook_env: "SLACK_WEBHOOK_URL"
  slack_channel: "#security-remediation"
  jira_url: "https://jira.example.com"
  jira_project: "SEC"
  jira_email: "appsec-bot@example.com"
  jira_token_env: "JIRA_API_TOKEN"
```

## Environment Variables

| Variable | Purpose |
| :--- | :--- |
| `GITHUB_TOKEN` | GitHub / GHE token (or use GitHub App credentials via `core/auth.py`) |
| `GITHUB_API_URL` | GitHub Enterprise API base URL (e.g. `https://ghe.example.com/api/v3`) |
| `GITLAB_TOKEN` | GitLab personal/project access token |
| `OPENREMEDY_DATABASE_URL` | PostgreSQL connection URL (`postgresql://...`) for multi-replica `serve`/`worker` |
| `OPENREMEDY_DB_PATH` | SQLite database path when `OPENREMEDY_DATABASE_URL` is unset |
| `OPENREMEDY_GITHUB_WEBHOOK_SECRET` | HMAC-SHA256 secret for `/webhooks/github` |
| `OPENREMEDY_GITLAB_WEBHOOK_TOKEN` | Secret token for `/webhooks/gitlab` |
| `OPENREMEDY_API_TOKEN` | Optional Bearer token protecting `POST /api/v1/jobs` and `POST /api/v1/prs` |
| `OPENREMEDY_CONTROL_PLANE_URL` | Optional Control Plane base URL for CLI/CI `--control-plane-url` telemetry streaming |
| `SLACK_WEBHOOK_URL` | Slack Incoming Webhook URL |
| `JIRA_API_TOKEN` | Jira API token / PAT |

## GitHub Actions: Triggering PR CI Checks

GitHub intentionally prevents pull requests opened with the default workflow `${{ secrets.GITHUB_TOKEN }}` from triggering `on: pull_request` CI workflows (to prevent recursive workflow loops).

If you want OpenRemedy PRs opened from GitHub Actions to automatically trigger your repository's PR test suite (and enable `openremedy watch-prs --self-heal` to monitor remote CI checks), authenticate `openremedy remediate --open-pr` with a **GitHub App installation token** (`GitHubAppTokenProvider` in `openremedy.core.auth` or `actions/create-github-app-token`) or a scoped fine-grained PAT stored in repository secrets.
