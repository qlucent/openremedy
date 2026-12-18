# Supported Domains, Scanners & Formats

OpenRemedy is **scanner-agnostic**: instead of forcing a single vendor scanner, you feed standard JSON or SARIF exports from whichever open-source or enterprise scanners you already run.

With **`--reports-dir <folder>`**, you do not even need to remember individual tool flags—OpenRemedy automatically detects every file's format and routes it to the right ingestor.

---

## Complete 7-Domain Integration Matrix

| Security Domain | Open-Source Scanners | Exact Report Format | Explicit Flag *(or `--reports-dir`)* | How OpenRemedy Remediates |
| :--- | :--- | :--- | :--- | :--- |
| **1. Packages (SCA)** | **Trivy** (`fs`), **OSV-Scanner**, **Grype**, **Dependabot/Snyk** | Trivy JSON, OSV JSON, Grype JSON, SARIF 2.1.0 | `--trivy`, `--osv`, `--grype`, `--sarif` | Deterministic manifest bumps (`requirements.txt`, `pyproject.toml`, `package.json`, `go.mod`, `pom.xml`, `build.gradle[.kts]`, `libs.versions.toml`, `.csproj`, `Directory.Packages.props`, `Cargo.toml`, `Gemfile`, `composer.json`), atomic co-upgrades, native lockfile sync, and Rollup PR batching. |
| **2. Containers** | **Trivy** (`config` / `image`), **Semgrep**, **Checkov**, **Grype** | Trivy JSON, Semgrep JSON, Checkov JSON, Grype JSON | `--trivy`, `--semgrep`, `--checkov`, `--grype` | Deterministic Dockerfile hardening (non-root `USER`, `--no-install-recommends`, `COPY` vs `ADD`, pinned base tags, `HEALTHCHECK`), cross-scanner per-file dedup, Root-Cause base-image routing, plus optional Copacetic image patching. |
| **3. Code (SAST)** | **CodeQL**, **Semgrep**, **Bandit / SpotBugs / Gosec** | SARIF 2.1.0, Semgrep JSON | `--sarif`, `--semgrep` | Deterministic Semgrep autofix / OpenRewrite recipes first, falling back to Local/Self-Hosted LLM Agent (`Ollama` / `vLLM` / OpenAI-compatible) backed by Fix-Memory RAG, `PatchPolicyGuard`, and optional PoC exploit verification. |
| **4. Cloud & IaC** | **Checkov**, **Trivy** (`config` / `aws`), **Prowler** (AWS/GCP/Azure) | Checkov JSON (incl. multi-dir), Trivy JSON, Prowler OCSF/JSON | `--checkov`, `--trivy`, `--prowler` | Comment-preserving Terraform HCL hardening (S3, RDS, EBS, EC2, KMS, ECR, EKS, ELB, Elasticsearch), anchor-free Kubernetes YAML hardening, Helm `values.yaml` hardening, and Cloud CSPM finding routing. |
| **5. API Security** | **Spectral** (`@stoplight/spectral-cli`), **Checkov** (OpenAPI), **Trivy** | Spectral JSON, Checkov JSON, SARIF 2.1.0 | `--spectral`, `--checkov`, `--sarif` | Deterministic OpenAPI 3.x / Swagger hardening: upgrades non-localhost `http://` server URLs to `https://` and injects global Bearer JWT `securitySchemes` + `security` requirements. |
| **6. CI/CD Supply Chain** | **Checkov** (GitHub Actions), **Semgrep**, **zizmor** | Checkov JSON, Semgrep JSON, SARIF 2.1.0 | `--checkov`, `--semgrep`, `--sarif` | Deterministic `.github/workflows/*.yml` hardening: enforces least-privilege `permissions: {contents: read}`, sets `persist-credentials: false` on `actions/checkout`, and replaces unsafe `pull_request_target` triggers with `pull_request`. |
| **7. Secrets** | **Gitleaks** *(auto-redacted)* | Gitleaks JSON | `--gitleaks` | Automatically scrubs raw secret values at ingestion (`[REDACTED]`), classifies cloud/private keys as `CRITICAL` (`CWE-798`), and creates safe rotation/env-var remediation items with zero secret leakage into PRs, logs, or LLM prompts. |

---

## Copy-Paste Scanner Commands (Plug & Play)

Drop all outputs into `openremedy-reports/`:

```bash
mkdir -p openremedy-reports

# Packages + Containers + IaC (Trivy)
trivy fs --format json -o openremedy-reports/trivy-fs.json .
trivy config --format json -o openremedy-reports/trivy-cfg.json .

# Packages (Google OSV-Scanner)
osv-scanner scan --format json -r . > openremedy-reports/osv.json

# Cloud / Terraform / K8s / Helm / GitHub Actions / OpenAPI (Checkov)
checkov -d . -o json --soft-fail > openremedy-reports/checkov.json

# Code SAST + Docker + CI/CD (Semgrep)
semgrep scan --config auto --json -o openremedy-reports/semgrep.json .

# Secrets (Gitleaks — raw values auto-redacted by OpenRemedy)
gitleaks detect --source . --report-format json --report-path openremedy-reports/gitleaks.json --no-git

# Cloud Posture CSPM (Prowler AWS/GCP/Azure OCSF JSON)
prowler aws -M json-ocsf -o openremedy-reports/

# API Security (Spectral OpenAPI linter JSON)
spectral lint openapi.yaml -f json -o openremedy-reports/spectral.json

# Run OpenRemedy once across ALL reports automatically!
openremedy remediate --repo . --reports-dir openremedy-reports --dry-run
```
