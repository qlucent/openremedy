<div align="center">

# OpenRemedy

**Scanner-agnostic, verification-gated End-to-End (E2E) vulnerability remediation control plane**  
*Packages (SCA) · Containers · Code (SAST) · Cloud & IaC · API Security · CI/CD Supply Chain · Secrets*

[![Live Playground](https://img.shields.io/badge/Live_Playground-Zero_Retention-0ea5e9.svg)](https://qlucent.github.io/openremedy/playground/)
[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/qlucent/openremedy)
[![Docs](https://img.shields.io/badge/Docs-qlucent.github.io%2Fopenremedy-2563eb.svg)](https://qlucent.github.io/openremedy/)
[![CI](https://github.com/qlucent/openremedy/actions/workflows/ci.yml/badge.svg)](https://github.com/qlucent/openremedy/actions/workflows/ci.yml)
[![Live Benchmarks](https://github.com/qlucent/openremedy/actions/workflows/benchmark-live.yml/badge.svg)](https://github.com/qlucent/openremedy/actions/workflows/benchmark-live.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)
[![License](https://img.shields.io/badge/License-Apache_2.0-green.svg)](LICENSE)

[**Try Live Playground (Zero Retention)**](https://qlucent.github.io/openremedy/playground/) · [**Documentation Site**](https://qlucent.github.io/openremedy/) · [Plug & Play Setup](https://qlucent.github.io/openremedy/getting-started/) · [Domains & Scanners](https://qlucent.github.io/openremedy/domains-and-scanners/) · [Architecture](#architecture--end-to-end-flow) · [Benchmarks](#benchmarks--real-world-evaluation)

</div>

---

## Try OpenRemedy Live (Zero Setup, Zero Retention)

| Way to Try | Works With | Data Retention | Launch |
| :--- | :--- | :--- | :--- |
| **1. Browser Playground (GitHub Pages)** | Any public GitHub repo URL (live **OSV.dev** CVEs + Dockerfile/GHA checks) OR private local Trivy/SARIF JSON drop | **0%** — browser RAM only; close tab to wipe | [**Launch Live Playground →**](https://qlucent.github.io/openremedy/playground/) |
| **2. Full Sandbox (GitHub Codespaces)** | Complete Python backend + real scanners + sandbox build/test verification + Control Plane UI | **0%** — ephemeral private container destroyed on close | [**Open in Codespaces →**](https://codespaces.new/qlucent/openremedy) |
| **3. 1-Line Ephemeral Docker (Enterprise)** | Private / internal repos behind corporate firewalls | **0%** — `docker run --rm` wipes container on exit | `docker run --rm -p 8080:8080 ghcr.io/qlucent/openremedy:latest serve --host 0.0.0.0 --port 8080 --with-worker` |

---

## Why OpenRemedy?

Security teams already have plenty of scanners (**Trivy, CodeQL, Semgrep, Anchore Grype, Checkov**), yet patching vulnerabilities at scale remains manual. **OpenRemedy** closes the scan-to-PR gap safely:

1. **Reduces noise first** — deduplicates overlapping scanners, analyzes static import & `govulncheck` call-graph **reachability**, suppresses `not_affected`/`fixed` CVEs via **OpenVEX / CycloneDX VEX**, and prioritizes by severity, KEV, EPSS, runtime exposure, and service ownership.
2. **Deterministic before AI** — handles mechanical upgrades (Maven parent POM `<properties>`, `pyproject.toml`, Node/pnpm monorepo workspace overrides, `go.mod`, Dockerfiles, Terraform, Kubernetes, Semgrep autofix, OpenRewrite, Copacetic) with zero LLM calls, escalating only complex SAST or breaking fixes to a **workspace-jailed LLM agent** (local Ollama/vLLM or API).
3. **Verifies before every PR** — runs secret/PII redaction, anti-cheat diff checks, isolated build/test sandboxes (with private mirror & custom CA support), optional **PoC-first exploit verification**, and pre/post regression deltas, then attaches an **in-toto Statement v1** proof-of-closure attestation.
4. **Operates & learns end-to-end** — executes queued jobs via background workers with short-lived **GitHub App installation tokens**, monitors remote PR CI checks (`watch-prs`), routes tickets/SLA alerts to **Jira & Slack**, turns human PR rejections into durable **OpenVEX** statements, and feeds **Fix-Memory RAG** + **SFT / DPO / RLVR** fine-tuning exports.

---

## Architecture & End-to-End Flow

<p align="center">
  <img src="docs/screenshots/architecture-landscape.svg" alt="OpenRemedy Landscape End-to-End Remediation Architecture" width="100%" />
</p>

<details>
<summary><strong>End-to-End Module Map</strong> (click to expand)</summary>

| Stage | Modules | Responsibility |
| :--- | :--- | :--- |
| **1. Ingest & Triage** | `plugins/scanners/{sarif,trivy,semgrep,grype,checkov,gitleaks,prowler,spectral,ocsf}.py`<br>`core/{reachability,vex,ownership,config,codeowners,grouper}.py` | Normalizes 8-domain findings (including YAML commercial mappers for Wiz, Qualys, Tenable, Traceable, Akamai), computes AST & `govulncheck` reachability, applies OpenVEX/CycloneDX VEX suppression, resolves OCI/Backstage/asset-map/CODEOWNERS ownership, and groups findings into 1 `FixUnit` per PR. |
| **2. Router & Blast Guard** | `core/{crown_jewels,impact,dep_graph,campaigns}.py` | Tags Tier-0/Tier-1 Crown Jewels, performs offline reverse-dependency & peer conflict analysis (`ImpactAnalyzer`), enforces mandatory Auto-Draft gating (`auto_draft_min_risk: medium`), and orchestrates canary-first Fleet Campaigns. |
| **3. Layered Fixers** | `plugins/fixers/{deterministic,dockerfile,iac,semgrep_autofix,openrewrite,renovate,copacetic,llm_agent}.py`<br>`core/redactor.py` | Runs deterministic & AST fixers first across 9 package ecosystems, Dockerfiles, Terraform, K8s, OpenAPI, and GitHub Actions with **0 GPUs**. Scrubs secrets/PII before invoking the workspace-jailed multi-turn LLM agent enriched by `FixMemoryStore`. |
| **4. Verify & Attest** | `core/{policy,verifier,poc_verifier}.py`<br>`plugins/sandboxes/{local,docker,kubernetes}.py`<br>`telemetry/attestation.py` | Enforces anti-cheat & secret-leak diff policies, executes build/test/rescan in isolated sandboxes with custom CA & private mirrors, validates PoC exploit mitigation, blocks regressions, and emits `in-toto` Statement v1 attestations. |
| **5. Deliver, Control Plane & Learn** | `plugins/scm/{github,gitlab,local_git}.py`, `server/{app,store,ui,worker}.py`<br>`core/{reports,ci_watcher,sla}.py`, `telemetry/{trajectory,memory,feedback}.py` | Opens Shadow/Draft/Live PRs with embedded Mermaid blast-radius diagrams, serves the Enterprise Control Plane UI + embedded worker + custom PDF/MD/CSV/JSON reports, syncs human PR outcomes into Fix-Memory RAG & OpenVEX, and exports SFT/DPO/RLVR datasets. |

</details>

---

## Enterprise Control Plane UI & Live Playground

Launch the full Control Plane locally with **`openremedy serve --with-worker`** (`http://127.0.0.1:8080/ui`), or test **immediately with zero setup and zero retention** in the [**Live Browser Playground**](https://qlucent.github.io/openremedy/playground/).

### 1. C-Level Exec View (Crown Jewels, Velocity & Toxic Combinations)
Real-time executive intelligence beyond BAU vulnerability counts: **Crown Jewel Posture**, **MTTVP vs. Engineering Review Wait** (`Automated Patch Generation`, `Engineering Review / Merge Wait`, `PR Merge Approval Rate`, `Noisy Findings Eliminated`), per-team open PR wait bottlenecks (excluding unpushed Shadow Previews), **Risk-Acceptance Debt Ledger**, and **Toxic Combinations Spotlight**.

<p align="center">
  <img src="docs/screenshots/ciso-command-center.png" alt="OpenRemedy C-Level Exec View" width="100%" />
</p>

### 2. Factory-Style Isometric Dependency & Blast-Radius Graph
Before any developer merges a remediation PR, inspect the **4-stage architectural blast-radius flow** (`Light Isometric` & `Dark Factory` themes), selective Fleet Flow expand/collapse, syntax-highlighted **Draft PR Diff**, **Impact & Co-Fixes**, and copyable **Mermaid Evidence** (automatically embedded in every opened PR).

<p align="center">
  <img src="docs/screenshots/dependency-graph.png" alt="OpenRemedy Isometric Dependency and Blast-Radius Graph" width="100%" />
</p>

### 3. War Room, Fleet Campaigns, Connectors & Custom Reports

| Dedicated War Room (Live CVE & Zero-Day Search) | Interactive Fleet Campaigns (Canary Waves & Shadow/Draft/Live Modes) |
| :---: | :---: |
| <img src="docs/screenshots/war-room.png" alt="OpenRemedy War Room CVE Search" width="100%" /> | <img src="docs/screenshots/fleet-campaigns.png" alt="OpenRemedy Fleet Campaigns" width="100%" /> |
| **Zero-Code Enterprise Connectors UI** | **Operations Reports Center & Custom Report Builder** |
| <img src="docs/screenshots/connectors.png" alt="OpenRemedy Zero-Code Connectors" width="100%" /> | <img src="docs/screenshots/reports-center.png" alt="OpenRemedy Reports Center" width="100%" /> |

### 4. Zero-Retention Live Browser Playground (Try on Your Own Repo in 5 Seconds)
Visit [**qlucent.github.io/openremedy/playground/**](https://qlucent.github.io/openremedy/playground/) to evaluate OpenRemedy directly in your browser with **zero installation, zero backend, zero cookies, and zero data retention**:
- **Public GitHub Repositories:** Paste any public GitHub repo URL (e.g. `qlucent/openremedy-demo-app`, `OWASP/NodeGoat`) to run real-time **OSV.dev** CVE detection, Dockerfile & GitHub Actions hardening checks, blast-radius patch diffs, Dependency Graph, War Room, and Printable PDF / Markdown / CSV reports.
- **Private Repositories (Zero Upload):** Click **Drop / Upload Local Scan JSON** to load your own Trivy or SARIF file privately in browser memory (`FileReader`) — zero bytes leave your machine, and closing the tab (or clicking **Wipe Session**) clears 100% of session state.

<p align="center">
  <img src="docs/screenshots/live-playground.png" alt="OpenRemedy Live Zero-Retention Browser Playground" width="100%" />
</p>

---

## Capabilities at a Glance

### Domain & Fixer Matrix

| Security Domain | Supported Scanners | Deterministic / AST Fixers (0 GPUs) | Agentic Fallback |
| :--- | :--- | :--- | :--- |
| **Packages (SCA)** | Trivy, Grype, SARIF | Direct bumps + lockfile/monorepo support across **9 ecosystems**: Python (`requirements.txt`, `pyproject.toml`), Node (`package.json`, `package-lock.json`, workspaces), Java (`pom.xml` parent `<properties>`, `build.gradle[.kts]`), Go (`go.mod`), Rust (`Cargo.toml`/`Cargo.lock`), Ruby (`Gemfile`/`Gemfile.lock`), PHP (`composer.json`), .NET (`*.csproj`), Renovate | Breaking major upgrades & migrations |
| **Containers** | Trivy, Grype, Checkov | `DockerfileFixer` (`DS-0002`/`CKV_DOCKER_3` non-root `USER`, `DS-0005`/`CKV_DOCKER_4` `ADD`→`COPY`, `DS-0010` `sudo`, `DS-0026`/`CKV_DOCKER_2` `HEALTHCHECK`, `DS-0029` `--no-install-recommends`), Renovate, Project Copacetic (`copa`) | Multi-stage Dockerfile refactors |
| **Code (SAST)** | CodeQL SARIF, Semgrep JSON/SARIF | Byte-offset `SemgrepAutofixFixer`, `OpenRewriteFixer` (Java/Maven recipes) | Workspace-jailed multi-turn `LLMAgentFixer` + Fix-Memory RAG + `PoCVerifier` |
| **Infrastructure-as-Code** | Checkov JSON, Trivy Config | Structural `IaCHardeningFixer` (Terraform HCL block injection for S3/EC2/RDS/KMS/ECR/EKS/ELB/ES, multi-doc Kubernetes YAML `securityContext`/capabilities/probes/limits) | Complex HCL/YAML refactors |

### Security, Auth & Governance Guardrails

| Guardrail | Implementation |
| :--- | :--- |
| **Zero-PAT Auth & Secrets** | `SecretProvider` abstraction (`EnvSecretProvider`, traversal-safe `FileSecretProvider` for K8s/Vault CSI mounts) + RS256 **GitHub App** short-lived installation token minting (`core/auth.py`). |
| **Secret & PII Redaction** | Pre-LLM, pre-telemetry, and remote-CI-log scrubbing of AWS/GitHub/GitLab/Slack/GCP keys, PEM private keys, JWTs, DB URL passwords, inline secrets, and emails (`core/redactor.py`). |
| **Anti-Cheat & PoC Guard** | Blocks `# nosec`, `// lgtm`, `nosemgrep`, `@SuppressWarnings`, `.trivyignore`, deleted test assertions, CI edits, hardcoded secrets, `[REDACTED:...]` corruption, and unsafe/egress PoC scripts (`core/policy.py`, `core/poc_verifier.py`). |
| **Hardened Sandboxes** | `DockerSandbox` (`--cap-drop=ALL`, `--network=none` for SAST, CPU/RAM/PID limits) and `KubernetesSandbox` (`batch/v1` Jobs with `runAsNonRoot`, `automountServiceAccountToken: false`, `drop: ["ALL"]`), both supporting custom CA bundles and private mirrors (`PIP_INDEX_URL`, `NPM_CONFIG_REGISTRY`, `GOPROXY`). |
| **Blast Radius & Impact Analysis** | Offline pre-PR `ImpactAnalyzer` (`core/impact.py`) inspects lockfile reverse-dependency chains, peer/sibling version conflicts (e.g., `requests < 2.31` vs `urllib3 2.x`), AST/import call-sites + 2-hop downstream modules, modified SAST symbols/callers/tests, Dockerfile/Kubernetes/Terraform runtime side-effects, and Backstage service consumers — embedding a tailored **Pre-Merge Checklist** into every PR and auto-drafting `CRITICAL`/`HIGH`/`MEDIUM` risk PRs by default (`auto_draft_min_risk: medium`). |
| **Proof-of-Closure** | Emits **in-toto Statement v1** JSON attestations with SHA-256 pre-finding & patch-diff digests, optional PoC verification evidence, and DSSE HMAC-SHA256 signing (`telemetry/attestation.py`). |

---

## Quick Start

### 1. Install

```bash
pip install -e ".[dev,server]"   # Python 3.11+
```

### 2. Plan with Reachability & VEX Filtering (Zero GPUs)

```bash
# Preview deduplicated, reachability-analyzed, VEX-filtered remediation plan
openremedy plan \
  --repo ./benchmarks/python-pkg-cve \
  --trivy ./benchmarks/python-pkg-cve/trivy.json \
  --vex ./benchmarks/python-pkg-cve/vex.openvex.json \
  --analyze-reachability

# Run verification-gated remediation in dry-run mode
openremedy remediate \
  --repo ./benchmarks/java-maven-cve \
  --trivy ./benchmarks/java-maven-cve/trivy.json \
  --sandbox local \
  --dry-run \
  --summary-out summary.md
```

### 3. Run SAST Remediation with Local Ollama or vLLM

```bash
openremedy remediate \
  --repo ./benchmarks/python-sast-sqli \
  --sarif ./benchmarks/python-sast-sqli/codeql.sarif \
  --enable-llm \
  --llm-base-url http://127.0.0.1:11434/v1 \
  --llm-model qwen3.5:4b \
  --llm-reasoning-effort none \
  --agent-mode auto \
  --sandbox local \
  --dry-run
```

### 4. Self-Host the Control Plane, Dashboard (`/ui`) & Workers

```bash
# Local single-node (SQLite + Embedded Background Worker)
openremedy serve --host 127.0.0.1 --port 8080 --db openremedy.db --with-worker
# Open http://127.0.0.1:8080/ui for C-Level Exec View, War Room, Dependency Graph, Campaigns, Connectors & Reports

# 1-Line Ephemeral Docker (zero local install — wipes on exit)
docker run --rm -p 8080:8080 ghcr.io/qlucent/openremedy:latest \
  serve --host 0.0.0.0 --port 8080 --with-worker

# Multi-replica Docker Compose (PostgreSQL + API + Worker + Prometheus + optional demo webhook sink)
docker compose --profile demo up --build --scale openremedy-worker=2

# Kubernetes Helm Chart (hardened non-root, drop ALL capabilities)
helm upgrade --install openremedy ./charts/openremedy -n openremedy --create-namespace
```

---

## Policy-as-Code

Place an `openremedy.yaml` in your repository root (or pass `--config <path>`):

```yaml
min_severity: high
max_prs_per_run: 3
max_retries: 2
max_diff_lines: 200
skip_unfixed_packages: true
skip_unreachable: false
auto_assign_codeowners: true

blocked_paths:
  - ".github/workflows/**"
  - "infra/prod/**"

semver:
  patch: open_pr
  minor: open_pr
  major: draft_pr

ownership:
  backstage_catalogs: ["catalog-info.yaml"]
  asset_map: "asset-map.yaml"

notifications:
  slack_webhook_env: "SLACK_WEBHOOK_URL"
  slack_channel: "#security-remediation"
  jira_url: "https://jira.example.com"
  jira_project: "SEC"
  jira_token_env: "JIRA_API_TOKEN"
```

---

## CI/CD Pipeline Harness

OpenRemedy runs unattended on schedules or post-scan triggers across any CI/CD system with zero server infrastructure required:

<details>
<summary><strong>GitHub Actions & GitHub Enterprise (Scheduled / Post-Scan)</strong></summary>

```yaml
name: Scheduled Security Remediation
on:
  schedule:
    - cron: "0 2 * * 1" # Weekly Monday 02:00 UTC
  workflow_dispatch:

jobs:
  remediate:
    uses: qlucent/openremedy/.github/workflows/reusable-remediate.yml@main
    with:
      trivy-report: trivy.json
      sarif-report: codeql.sarif
      checkov-report: checkov.json
      open-pr: true
      max-prs: "3"
```

</details>

<details>
<summary><strong>GitLab CI (<code>include:</code> Template)</strong></summary>

```yaml
include:
  - remote: "https://raw.githubusercontent.com/qlucent/openremedy/main/ci/gitlab-remediate.yml"

security-remediate:
  extends: .openremedy_remediate
  variables:
    OPENREMEDY_TRIVY_REPORT: "trivy.json"
    OPENREMEDY_DRY_RUN: "false"
```

</details>

<details>
<summary><strong>Harness CI / Jenkins / Argo Workflows (Containerized Step)</strong></summary>

```bash
docker run --rm -v "$PWD:/workspace" \
  -e GITHUB_TOKEN="$GITHUB_TOKEN" \
  -e GITHUB_API_URL="https://ghe.example.com/api/v3" \
  ghcr.io/qlucent/openremedy:latest remediate \
    --repo /workspace \
    --trivy /workspace/trivy.json \
    --config /workspace/openremedy.yaml \
    --github-repo example-org/example-service \
    --open-pr \
    --summary-out /workspace/openremedy-summary.md
```

</details>

---

## Benchmarks & Real-World Evaluation

OpenRemedy supports **three complementary benchmarking tiers**:

1. **Built-in 11-Fixture Multi-Language Suite (`openremedy eval`)** — fast, deterministic, reproducible unit & local-LLM evaluation across Java, Python, Node.js, Go, Docker, Terraform, and Kubernetes.
2. **Real-Scanner Live OSS Replay (`openremedy benchmark-live`)** — clones real vulnerable OSS repositories (`bridgecrewio/terragoat`, `madhuakula/kubernetes-goat`, `pygoat`, `dvna`, `webgoat` defined in [benchmarks/live-targets.yaml](benchmarks/live-targets.yaml)), runs real **Trivy / Checkov / Semgrep** pre-scans, applies verified OpenRemedy patches, and computes the real post-scan elimination delta (also automated weekly via [.github/workflows/benchmark-live.yml](.github/workflows/benchmark-live.yml)).
3. **Industry CVE Benchmarking (`openremedy eval-patcheval`)** — loads **PatchEval-Verified** CVE manifests, runs OpenRemedy's LLM agent with `PatchPolicyGuard` + `PoCVerifier`, and exports standard predictions JSONL.

```bash
# 1. Built-in 11-fixture evaluation & comparison
openremedy eval --benchmarks-dir ./benchmarks --sandbox local --json-out base.json
openremedy eval --benchmarks-dir ./benchmarks --sandbox local --enable-llm \
  --llm-base-url http://127.0.0.1:11434/v1 --llm-model gemma4:e2b --llm-reasoning-effort none --json-out gemma.json
openremedy eval-compare base.json gemma.json

# 2. Real-scanner live OSS replay (requires local trivy / checkov / semgrep)
openremedy benchmark-live --targets benchmarks/live-targets.yaml --target terragoat --target kubernetes-goat \
  --markdown-out live-scorecard.md

# 3. PatchEval-Verified industry CVE evaluation
openremedy eval-patcheval --manifest patcheval.jsonl --workspaces-dir ./workspaces \
  --llm-base-url http://127.0.0.1:11434/v1 --llm-model qwen3.5:4b --predictions-out predictions.jsonl
```

<details open>
<summary><strong>Real-Scanner Live OSS Scorecard (Zero-GPU Deterministic, GitHub Actions)</strong></summary>

Measured live with real **Trivy** (`v0.77.0`), **Checkov**, **Semgrep**, and **`govulncheck`** pre/post scans against upstream vulnerable repositories via `openremedy benchmark-live` ([workflow](.github/workflows/benchmark-live.yml)):

| Upstream Target | Domain | Live Scanner(s) | Pre-Scan | Post-Scan | Eliminated | Reduction | Verified Patches | Time |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `OWASP/NodeGoat` | Node.js SCA | Trivy | 98 | 5 | **93** | **94.9%** | 30 | 6.72s |
| `OWASP/railsgoat` | Ruby SCA | Trivy | 140 | 8 | **132** | **94.3%** | 22 | 2.83s |
| `Contrast-Security-OSS/go-test-bench` | Go SCA + Reachability | Trivy + `govulncheck` | 69 | 4 | **65** | **94.2%** | 11 | 33.77s |
| `adeyosemanputra/pygoat` | Python SCA + Docker | Trivy | 555 | 33 | **522** | **94.1%** | 88 | 14.96s |
| `madhuakula/kubernetes-goat` | Kubernetes IaC | Checkov | 303 | 104 | **199** | **65.7%** | 14 | 11.60s |
| `bridgecrewio/terragoat` | Terraform IaC + Docker | Checkov | 221 | 132 | **89** | **40.3%** | 10 | 14.28s |
| `adeyosemanputra/pygoat` *(Docker/K8s)* | Dockerfile & K8s Config | Trivy (`config`) | 28 | 17 | **11** | **39.3%** | 10 | 2.54s |
| `adeyosemanputra/pygoat` *(SAST)* | Python Code (SAST) | Semgrep | 91 | 63 | **28** | **30.8%** | 28 | 10.77s |
| **Total (8 Real Targets)** | **SCA · IaC · Docker · SAST** | **Trivy · Checkov · Semgrep · `govulncheck`** | **1,505** | **366** | **1,139** | **75.7%** | **213** | **97.47s** |

</details>

<details>
<summary><strong>PoC-Verified CVE Scorecard (<code>eval-patcheval</code>, Local Ollama CPU)</strong></summary>

Single-shot patching evaluated with `PatchPolicyGuard` + `PoCVerifier` (exploit must reproduce pre-patch and be blocked post-patch without breaking normal inputs):

| CVE Task | CWE | Policy Guard | Ollama `qwen3.5:4b` (PoC) | Ollama `gemma4:e2b` (PoC) |
| :--- | :--- | :---: | :---: | :---: |
| SQL Injection (`db.py`) | `CWE-89` | PASS | **PASS** (79.3s) | **PASS** (46.5s) |
| Unsafe YAML (`loader.py`) | `CWE-502` | PASS | **PASS** (47.0s) | **PASS** (27.5s) |
| Path Traversal (`files.py`) | `CWE-22` | PASS | FAIL *(missed `.resolve()` on base)* | **PASS** (39.8s) |
| Command Injection (`runner.py`) | `CWE-78` | PASS | FAIL *(invalid `args=` kwarg)* | FAIL *(shell built-in on Windows)* |
| **PoC-Verified Pass Rate** | — | **100% (4/4)** | **50.0% (2/4)** | **75.0% (3/4)** |

</details>

<details>
<summary><strong>Reproducible Local Ollama Scorecard (11 Built-in Fixtures)</strong></summary>

| Benchmark | Domain | Strategy | `deterministic-only` | Ollama `qwen3.5:4b` | Ollama `gemma4:e2b` |
| :--- | :--- | :--- | :---: | :---: | :---: |
| `docker-container-cve` | Container | `dockerfile_fix` *(DS002)* | **1/1** (0.16s) | **1/1** (0.20s) | **1/1** (0.17s) |
| `terraform-iac-s3` | IaC | `iac_fix` *(3 checks → 1 PR)* | **1/1** (0.14s) | **1/1** (0.14s) | **1/1** (0.14s) |
| `k8s-iac-pod` | IaC | `iac_fix` *(4 checks → 1 PR)* | **1/1** (0.19s) | **1/1** (0.19s) | **1/1** (0.19s) |
| `go-mod-cve` | Package | `deterministic_bump` | **1/1** (0.12s) | **1/1** (0.14s) | **1/1** (0.17s) |
| `java-maven-cve` | Package | `deterministic_bump` *(2 PRs)* | **2/2** (0.34s) | **2/2** (0.48s) | **2/2** (0.44s) |
| `node-express-cve` | Package | `deterministic_bump` *(2 PRs)* | **2/2** (0.33s) | **2/2** (0.39s) | **2/2** (0.41s) |
| `python-pkg-cve` | Package | `deterministic_bump` *(2 PRs)* | **2/2** (0.36s) | **2/2** (0.52s) | **2/2** (0.45s) |
| `python-sast-sqli` | Code (`CWE-89`) | `llm_agent` | *skipped* | **1/1** (57.75s) | **1/1** (26.03s) |
| `java-sast-sqli` | Code (`CWE-89`) | `llm_agent` | *skipped* | **1/1** (58.45s) | **1/1** (31.55s) |
| `node-sast-xss` | Code (`CWE-79`) | `llm_agent` | *skipped* | **1/1** (52.77s) | **1/1** (46.30s, retry #2) |
| `go-sast-traversal` | Code (`CWE-22`) | `llm_agent` | *skipped* | **1/1** (74.47s) | **1/1** (59.02s) |
| **Attempted Pass Rate** | — | — | **100.0% (10/10)** | **100.0% (14/14)** | **100.0% (14/14)** |

</details>

> [!TIP]
> **Local Dev vs. Production Sizing:** Deterministic package, Dockerfile, and IaC fixes verify in **0.12–0.52s** with zero GPU cost. Small laptop models (`gemma4:e2b`, `qwen3.5:4b`) work well for local development in `--agent-mode auto`, while production PR pipelines perform best with **24B–30B+ coding models** (e.g., `Qwen3-Coder-30B-A3B` or `Devstral 24B` on vLLM) paired with full compiler/test verification inside `DockerSandbox` or `KubernetesSandbox`.

---

## Live Public End-to-End Integration

Four public repositories validate the entire live remediation, real build/test verification, Blast Radius Draft gating, and fine-tune/RAG telemetry loop on GitHub Actions with **zero mocked scanners**:

1. **Famous Polyglot Microservices — [qlucent/openremedy-eval-online-boutique](https://github.com/qlucent/openremedy-eval-online-boutique)** *(snapshot of `GoogleCloudPlatform/microservices-demo`, 21k+ stars — 12 microservices across Go, Python, Java/Gradle, C#/.NET, Node.js, K8s & Terraform)*:
   - Real **Trivy (`fs` + `config`), Checkov (multi-dir JSON), and Semgrep** detected 160 findings collapsed into 19 deduplicated `FixUnit`s.
   - Opened **6 cross-scanner deduplicated Draft PRs (`#1`–`#6`)** across Python (`recommendationservice`, `loadgenerator`), Go (`frontend`, `productcatalogservice`), C#/.NET (`cartservice`), and Java (`adservice`) Dockerfiles (`HIGH` Blast Risk auto-drafted due to Kubernetes manifest consumers; 6/6 syntax verified).
   - **Fine-Tune & RAG Telemetry Verified:** Logged **8 trajectories** (`6` verified passes + `2` recorded failures — including `PatchPolicyGuard` blocking an oversized 416-line K8s manifest diff on `release/kubernetes-manifests.yaml` as a negative RLVR reward `-1.0`), populated **6 redacted `FixMemoryStore` RAG entries**, and exported **`SFT=6`**, **`RLVR=7`** datasets.

2. **Famous Java / Spring Boot Application — [qlucent/openremedy-eval-webgoat](https://github.com/qlucent/openremedy-eval-webgoat)** *(snapshot of `WebGoat/WebGoat`, 9.5k+ stars — Java 25 / Spring Boot 4 / Maven)*:
   - Real **Trivy (`fs` + `config`)** + **OpenRemedy** resolved the Maven `<properties>` indirection (`<xstream.version>1.4.5</xstream.version>` → `1.4.21`) in a surgical 1-line PR ([`#10`](https://github.com/qlucent/openremedy-eval-webgoat/pull/10)) clearing **23 CVEs (13 CWEs)**.
   - **Real JUnit 5 Verification:** Executed `./mvnw test` directly on the PR branch — **136/136 tests passed (0 failures, 0 errors)**. Logged trajectory, redacted `FixMemoryStore` RAG entry, and exported `SFT=1`, `RLVR=1`.

3. **Real-World Node.js App — [qlucent/openremedy-eval-nodegoat](https://github.com/qlucent/openremedy-eval-nodegoat)** *(snapshot of `OWASP/NodeGoat`)*:
   - Ran real **Trivy (`fs` + `config`), Checkov, and Semgrep** → **OpenRemedy** (`--open-pr --sync-lockfiles`) → real **GitHub PRs (`#1`–`#5`)** with native `npm install --package-lock-only` SHA-512 lockfile regeneration, cross-scanner `Dockerfile` deduplication, and automatic Blast Radius Draft gating:

   | PR | Package Upgrade | Blast Risk | Draft PR | Peer / Lockfile Impact Detected | `npm ci` Check | `node -c` |
   | :--- | :--- | :---: | :---: | :--- | :---: | :---: |
   | `#1` | `tar → 8.0.2` | `CRITICAL` | Yes | Transitive major jump + parent dep conflicts | **PASS** | **PASS** |
   | `#2` | `underscore → 1.13.8` | `MEDIUM` | Yes | Direct minor jump + JS call-sites | **PASS** | **PASS** |
   | `#3` | `set-value → 4.0.1` | `CRITICAL` | Yes | `cache-base` & `union-value` peer conflicts | **PASS** | **PASS** |
   | `#4` | `proxy-addr → 2.0.8` | `LOW` | No | Patch bump (opened Ready-for-Review) | **PASS** | **PASS** |
   | `#5` | `bson → 1.1.4` | `MEDIUM` | Yes | Transitive minor jump | **PASS** | **PASS** |

4. **Full Multi-Domain Playground — [qlucent/openremedy-demo-app](https://github.com/qlucent/openremedy-demo-app)**:
   - Runs live **Trivy**, **Checkov**, **Semgrep**, and **CodeQL** against Python (`requirements.txt`, `app/loader.py`), Node.js (`web/package.json`), `Dockerfile`, Terraform (`infra/main.tf`), and Kubernetes (`k8s/deployment.yaml`), plus Backstage `catalog-info.yaml` ownership routing, live Jira (`DEMO-1`..`DEMO-8`) & Slack summaries, `watch-prs`, and closed-loop `sync-feedback --vex-out` (PR `#1` merged → `FixMemoryStore`; PR `#3` closed → OpenVEX v0.2.0 `not_affected` for `CVE-2021-23337`).

5. **Enterprise v2.0 Signal & Scale Validation (Live Replay Across Cloned Repos):**
   - **Root-Cause Routing on Online Boutique:** Collapsed `19 → 12` FixUnits (**7 duplicate PRs saved** across 4 shared upstream clusters: `gcr.io/distroless/static`, `python:3.15.3-alpine`, `alpine:3.25.0`, and `terraform-google-modules/project-factory`).
   - **Rollup PR Mode on NodeGoat:** Batched **7 non-critical, non-major npm upgrades** into **1 atomic Rollup PR** while keeping `CRITICAL` and major breaking jumps isolated.
   - **Runtime Exposure Enrichment on Online Boutique:** Auto-detected both internet-facing Kubernetes endpoints (`Ingress/frontend-ingress` and `LoadBalancer/frontend-external`) from real repo manifests.

---

## Control Plane UI & Pre-PR Blast Radius Explorer

Running `openremedy serve --host 127.0.0.1 --port 8080` launches a self-contained, air-gap-friendly Control Plane dashboard at **`/ui`** (zero Node build step or external CDNs). Below are real captures populated directly from live GitHub E2E runs:

### Executive Summary & Control Plane Overview (`/ui`)
*Two-pane enterprise console with left domain navigation, Remediation Posture gauge, domain readiness cards, scanner & integration coverage health, Pull Requests Requiring Attention, and a live Remediation Activity Feed:*

![OpenRemedy Control Plane Dashboard](docs/screenshots/control-plane-dashboard.png)

### Pre-PR Blast Radius & Dependency Impact Drawer (`Inspect Impact`)
*Clicking any PR opens its offline dependency & runtime analysis—highlighting peer compatibility conflicts (`requests==2.28.0` vs `urllib3 2.8.0`), runtime side-effects, verified checks vs. blind spots, Proposed Patch Diff Viewer, and an interactive Pre-Merge Developer Checklist:*

![OpenRemedy Blast Radius Impact Drawer](docs/screenshots/blast-radius-impact-drawer.png)

### Fleet Remediation Campaigns (`/ui#campaigns`)
*Canary-first Wave 0 gating, phased multi-repo waves, automatic failure-rate circuit breaker health, and live org-wide CVE burn-down across repositories:*

![OpenRemedy Fleet Remediation Campaigns](docs/screenshots/fleet-campaigns.png)

### SLA Compliance & Auditable Time-Bound Waivers (`/ui#sla`)
*Policy-driven remediation deadlines (KEV 3d · Critical 7d · High 30d · Medium 90d), countdown tracking, and expiring risk acceptances that auto-resurface findings upon expiry:*

![OpenRemedy SLA and Waivers](docs/screenshots/sla-waivers.png)

---

## CLI Reference

| Command | Purpose |
| :--- | :--- |
| `openremedy detect --repo <path>` | Auto-detect language ecosystem and build/test/lockfile profile |
| `openremedy plan --trivy ... [--vex ...] [--waivers ...] [--rollup] [--dedup-root-cause] [--runtime-context ...]` | Preview deduplicated, reachability/runtime-weighted, VEX/waiver-filtered `FixUnit` plan |
| `openremedy remediate --repo <path> ... [--rollup] [--dedup-root-cause] [--waivers ...] [--runtime-context ...]` | Run ingest → runtime/reachability → root-cause/rollup → ownership → fix → verify/PoC → PR + Jira/Slack |
| `openremedy serve --host 0.0.0.0 --port 8080` | Start FastAPI control plane (`/ui`, `/healthz`, `/metrics`, `/api/v1/jobs`, `/api/v1/campaigns`, `/api/v1/waivers`, `/api/v1/sla/summary`, webhooks) |
| `openremedy campaign {create\|list\|status\|advance\|pause\|resume\|abort}` | Orchestrate fleet-scale remediation campaigns (canary Wave 0 gate, phased waves, failure-rate circuit breaker, org CVE burn-down) |
| `openremedy waiver {create\|list\|revoke}` & `openremedy sla-report` | Manage auditable time-bound waivers (auto-resurfacing on expiry) and enforce severity/KEV remediation SLAs |
| `openremedy root-cause --repo <path> --trivy ...` | Detect shared Docker base images, Terraform modules, and Maven parent POMs to prevent duplicate downstream PRs |
| `openremedy worker --db openremedy.db [--once]` | Run background worker claiming queued jobs with ownership & Jira/Slack dispatch |
| `openremedy watch-prs --trajectory-file runs.jsonl [--auto-rebase] [--self-heal]` | Inspect remote GitHub/GHE & GitLab CI checks, safely rebase stale branches, and export self-heal feedback |
| `openremedy sync-feedback [--vex-out rejected.openvex.json]` | Sync PR/MR merge outcomes & edits into telemetry, Fix-Memory, and OpenVEX v0.2.0 |
| `openremedy memory {list\|sync\|search}` | Manage Fix-Memory RAG reference diffs |
| `openremedy export-dataset --format {sft\|dpo\|rlvr}` | Export redacted JSONL datasets for LoRA SFT, DPO, or GRPO/RLVR |
| `openremedy eval --benchmarks-dir ./benchmarks` | Run 11-fixture multi-language scorecard |
| `openremedy eval-compare <base.json> <cand.json>` | Compare two eval scorecards side by side (pass rate & latency delta) |
| `openremedy benchmark-live --targets benchmarks/live-targets.yaml` | Run real Trivy/Checkov/Semgrep live pre/post-scan benchmarks on OSS repos |
| `openremedy eval-patcheval --manifest <file.jsonl> [--max-retries 2]` | Evaluate LLM agent against PatchEval-Verified CVEs with PoC retry feedback & JSONL export |

---

## Documentation, Security & License

- **Policy-as-Code Reference:** [docs/configuration.md](docs/configuration.md)
- **Fleet Remediation Campaigns:** [docs/fleet-campaigns.md](docs/fleet-campaigns.md)
- **SLA Enforcement & Time-Bound Waivers:** [docs/sla-and-waivers.md](docs/sla-and-waivers.md)
- **Runtime Reachability, Root-Cause & Rollup PRs:** [docs/runtime-exposure.md](docs/runtime-exposure.md)
- **Plugin Authoring Guide:** [docs/plugin-authoring.md](docs/plugin-authoring.md)
- **Fine-Tuning Guide (LoRA SFT/DPO/RLVR):** [examples/finetune/README.md](examples/finetune/README.md)
- **Helm Chart & Compose:** [charts/openremedy](charts/openremedy) · [docker-compose.yml](docker-compose.yml)
- **Changelog:** [CHANGELOG.md](CHANGELOG.md)
- **Security Policy & Guarantees:** [SECURITY.md](SECURITY.md)
- **Contributing Guide:** [CONTRIBUTING.md](CONTRIBUTING.md)
- **License:** [Apache License 2.0](LICENSE)
