<div align="center">

# OpenRemedy

**Scanner-agnostic, verification-gated End-to-End (E2E) vulnerability remediation control plane**  
*Packages (SCA) · Containers · Code (SAST) · Infrastructure-as-Code (IaC)*

[![CI](https://github.com/qlucent/openremedy/actions/workflows/ci.yml/badge.svg)](https://github.com/qlucent/openremedy/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)
[![License](https://img.shields.io/badge/License-Apache_2.0-green.svg)](LICENSE)

[Architecture](#architecture--end-to-end-flow) · [Capabilities](#capabilities-at-a-glance) · [Quick Start](#quick-start) · [Policy-as-Code](#policy-as-code) · [CI/CD Pipelines](#cicd-pipeline-harness) · [Benchmarks](#benchmarks--local-llm-evaluation) · [CLI Reference](#cli-reference)

</div>

---

## Why OpenRemedy?

Security teams already have plenty of scanners (**Trivy, CodeQL, Semgrep, Anchore Grype, Checkov**), yet patching vulnerabilities at scale remains manual. **OpenRemedy** closes the scan-to-PR gap safely:

1. **Reduces noise first** — deduplicates overlapping scanners, suppresses `not_affected`/`fixed` CVEs via **OpenVEX / CycloneDX VEX**, and prioritizes by severity, KEV, EPSS, runtime exposure, and static reachability.
2. **Deterministic before AI** — handles mechanical upgrades (manifests, transitive overrides, Dockerfiles, Terraform, Kubernetes, Semgrep autofix, OpenRewrite, Copacetic) with zero LLM calls, escalating only complex SAST or breaking fixes to a **workspace-jailed LLM agent** (local Ollama/vLLM or API).
3. **Verifies before every PR** — runs secret/PII redaction, anti-cheat diff checks, isolated build/test sandboxes, and pre/post regression deltas, then attaches an **in-toto Statement v1** proof-of-closure attestation.
4. **Never auto-merges** — opens review-ready (or auto-drafted) PRs/MRs with `CODEOWNERS` reviewers and learns continuously from merged PRs via **Fix-Memory RAG** and **SFT / DPO / RLVR** trajectory exports.

---

## Architecture & End-to-End Flow

```mermaid
flowchart TD
    subgraph S1["1 · Ingest, VEX & Governance"]
        SC["Scanners: SARIF · Trivy · Semgrep · Grype · Checkov"]
        VEX["VEX & Reachability Filter"]
        POL["Policy-as-Code · Semver · CODEOWNERS"]
        GRP["Deduplicator & Strategy Router"]
        SC --> VEX --> POL --> GRP
    end

    subgraph S2["2 · Layered Remediation Engines"]
        DET["Deterministic SCA & Transitive Overrides"]
        INFRA["Dockerfile · IaC · Renovate · Copacetic"]
        AST["AST Codemods: Semgrep Autofix · OpenRewrite"]
        RED["Secret & PII Redaction Gate"]
        AGT["Multi-Turn Repo-Aware LLM Agent"]
        MEM["Fix-Memory RAG"]
        GRP -->|"Package"| DET
        GRP -->|"Container / IaC"| INFRA
        GRP -->|"AST Rule"| AST
        GRP -->|"SAST / Fallback"| RED --> AGT
        MEM -.->|"Top-K Past Fixes"| AGT
    end

    subgraph S3["3 · Sandboxed Verification & Attestation"]
        GUARD["Anti-Cheat & Secret-Leak Guard"]
        SBX["Local · Docker · Kubernetes Job Sandbox"]
        DELTA["Pre/Post Scanner Delta Check"]
        ATT["in-toto v1 Proof-of-Closure"]
        DET --> GUARD
        INFRA --> GUARD
        AST --> GUARD
        AGT --> GUARD
        GUARD --> SBX --> DELTA --> ATT
        GUARD -->|"Policy Feedback"| AGT
        SBX -->|"Build / Test Feedback"| AGT
    end

    subgraph S4["4 · Delivery, Control Plane & Learning"]
        SCM["GitHub / GHE PR · GitLab MR · CI Actions"]
        SRV["FastAPI Control Plane & Prometheus /metrics"]
        CLOSE["Post-Merge Closure & sync-feedback"]
        TRJ["Redacted TrajectoryStore: SFT · DPO · RLVR"]
        ATT --> SCM
        SCM --> SRV
        SCM --> CLOSE --> TRJ
        TRJ -->|"Promote Verified Fixes"| MEM
    end
```

<details>
<summary><strong>End-to-End Module Map</strong> (click to expand)</summary>

| Stage | Modules | Responsibility |
| :--- | :--- | :--- |
| **1. Ingest & Triage** | `plugins/scanners/{sarif,trivy,semgrep,grype,checkov}.py`<br>`core/{vex,config,codeowners,grouper}.py` | Normalizes findings, applies OpenVEX/CycloneDX VEX suppression, weights reachability/KEV/EPSS, enforces `openremedy.yaml` & semver rules, resolves `CODEOWNERS`, and groups N findings into 1 `FixUnit` per PR. |
| **2. Propose Patch** | `plugins/fixers/{deterministic,dockerfile,iac,semgrep_autofix,openrewrite,renovate,copacetic,llm_agent,repo_tools}.py`<br>`core/redactor.py` | Runs deterministic & AST fixers first (including transitive dependency overrides). Scrubs secrets/PII before calling the multi-turn repo-aware LLM agent enriched by `FixMemoryStore`. |
| **3. Verify & Attest** | `core/{policy,verifier}.py`<br>`ecosystems/detector.py`<br>`plugins/sandboxes/{local,docker,kubernetes}.py`<br>`telemetry/attestation.py` | Enforces anti-cheat & secret-leak diff policies, executes build/test/rescan inside isolated sandboxes, blocks new High/Critical regressions, retries with structured feedback, and writes `in-toto` Statement v1 attestations. |
| **4. Deliver & Operate** | `plugins/scm/{github,gitlab,local_git}.py`<br>`server/{app,store}.py`, `core/closure.py`<br>`action.yml`, `ci/gitlab-remediate.yml` | Opens PRs/MRs, runs in GitHub/GHE Actions, GitLab CI, or containerized pipelines, and serves signed webhooks, persistent PR rate limits, post-merge closure checks, and Prometheus `/metrics`. |
| **5. Learn & Evaluate** | `telemetry/{trajectory,memory,feedback}.py`<br>`core/evaluator.py` | Syncs human-edited merged PRs & review comments (`sync-feedback`), updates Fix-Memory RAG, exports SFT/DPO/RLVR datasets, and benchmarks models (`eval` & `eval-compare`). |

</details>

---

## Capabilities at a Glance

### Domain & Fixer Matrix

| Security Domain | Supported Scanners | Deterministic / AST Fixers (0 GPUs) | Agentic Fallback |
| :--- | :--- | :--- | :--- |
| **Packages (SCA)** | Trivy, Grype, SARIF | Direct bumps + transitive overrides (`package.json` `overrides`, Maven `<dependencyManagement>`, `go.mod`, `requirements.txt`), Renovate, lockfile sync hooks | Breaking major upgrades & migrations |
| **Containers** | Trivy, Grype | `DockerfileFixer` (`DS002` non-root `USER`, `DS005` `ADD`→`COPY`), Renovate, Project Copacetic (`copa`) OS layer patching | Multi-stage Dockerfile refactors |
| **Code (SAST)** | CodeQL SARIF, Semgrep JSON/SARIF | `SemgrepAutofixFixer`, `OpenRewriteFixer` (Java/Maven recipes) | Workspace-jailed multi-turn `LLMAgentFixer` + Fix-Memory RAG |
| **Infrastructure-as-Code** | Checkov JSON, Trivy Config | `IaCHardeningFixer` (Terraform S3/EBS, Kubernetes `securityContext`) | Complex HCL/YAML refactors |

### Security & Governance Guardrails

| Guardrail | Implementation |
| :--- | :--- |
| **Secret & PII Redaction** | Pre-LLM and pre-telemetry scrubbing of AWS/GitHub/GitLab/Slack/GCP keys, PEM private keys, JWTs, DB URL passwords, inline secrets, and emails (`core/redactor.py`). |
| **Anti-Cheat Diff Policy** | Blocks `# nosec`, `// lgtm`, `nosemgrep`, `@SuppressWarnings`, `.trivyignore`, deleted test assertions, CI edits, hardcoded secrets, `[REDACTED:...]` corruption, and oversized diffs (`core/policy.py`). |
| **Hardened Sandboxes** | `DockerSandbox` (`--cap-drop=ALL`, `--network=none` for SAST, CPU/RAM/PID limits) and `KubernetesSandbox` (`batch/v1` Jobs with `runAsNonRoot`, `automountServiceAccountToken: false`, `drop: ["ALL"]`). |
| **Proof-of-Closure** | Emits **in-toto Statement v1** JSON attestations with SHA-256 pre-finding & patch-diff digests and optional DSSE HMAC-SHA256 signing (`telemetry/attestation.py`). |

---

## Quick Start

### 1. Install

```bash
pip install -e ".[dev,server]"   # Python 3.11+
```

### 2. Plan & Run Deterministic Fixes (Zero GPUs)

```bash
# Preview deduplicated, VEX-filtered remediation plan
openremedy plan \
  --trivy ./benchmarks/python-pkg-cve/trivy.json \
  --vex ./benchmarks/python-pkg-cve/vex.openvex.json \
  --sarif ./benchmarks/python-sast-sqli/codeql.sarif \
  --checkov ./benchmarks/terraform-iac-s3/checkov.json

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

### 4. Start the Control-Plane Server (Webhooks & Prometheus `/metrics`)

```bash
openremedy serve --host 127.0.0.1 --port 8080 --max-open-prs-per-repo 3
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

## Benchmarks & Local LLM Evaluation

### Methodology: How Test Data Is Collected & Verified

The `benchmarks/` directory ships **11 self-contained vulnerable fixtures** across **Java, Python, Node.js, Go, Docker, Terraform, and Kubernetes**:

- **SCA & Container (`trivy.json` + OpenVEX):** Realistic manifests (`pom.xml`, `package.json`, `go.mod`, `requirements.txt`, `Dockerfile`) paired with Trivy reports and `vex.openvex.json`.
- **IaC (`checkov.json`):** Vulnerable Terraform (`main.tf`) and Kubernetes (`deployment.yaml`) manifests with Checkov findings.
- **SAST (`codeql.sarif`):** Vulnerable source files paired with CodeQL SARIF 2.1.0 reports containing CWE tags, `security-severity`, exact line regions, and `codeFlows` taint paths.
- **Verification:** Each fixture runs inside an isolated temporary workspace against `.remediate.yaml` checks (including live SQLite `' OR '1'='1` injection tests in `benchmarks/python-sast-sqli/test_sqli.py`). Detection is performed by the scanners; OpenRemedy routes mechanical fixes deterministically and feeds redacted code + taint dataflows + Fix-Memory examples to the LLM for SAST, retrying on policy or test failures.

### Reproducible Local Ollama Scorecard

```bash
openremedy eval --benchmarks-dir ./benchmarks --sandbox local --json-out base.json

openremedy eval \
  --benchmarks-dir ./benchmarks \
  --sandbox local \
  --enable-llm \
  --llm-base-url http://127.0.0.1:11434/v1 \
  --llm-model gemma4:e2b \
  --llm-reasoning-effort none \
  --json-out gemma.json

openremedy eval-compare base.json gemma.json
```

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

> [!TIP]
> **Local Dev vs. Production Sizing:** Deterministic package, Dockerfile, and IaC fixes verify in **0.12–0.52s** with zero GPU cost. Small laptop models (`gemma4:e2b`, `qwen3.5:4b`) work well for local development in `--agent-mode auto`, while production PR pipelines perform best with **24B–30B+ coding models** (e.g., `Qwen3-Coder-30B-A3B` or `Devstral 24B` on vLLM) paired with full compiler/test verification inside `DockerSandbox` or `KubernetesSandbox`.

---

## CLI Reference

| Command | Purpose |
| :--- | :--- |
| `openremedy detect --repo <path>` | Auto-detect language ecosystem and build/test/lockfile profile |
| `openremedy plan --trivy ... [--vex ...]` | Preview deduplicated, VEX-filtered, prioritized `FixUnit` plan |
| `openremedy remediate --repo <path> ...` | Run ingest → group → fix → verify → attest → PR/dry-run loop |
| `openremedy eval --benchmarks-dir ./benchmarks` | Run 11-benchmark multi-language scorecard |
| `openremedy eval-compare <base.json> <cand.json>` | Compare two eval scorecards side by side (pass rate & latency delta) |
| `openremedy memory {list\|sync\|search}` | Manage Fix-Memory RAG reference diffs |
| `openremedy sync-feedback` | Sync GitHub/GHE & GitLab PR outcomes + human edits into telemetry & Fix-Memory |
| `openremedy export-dataset --format {sft\|dpo\|rlvr}` | Export redacted JSONL datasets for LoRA SFT, DPO, or GRPO/RLVR |
| `openremedy serve --host 0.0.0.0 --port 8080` | Start FastAPI control plane (`/healthz`, `/metrics`, `/api/v1/jobs`, webhooks) |

---

## Documentation, Security & License

- **Plugin Authoring Guide:** [docs/plugin-authoring.md](docs/plugin-authoring.md)
- **Security Policy & Guarantees:** [SECURITY.md](SECURITY.md)
- **Contributing Guide:** [CONTRIBUTING.md](CONTRIBUTING.md)
- **License:** [Apache License 2.0](LICENSE)
