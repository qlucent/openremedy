# OpenRemedy

[![CI](https://github.com/qlucent/openremedy/actions/workflows/ci.yml/badge.svg)](https://github.com/qlucent/openremedy/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**Open-source, scanner-agnostic, verification-gated End-to-End (E2E) vulnerability remediation control plane** for **Packages (SCA)**, **Containers**, **Code (SAST)**, and **Infrastructure-as-Code (IaC)**.

OpenRemedy bridges the gap between *finding* vulnerabilities (Trivy, CodeQL, Semgrep, Anchore Grype, Checkov, SARIF) and *shipping verified fixes*—filtering noise via **OpenVEX / CycloneDX VEX & reachability**, routing mechanical fixes to **deterministic & AST codemod engines** first, escalating complex SAST or breaking upgrades to a **workspace-jailed multi-turn LLM coding agent** (local Ollama/vLLM or API), verifying every patch inside an isolated sandbox with **anti-cheat, secret-leak, and pre/post regression checks**, emitting **in-toto Statement v1 proof-of-closure attestations**, and learning continuously from merged PRs.

---

## Architecture & End-to-End Flow

```mermaid
flowchart TD
    subgraph S1["1. Ingestion, VEX & Governance"]
        SC1["SARIF 2.1.0 (CodeQL / Semgrep / Snyk)"]
        SC2["Trivy JSON · Semgrep JSON · Grype JSON · Checkov JSON"]
        VEX["VEX & Reachability Filter (OpenVEX / CycloneDX VEX)"]
        POLCFG["Policy-as-Code (openremedy.yaml · Semver · CODEOWNERS)"]
        GRP["Deduplicator, Risk Scorer & Strategy Router"]
        SC1 --> VEX
        SC2 --> VEX
        VEX --> POLCFG --> GRP
    end

    subgraph S2["2. Layered Remediation Engines (Deterministic First)"]
        FX1["DeterministicBumpFixer (Direct + Transitive Overrides + Lockfile Hooks)"]
        FX2["DockerfileFixer & IaCHardeningFixer (Docker / Terraform / K8s)"]
        FX3["AST Codemods (SemgrepAutofix / OpenRewrite) · Renovate · Copacetic"]
        RED["Secret & PII Redaction Gate"]
        AGT["Multi-Turn Repo-Aware LLM Agent (list / read / grep / replace_in_file)"]
        MEM["FixMemoryStore RAG (Past Verified Fixes)"]
        GRP -->|"Package CVE"| FX1
        GRP -->|"Container / IaC"| FX2
        GRP -->|"AST / Image OS"| FX3
        GRP -->|"SAST / Fallback"| RED --> AGT
        MEM -.->|"Top-K Reference Diffs"| AGT
    end

    subgraph S3["3. Verification Gate & Proof-of-Closure"]
        GUARD["PatchPolicyGuard (Anti-Cheat · Secret-Leak · Diff Blast Radius)"]
        SBX["LocalSandbox · DockerSandbox · KubernetesSandbox (batch/v1 Job)"]
        DELTA["Pre/Post Scanner Delta Verifier (Zero New High/Critical Regressions)"]
        ATT["in-toto Statement v1 Attestation (SHA-256 + Optional HMAC-SHA256)"]
        FX1 --> GUARD
        FX2 --> GUARD
        FX3 --> GUARD
        AGT --> GUARD
        GUARD --> SBX --> DELTA --> ATT
        GUARD -->|"Policy Feedback (retry <= N)"| AGT
        SBX -->|"Compiler / Test Error Feedback"| AGT
    end

    subgraph S4["4. Delivery, Control Plane & Closed-Loop Learning"]
        SCM["GitHub / GHE PR · GitLab MR · CI/CD Reusable Actions"]
        SRV["FastAPI Control Plane (Webhooks · Rate Limits · Prometheus /metrics)"]
        CLOSE["Post-Merge Closure Verifier & sync-feedback CLI"]
        TRJ["Redacted TrajectoryStore (SFT · DPO · GRPO/RLVR Exporters)"]
        ATT --> SCM
        SCM --> SRV
        SCM --> CLOSE --> TRJ
        TRJ -->|"Auto-Promote Merged Fixes"| MEM
    end
```

### End-to-End Component Map

| Stage | Modules | Responsibility |
| :--- | :--- | :--- |
| **1. Ingest & Triage** | `plugins/scanners/{sarif,trivy,semgrep,grype,checkov}.py`, `core/{vex,config,codeowners,grouper}.py` | Normalizes multi-scanner outputs into canonical `Finding` objects, suppresses `not_affected`/`fixed` CVEs via OpenVEX/CycloneDX VEX, scores severity + KEV + EPSS + runtime + reachability, enforces `openremedy.yaml` policy & semver rules, resolves `CODEOWNERS`, and collapses N findings into 1 `FixUnit` per PR. |
| **2. Propose Patch** | `plugins/fixers/{deterministic,dockerfile,iac,semgrep_autofix,openrewrite,renovate,copacetic,llm_agent,repo_tools}.py`, `core/redactor.py` | Runs deterministic & AST fixers first (including transitive dependency overrides). For SAST/fallback, scrubs secrets & PII before invoking the multi-turn repo-aware LLM agent (`--agent-mode auto\|tools\|single`) augmented by `FixMemoryStore` RAG. |
| **3. Verify & Attest** | `core/{policy,verifier}.py`, `ecosystems/detector.py`, `plugins/sandboxes/{local,docker,kubernetes}.py`, `telemetry/attestation.py` | Enforces anti-cheat & secret-leak diff rules, builds & runs tests in isolated Local/Docker/Kubernetes sandboxes, checks pre/post scanner deltas for regressions, feeds failures back to the agent for self-healing retries, and emits an `in-toto` Statement v1 proof-of-closure attestation. |
| **4. Deliver & Operate** | `plugins/scm/{github,gitlab,local_git}.py`, `server/{app,store}.py`, `core/closure.py`, `action.yml`, `ci/gitlab-remediate.yml` | Opens review-ready (or auto-drafted) PRs/MRs (never auto-merges), runs unattended in GitHub/GHE Actions, GitLab CI, or containerized Harness/Jenkins pipelines, and provides `openremedy serve` with signed webhooks, per-repo PR caps, post-merge closure checks, and Prometheus `/metrics`. |
| **5. Learn & Evaluate** | `telemetry/{trajectory,memory,feedback}.py`, `core/evaluator.py` | Syncs human-edited merged PRs & rejections (`openremedy sync-feedback`), updates Fix-Memory RAG, exports **SFT**, **DPO**, and **GRPO/RLVR** training datasets, and benchmarks models reproducibly (`openremedy eval` & `eval-compare`). |

---

## Key Features (`v0.5.0`)

- **4 Security Domains, 5 Native Scanners:** Packages (SCA), Containers (Docker & OCI OS layers), Code (SAST), and Infrastructure-as-Code (Terraform & Kubernetes) via **SARIF 2.1.0**, **Trivy JSON**, **Semgrep JSON**, **Anchore Grype JSON**, and **Checkov JSON**.
- **Noise Reduction & Governance:** **OpenVEX** & **CycloneDX VEX** suppression with audit trails (`--vex`), static reachability weighting (`--skip-unreachable`), Policy-as-Code (`openremedy.yaml`), semver auto-drafting for major bumps, blocked path globs, and `CODEOWNERS` reviewer resolution.
- **Layered Deterministic-First Fixers:**
  - `deterministic_bump`: Direct manifest bumps + transitive overrides (`overrides` in `package.json`, `<dependencyManagement>` in `pom.xml`, `require` in `go.mod`, minimum pins in `requirements.txt`) + ecosystem lockfile sync hooks.
  - `dockerfile_fix` & `iac_fix`: Zero-LLM Dockerfile (`DS002`, `DS005`), Terraform (S3 ACLs, public access block, EBS encryption), and Kubernetes (`privileged`, `allowPrivilegeEscalation`, `runAsNonRoot`, `readOnlyRootFilesystem`) hardening.
  - `semgrep_autofix` & `openrewrite`: Zero-hallucination AST/codemod SAST fixers.
  - `renovate` & `copacetic`: Self-hosted Renovate and Project Copacetic (`copa`) container OS patching.
  - `llm_agent`: Workspace-jailed multi-turn repo-aware agent (`list_files`, `read_file`, `grep_search`, targeted `replace_in_file`) with `--agent-mode auto|tools|single`, `<think>` stripping, JSON-mode support, and **Fix-Memory RAG**.
- **Defense-in-Depth Security & Auditability:**
  - **Pre-LLM & Telemetry Secret/PII Redaction Gate** (`core/redactor.py`).
  - **Anti-Cheat & Secret-Leak `PatchPolicyGuard`** blocking `# nosec`, `// lgtm`, `nosemgrep`, `@SuppressWarnings`, `.trivyignore`, deleted test assertions, CI edits, hardcoded secrets, and `[REDACTED:...]` corruption.
  - **Pre/Post Scanner Delta Verifier** (`core/verifier.py`) preventing security regressions.
  - **in-toto Statement v1 Proof-of-Closure Attestations** (`telemetry/attestation.py`) with SHA-256 digests and optional DSSE HMAC-SHA256 signing.
- **Hardened Execution Sandboxes:** `LocalSandbox`, `DockerSandbox` (`--cap-drop=ALL`, `--network=none` for SAST, CPU/RAM/PID limits), and `KubernetesSandbox` (`batch/v1` Jobs with `runAsNonRoot`, `automountServiceAccountToken: false`, `drop: ["ALL"]`).
- **CI/CD Harness & Control-Plane Server:** Reusable GitHub/GHE Action (`action.yml`, `.github/workflows/reusable-remediate.yml`), GitLab CI template (`ci/gitlab-remediate.yml`), non-root `Dockerfile`, and `openremedy serve` (FastAPI webhooks, SQLite job queue, per-repo PR rate limiting, post-merge closure verification, and Prometheus `/metrics`).
- **Closed-Loop Learning & Eval Suite:** `openremedy sync-feedback`, `openremedy memory`, `openremedy export-dataset` (**SFT**, **DPO**, **RLVR/GRPO**), and **11 multi-language benchmarks** (`openremedy eval` & `eval-compare`).

---

## CLI Command Reference

| Command | Description |
| :--- | :--- |
| `openremedy detect --repo <path>` | Auto-detect language ecosystem and build/test/lockfile profile |
| `openremedy plan --trivy ... --sarif ... [--vex ...]` | Preview deduplicated, VEX-filtered, prioritized `FixUnit` plan |
| `openremedy remediate --repo <path> ...` | Run full ingest → group → fix → verify → attest → PR/dry-run loop |
| `openremedy eval --benchmarks-dir ./benchmarks` | Run 11-benchmark multi-language scorecard (deterministic or local/API LLM) |
| `openremedy eval-compare <base.json> <cand.json>` | Compare two eval JSON reports side by side (pass rate & latency delta) |
| `openremedy memory {list\|sync\|search}` | Inspect, sync, and search Fix-Memory RAG reference diffs |
| `openremedy sync-feedback` | Sync GitHub/GHE & GitLab PR outcomes + human edits into telemetry & Fix-Memory |
| `openremedy export-dataset --format {sft\|dpo\|rlvr}` | Export redacted JSONL training sets for LoRA SFT, DPO, or GRPO/RLVR |
| `openremedy serve --host 0.0.0.0 --port 8080` | Start FastAPI control plane (`/healthz`, `/metrics`, `/api/v1/jobs`, webhooks) |

---

## Quick Start

```bash
# Install (Python 3.11+)
pip install -e ".[dev,server]"

# 1. Preview prioritized remediation plan with VEX filtering
openremedy plan \
  --trivy ./benchmarks/python-pkg-cve/trivy.json \
  --vex ./benchmarks/python-pkg-cve/vex.openvex.json \
  --sarif ./benchmarks/python-sast-sqli/codeql.sarif \
  --checkov ./benchmarks/terraform-iac-s3/checkov.json

# 2. Run deterministic remediation in local dry-run mode (0 GPUs required)
openremedy remediate \
  --repo ./benchmarks/java-maven-cve \
  --trivy ./benchmarks/java-maven-cve/trivy.json \
  --sandbox local \
  --dry-run \
  --summary-out summary.md

# 3. Run SAST remediation with a local Ollama or vLLM endpoint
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

# 4. Run the 11-benchmark evaluation suite & compare models
openremedy eval --benchmarks-dir ./benchmarks --sandbox local --json-out base.json
openremedy eval-compare base.json candidate.json

# 5. Sync human PR feedback & export SFT / DPO / RLVR datasets
openremedy sync-feedback --trajectory-file trajectories/runs.jsonl --memory-file memory/fix_memory.jsonl
openremedy export-dataset --input trajectories/runs.jsonl --format rlvr --output trajectories/rlvr.jsonl

# 6. Start the control-plane server (webhooks + Prometheus /metrics)
openremedy serve --host 127.0.0.1 --port 8080 --max-open-prs-per-repo 3
```

---

## Policy-as-Code (`openremedy.yaml`)

Drop an `openremedy.yaml` in any repository root (or pass `--config`):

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

## CI/CD Pipeline Harness Examples

### GitHub Actions / GitHub Enterprise (Scheduled Cron or Post-Scan)

```yaml
name: Scheduled Security Remediation
on:
  schedule:
    - cron: "0 2 * * 1" # Weekly Monday 02:00 UTC
  workflow_dispatch:

jobs:
  remediate:
    uses: qlucent/openremedy/.github/workflows/reusable-remediate.yml@v0.5.0
    with:
      trivy-report: trivy.json
      sarif-report: codeql.sarif
      checkov-report: checkov.json
      open-pr: true
      max-prs: "3"
```

### GitLab CI (`include:` Template)

```yaml
include:
  - remote: "https://raw.githubusercontent.com/qlucent/openremedy/main/ci/gitlab-remediate.yml"

security-remediate:
  extends: .openremedy_remediate
  variables:
    OPENREMEDY_TRIVY_REPORT: "trivy.json"
    OPENREMEDY_DRY_RUN: "false"
```

### Harness CI / Jenkins / Argo Workflows (Containerized Step)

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

---

## Benchmark Methodology & Local LLM Evaluation Results

### How Benchmark Test Data Is Structured & Collected

The `benchmarks/` directory ships **11 self-contained vulnerable fixtures** covering **Packages (SCA)**, **Containers (Docker)**, **Code (SAST)**, and **IaC (Terraform & Kubernetes)**:

- **SCA & Container fixtures** (`java-maven-cve`, `node-express-cve`, `go-mod-cve`, `python-pkg-cve`, `docker-container-cve`): Realistic manifests (`pom.xml`, `package.json`, `go.mod`, `requirements.txt`, `Dockerfile`) paired with Trivy JSON reports and an OpenVEX fixture (`vex.openvex.json`).
- **IaC fixtures** (`terraform-iac-s3`, `k8s-iac-pod`): Vulnerable Terraform (`main.tf`) and Kubernetes (`deployment.yaml`) manifests paired with Checkov JSON reports.
- **SAST fixtures** (`python-sast-sqli`, `java-sast-sqli`, `node-sast-xss`, `go-sast-traversal`): Deliberately vulnerable source files paired with CodeQL-formatted SARIF 2.1.0 reports containing CWE tags, `security-severity`, line regions, and `codeFlows` taint paths.
- **Automated Verification Checks:** Each fixture runs inside an isolated temporary workspace with `.remediate.yaml` verification commands (including live SQLite `' OR '1'='1` injection tests in `benchmarks/python-sast-sqli/test_sqli.py`).

### How Detection, Fixing, and Verification Work Together

1. **Detection happens in your scanners** (Trivy, CodeQL, Semgrep, Grype, Checkov) — OpenRemedy never asks an LLM to guess vulnerabilities across an unscanned repo.
2. **Deterministic & AST routing first:** Package bumps, transitive overrides, Dockerfile hardening, IaC hardening, and Semgrep autofixes execute in `<0.5s` with zero LLM tokens.
3. **Redacted, context-rich LLM remediation for SAST:** `LLMAgentFixer` redacts secrets/PII, injects SARIF rule metadata + taint dataflow steps + Fix-Memory RAG examples, and runs in single-shot or multi-turn repo-tool mode (`--agent-mode auto`).
4. **Closed-loop verification & self-healing:** Every patch must pass `PatchPolicyGuard` (anti-cheat + secret-leak checks) followed by sandboxed build, test, and delta checks. Failed attempts feed structured error logs back to the model for bounded retries and record trajectories for SFT/DPO/RLVR learning.

### Reproducible Local Ollama Scorecard (`openremedy eval`)

Evaluated locally via **Ollama** (`http://127.0.0.1:11434/v1`) with `--llm-reasoning-effort none` (`docker-container-cve`'s binary OS-layer unit is cleanly skipped when `copa` is not installed):

| Benchmark | Domain | Strategy | `deterministic-only` | Ollama `qwen3.5:4b` | Ollama `gemma4:e2b` |
| :--- | :--- | :--- | :---: | :---: | :---: |
| `docker-container-cve` | Container | `dockerfile_fix` *(DS002)* | **1/1** (0.16s) | **1/1** (0.20s) | **1/1** (0.17s) |
| `terraform-iac-s3` | IaC | `iac_fix` *(3 checks → 1 PR)* | **1/1** (0.14s) | **1/1** (0.14s) | **1/1** (0.14s) |
| `k8s-iac-pod` | IaC | `iac_fix` *(4 checks → 1 PR)* | **1/1** (0.19s) | **1/1** (0.19s) | **1/1** (0.19s) |
| `go-mod-cve` | Package | `deterministic_bump` | **1/1** (0.12s) | **1/1** (0.14s) | **1/1** (0.17s) |
| `java-maven-cve` | Package | `deterministic_bump` *(2 PRs, 3 CVEs)* | **2/2** (0.34s) | **2/2** (0.48s) | **2/2** (0.44s) |
| `node-express-cve` | Package | `deterministic_bump` *(2 PRs)* | **2/2** (0.33s) | **2/2** (0.39s) | **2/2** (0.41s) |
| `python-pkg-cve` | Package | `deterministic_bump` *(2 PRs)* | **2/2** (0.36s) | **2/2** (0.52s) | **2/2** (0.45s) |
| `python-sast-sqli` | Code (`CWE-89`) | `llm_agent` | *skipped* | **1/1** (57.75s) | **1/1** (26.03s) |
| `java-sast-sqli` | Code (`CWE-89`) | `llm_agent` | *skipped* | **1/1** (58.45s) | **1/1** (31.55s) |
| `node-sast-xss` | Code (`CWE-79`) | `llm_agent` | *skipped* | **1/1** (52.77s) | **1/1** (46.30s, retry #2) |
| `go-sast-traversal` | Code (`CWE-22`) | `llm_agent` | *skipped* | **1/1** (74.47s) | **1/1** (59.02s) |
| **Attempted Pass Rate** | — | — | **100.0% (10/10)** | **100.0% (14/14)** | **100.0% (14/14)** |

> **Engineering Takeaways from Local Testing:**
> - **Deterministic-first wins on latency & cost:** 10/10 package, Dockerfile, Terraform, and Kubernetes units verify in **0.12–0.52s** with zero GPU cost.
> - **Model sizing & compiler sandboxes matter:** 2B–4B laptop models (`gemma4:e2b`, `qwen3.5:4b`) work well for fast local dev in single-shot mode (`--agent-mode auto`), whereas multi-turn tool-calling (`--agent-mode tools`) and production PR pipelines perform best with **24B–30B+ open-weight coding models** (e.g., `Qwen3-Coder-30B-A3B` or `Devstral 24B` on vLLM) paired with real compiler/test containers in `DockerSandbox` or `KubernetesSandbox`.

---

## Documentation, Security & Contributing

- **Plugin Authoring Guide:** [docs/plugin-authoring.md](docs/plugin-authoring.md)
- **Security Policy & Guarantees:** [SECURITY.md](SECURITY.md)
- **Contributing Guide:** [CONTRIBUTING.md](CONTRIBUTING.md)
- **License:** Apache License 2.0 — see [LICENSE](LICENSE).
