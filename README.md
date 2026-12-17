# OpenRemedy

[![CI](https://github.com/qlucent/openremedy/actions/workflows/ci.yml/badge.svg)](https://github.com/qlucent/openremedy/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**Open-source, scanner-agnostic, verification-gated End-to-End (E2E) vulnerability remediation control plane** for **Packages (SCA)**, **Containers**, **Code (SAST)**, and **Infrastructure-as-Code (IaC)**.

OpenRemedy bridges the gap between *finding* vulnerabilities (Trivy, CodeQL, Semgrep, Anchore Grype, Checkov, SARIF) and *shipping verified fixes*—routing mechanical upgrades to deterministic tools first and escalating complex SAST or breaking upgrades to local or API LLMs, while verifying every candidate patch inside an isolated sandbox before opening a Pull Request or Merge Request.

---

## Architecture & End-to-End Flow

```mermaid
flowchart TD
    subgraph S1["1. Scanner Ingestion & Normalization"]
        SC1["SARIF 2.1.0 (CodeQL / Semgrep / Snyk)"]
        SC2["Trivy JSON (SCA / Container / Dockerfile)"]
        SC3["Semgrep / Grype / Checkov JSON"]
        NORM["Canonical Finding Normalizer"]
        SC1 --> NORM
        SC2 --> NORM
        SC3 --> NORM
    end

    subgraph S2["2. Deduplication, Grouping & Routing"]
        GRP["FixUnit Grouper (1 PR per package / image / rule / IaC file)"]
        PRI["Risk Prioritizer (Severity + KEV + EPSS + Runtime)"]
        RTR["Deterministic-First Strategy Router"]
        NORM --> GRP --> PRI --> RTR
    end

    subgraph S3["3. Pluggable Remediation Engines"]
        FX1["DeterministicBumpFixer (pom.xml, package.json, go.mod, requirements.txt)"]
        FX2["DockerfileFixer / IaCHardeningFixer / Renovate / Copacetic"]
        FX3["LLMAgentFixer (OpenAI-Compatible: Ollama / vLLM / SGLang / API)"]
        MEM["FixMemoryStore RAG (Past Verified Fixes)"]
        RTR -->|"Package CVE w/ fixed version"| FX1
        RTR -->|"Dockerfile / Container / IaC"| FX2
        RTR -->|"SAST Code / Fallback"| FX3
        MEM -.->|"Top-K Reference Diffs"| FX3
    end

    subgraph S4["4. Sandboxed Verification Gate"]
        POL["PatchPolicyGuard (Anti-Cheat & Diff Blast Radius)"]
        ECO["Ecosystem Detector (Java / Python / Node / Go / Docker / .remediate.yaml)"]
        SBX["DockerSandbox / LocalSandbox (Build + Tests + Re-Scan)"]
        FX1 --> POL
        FX2 --> POL
        FX3 --> POL
        POL -->|"Pass"| SBX
        ECO --> SBX
        POL -->|"Violation Feedback (retry <= N)"| FX3
        SBX -->|"Build / Test Error Feedback (retry <= N)"| FX3
    end

    subgraph S5["5. SCM Delivery & Continuous Learning"]
        SCM["GitHub / GHE PR · GitLab MR · Local Patch Export"]
        TRJ["TrajectoryStore (JSONL Runs + PR Feedback)"]
        EXP["Dataset Exporters (SFT & DPO Pairs)"]
        SBX -->|"Verified Pass"| SCM
        SBX --> TRJ
        POL -->|"Failed Attempt"| TRJ
        TRJ --> EXP
        TRJ -->|"Auto-Sync Verified Fixes"| MEM
    end
```

### How Components Connect End-to-End

| Stage | Component | Responsibility |
| :--- | :--- | :--- |
| **1. Ingest** | `plugins/scanners/{sarif,trivy,semgrep,grype}.py` | Parses raw scanner outputs (including CodeQL taint dataflow paths, CWEs, CVEs, fixed versions, EPSS, and KEV flags) into canonical `Finding` objects. |
| **2. Group & Route** | `core/grouper.py` | Deduplicates overlapping scanner reports, collapses multiple CVEs on the same dependency or image into a single `FixUnit` (1 PR), scores risk (`0–100`), and routes mechanical fixes to deterministic engines first. |
| **3. Propose Patch** | `plugins/fixers/{deterministic,dockerfile,renovate,copacetic,llm_agent}.py` | Applies zero-LLM manifest/Dockerfile upgrades where possible; invokes `LLMAgentFixer` (enriched with target source files, dataflow traces, and matching past patches from `FixMemoryStore`) for SAST and fallback cases. |
| **4. Verify & Self-Heal** | `core/policy.py`, `ecosystems/detector.py`, `plugins/sandboxes/{docker,local}.py` | Runs deterministic anti-cheat diff checks first (blocking `# nosec`, `// lgtm`, `.trivyignore`, deleted test assertions, and oversized diffs), then builds and tests inside an isolated copy/container. Failures feed structured error logs back to the LLM agent for bounded self-healing retries. |
| **5. Deliver & Learn** | `plugins/scm/{github,gitlab,local_git}.py`, `telemetry/{trajectory,memory}.py` | Opens a review-ready PR/MR with verification evidence and rollback instructions (never auto-merged), logs every pass/fail trajectory to JSONL for SFT/DPO fine-tuning, and records verified patches into `FixMemoryStore`. |

---

## Key Features (`v0.5`)

- **Enterprise Control-Plane Server (`openremedy serve`):** FastAPI server with HMAC-verified GitHub/GHE & GitLab webhooks, SQLite job queue, persistent per-repo open-PR rate limiting (`429`), post-merge closure verifier (`core/closure.py`), and Prometheus `/metrics` (MTTR, merge rate, open PRs, VEX suppressions).
- **Hardened Ephemeral Sandboxes:** Supports `LocalSandbox`, `DockerSandbox`, and `KubernetesSandbox` (`batch/v1` Jobs with `runAsNonRoot`, `automountServiceAccountToken: false`, `drop: ["ALL"]`, resource limits).

- **Scanner-Agnostic Ingestion:** Native **SARIF 2.1.0** (CodeQL, Semgrep, Snyk, Trivy SARIF), **Trivy JSON** (filesystem SCA, container OS packages, Dockerfile misconfigs), **Semgrep JSON**, **Anchore Grype JSON**, and **Checkov JSON** (Terraform & Kubernetes IaC).
- **Smart Deduplication, VEX & Reachability Prioritization:** Collapses duplicate alerts, suppresses `not_affected` / `fixed` CVEs via **OpenVEX** and **CycloneDX VEX** (`--vex`) with full audit trails, weights static reachability (`--skip-unreachable`), and groups N findings into **1 clean PR per FixUnit**.
- **Policy-as-Code (`openremedy.yaml`), Semver Rules & `CODEOWNERS`:** Declarative severity floors, PR caps, blocked path globs, automatic Draft PRs on breaking major bumps, and automatic `CODEOWNERS` reviewer resolution.
- **Deterministic-First & AST Codemod Fixer Chain:**
  - `deterministic_bump`: Zero-LLM manifest upgrades & transitive overrides (`overrides` in `package.json`, `<dependencyManagement>` in `pom.xml`, `go.mod`, `requirements.txt`) + lockfile sync hooks.
  - `dockerfile_fix` & `iac_fix`: Zero-LLM Dockerfile (`DS002`, `DS005`), Terraform, and Kubernetes hardening.
  - `semgrep_autofix` & `openrewrite`: Zero-hallucination deterministic AST/codemod SAST fixers.
  - `renovate` & `copacetic`: Self-hosted Renovate and Project Copacetic (`copa`) container layer patching.
  - `llm_agent`: Multi-turn repo-aware tool-calling agent (`list_files`, `read_file`, `grep_search`, targeted `replace_in_file`, `--agent-mode auto|tools|single`) backed by any OpenAI-compatible local (**Ollama**, **vLLM**, **SGLang**) or API model.
- **Pre-LLM & Telemetry Secret/PII Redaction Gate:** Automatically scrubs AWS/GitHub/GitLab/Slack/GCP keys, PEM private keys, JWTs, DB URL passwords, inline secrets, and PII before prompts reach any LLM or logs enter `TrajectoryStore` / `FixMemoryStore`.
- **Anti-Cheat, Regression Delta & In-toto Proof-of-Closure:** Blocks scanner suppressions, deleted test assertions, hardcoded secrets, and new security regressions (`core/verifier.py`), and emits **in-toto Statement v1** JSON attestations (with optional HMAC-SHA256 signing).
- **Drop-In CI/CD Pipeline Harness:** Ships with `Dockerfile`, reusable GitHub/GHE Action (`action.yml` + `.github/workflows/reusable-remediate.yml`), GitLab CI template (`ci/gitlab-remediate.yml`), and Markdown/JSON CI summaries (`--summary-out`, `--json-out`).
- **Closed-Loop Learning & Fine-Tuning Ready:** `openremedy sync-feedback` captures human-edited merged PRs & review rejections from GitHub/GitLab into `FixMemoryStore` RAG and exports **SFT**, **DPO**, and **GRPO/RLVR** (`--format rlvr`) JSONL datasets.
- **Reproducible Benchmark Evaluator (`openremedy eval` & `eval-compare`):** 11 multi-language vulnerable fixtures spanning **Java**, **Python**, **Node.js**, **Go**, **Docker**, **Terraform**, and **Kubernetes**.
- **Security & Plugin Docs:** See [SECURITY.md](SECURITY.md) and [docs/plugin-authoring.md](docs/plugin-authoring.md).

---

## Benchmark Methodology & Local LLM Evaluation Results

### How Benchmark Test Data Is Structured & Collected

The `benchmarks/` directory ships **9 self-contained vulnerable fixtures** covering **Packages (SCA)**, **Containers (Docker)**, and **Code (SAST)** across **Java, Python, Node.js, Go, and Docker**:

- **SCA & Container fixtures** (`java-maven-cve`, `node-express-cve`, `go-mod-cve`, `python-pkg-cve`, `docker-container-cve`): Contain realistic manifests (`pom.xml`, `package.json`, `go.mod`, `requirements.txt`, `Dockerfile`) paired with Trivy JSON reports (real CVE IDs, installed/fixed versions, CWEs, and Dockerfile `DS002` misconfigurations).
- **SAST fixtures** (`python-sast-sqli`, `java-sast-sqli`, `node-sast-xss`, `go-sast-traversal`): Contain deliberately vulnerable source modules paired with CodeQL-formatted SARIF 2.1.0 reports containing rule metadata, `security-severity`, CWE tags, exact line regions, and source-to-sink `codeFlows` taint paths.
- **Automated Verification Checks:** Each fixture includes a `.remediate.yaml` (and runnable regression tests such as `benchmarks/python-sast-sqli/test_sqli.py` executing live SQLite `' OR '1'='1` injection tests) executed inside an isolated temporary copy during `openremedy eval`.

### How Detection, Fixing, and Verification Work Together

1. **Detection happens in your scanners** (Trivy, CodeQL, Semgrep, Grype) — OpenRemedy does not ask an LLM to blindly guess vulnerabilities across a codebase.
2. **Deterministic routing first:** Package bumps and Dockerfile hardening rules (`DS002`, `DS005`) are fixed deterministically in `<0.5s` with zero LLM tokens.
3. **Context-rich LLM remediation for SAST:** For code vulnerabilities, `LLMAgentFixer` passes the exact SARIF rule ID, CWE, description, taint dataflow steps, target file contents, and top-K reference fixes from `FixMemoryStore` to any OpenAI-compatible local or remote model.
4. **Closed-loop verification & self-healing:** Every candidate diff must pass `PatchPolicyGuard` (anti-cheat checks) followed by the repository's build & test commands. If an attempt fails, the exact error output is fed back to the model for up to `max_retries` self-healing attempts, and both failed and verified trajectories are logged for DPO/SFT export.

### Reproducible Local Ollama Scorecard (`openremedy eval`)

Evaluated locally via **Ollama** (`http://127.0.0.1:11434/v1`) using `--llm-reasoning-effort none` across all 9 benchmarks (`docker-container-cve`'s binary OS-layer image unit is cleanly skipped when `copa` is not installed):

```bash
# Deterministic-only baseline (0 GPUs)
openremedy eval --benchmarks-dir ./benchmarks --sandbox local

# Local Ollama evaluation (example: qwen3.5:4b or gemma4:e2b)
openremedy eval \
  --benchmarks-dir ./benchmarks \
  --sandbox local \
  --enable-llm \
  --llm-base-url http://127.0.0.1:11434/v1 \
  --llm-model qwen3.5:4b \
  --llm-reasoning-effort none \
  --json-out eval-report.json \
  --trajectory-file trajectories/eval.jsonl
```

| Benchmark | Domain | Strategy | `deterministic-only` | Ollama `qwen3.5:4b` | Ollama `gemma4:e2b` |
| :--- | :--- | :--- | :---: | :---: | :---: |
| `docker-container-cve` | Container | `dockerfile_fix` *(DS002)* | **1/1** (0.14s) | **1/1** (0.20s) | **1/1** (0.17s) |
| `go-mod-cve` | Package | `deterministic_bump` | **1/1** (0.16s) | **1/1** (0.14s) | **1/1** (0.17s) |
| `java-maven-cve` | Package | `deterministic_bump` *(2 PRs, 3 CVEs)* | **2/2** (0.34s) | **2/2** (0.48s) | **2/2** (0.44s) |
| `node-express-cve` | Package | `deterministic_bump` *(2 PRs)* | **2/2** (0.33s) | **2/2** (0.39s) | **2/2** (0.41s) |
| `python-pkg-cve` | Package | `deterministic_bump` *(2 PRs)* | **2/2** (0.42s) | **2/2** (0.52s) | **2/2** (0.45s) |
| `python-sast-sqli` | Code (`CWE-89`) | `llm_agent` | *skipped* | **1/1** (57.75s) | **1/1** (26.03s) |
| `java-sast-sqli` | Code (`CWE-89`) | `llm_agent` | *skipped* | **1/1** (58.45s) | **1/1** (31.55s) |
| `node-sast-xss` | Code (`CWE-79`) | `llm_agent` | *skipped* | **1/1** (52.77s) | **1/1** (46.30s, retry #2) |
| `go-sast-traversal` | Code (`CWE-22`) | `llm_agent` | *skipped* | **1/1** (74.47s) | **1/1** (59.02s) |
| **Attempted Pass Rate** | — | — | **100.0% (8/8)** | **100.0% (12/12)** | **100.0% (12/12)** |

> **Practical Engineering Notes from Local Model Testing:**
> - **Why deterministic-first matters:** Mechanical package and Dockerfile fixes execute in **~0.15–0.50s** with zero GPU cost, reserving LLM inference strictly for SAST code bugs and complex migrations.
> - **Laptop-class (2B–4B) vs. Production (24B–30B+) models:** Small local models (`qwen3.5:4b`, `gemma4:e2b`) are ideal for local development and produced clean parameterized SQL fixes on Python and Java, including automatic retry self-healing on Node XSS. However, manual diff inspection showed smaller models can occasionally omit an import (e.g., `"strings"` in Go) or reference an undeclared npm package—which is why running **full language compilers & unit test suites inside `DockerSandbox`** alongside larger coding models (e.g., `Qwen3-Coder-30B-A3B` or `Devstral 24B` on vLLM) is recommended for production PR pipelines.

---

## Quick Start

```bash
# Install in editable mode (Python 3.11+)
pip install -e ".[dev]"

# 1. Auto-detect repository ecosystem
openremedy detect --repo ./benchmarks/python-pkg-cve

# 2. Preview prioritized remediation plan from Trivy / CodeQL SARIF / Semgrep / Grype
openremedy plan \
  --trivy ./benchmarks/python-pkg-cve/trivy.json \
  --sarif ./benchmarks/python-sast-sqli/codeql.sarif

# 3. Run verification-gated remediation in local dry-run mode (0 GPUs for deterministic fixes)
openremedy remediate \
  --repo ./benchmarks/python-pkg-cve \
  --trivy ./benchmarks/python-pkg-cve/trivy.json \
  --sandbox local \
  --dry-run

# 4. Run SAST remediation with a local Ollama or vLLM OpenAI-compatible endpoint
openremedy remediate \
  --repo ./benchmarks/python-sast-sqli \
  --sarif ./benchmarks/python-sast-sqli/codeql.sarif \
  --enable-llm \
  --llm-base-url http://127.0.0.1:11434/v1 \
  --llm-model qwen3.5:4b \
  --llm-reasoning-effort none \
  --sandbox local \
  --dry-run

# 5. Run the multi-language benchmark scorecard
openremedy eval --benchmarks-dir ./benchmarks --sandbox local

# 6. Search or sync Fix-Memory RAG store from verified trajectories
openremedy memory sync --trajectories trajectories/runs.jsonl --memory-file memory/fix_memory.jsonl
openremedy memory search --cwe CWE-089 --ecosystem python --memory-file memory/fix_memory.jsonl

# 7. Export logged trajectories into SFT or DPO fine-tuning datasets
openremedy export-dataset --input trajectories/runs.jsonl --format dpo --output trajectories/dpo.jsonl
```

---

## Using On-Prem with GitHub Enterprise or GitLab

```bash
# GitHub Enterprise Server
export GITHUB_TOKEN="ghp_..."
export GITHUB_API_URL="https://ghe.example.com/api/v3"

openremedy remediate \
  --repo /workspaces/example-service \
  --trivy trivy.json \
  --sarif codeql.sarif \
  --sandbox docker \
  --github-repo example-org/example-service \
  --open-pr

# Self-Hosted GitLab
export GITLAB_TOKEN="glpat-..."
export GITLAB_URL="https://gitlab.example.com"

openremedy remediate \
  --repo /workspaces/example-service \
  --grype grype.json \
  --semgrep semgrep.json \
  --sandbox docker \
  --gitlab-project example-group/example-service \
  --open-pr
```

---

## Extending OpenRemedy (Plugins & New Languages)

- **Add a new language:** Drop a ~15-line YAML profile in `src/openremedy/ecosystems/profiles/<lang>.yaml` (or add `.remediate.yaml` to any repository).
- **Add a scanner, fixer, sandbox, or SCM plugin:** Implement the corresponding `Protocol` in `src/openremedy/plugins/base.py` and register it via Python entry points in `pyproject.toml`.

---

## License

Apache License 2.0 — see [LICENSE](LICENSE).
