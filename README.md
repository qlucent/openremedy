# OpenRemedy

[![CI](https://github.com/qlucent/openremedy/actions/workflows/ci.yml/badge.svg)](https://github.com/qlucent/openremedy/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**Open-source, scanner-agnostic, verification-gated End-to-End (E2E) vulnerability remediation control plane** for **Packages (SCA)**, **Containers**, and **Code (SAST)**.

OpenRemedy bridges the gap between *finding* vulnerabilities (Trivy, CodeQL, Wiz, Semgrep, SARIF) and *shipping verified fixes*—routing mechanical upgrades to deterministic tools first and escalating complex SAST/breaking upgrades to local or API LLMs, while verifying every candidate patch inside an isolated sandbox before opening a Pull Request.

---

## Key Features (`v0.1`)

- **Scanner-Agnostic Ingestion:** Native **SARIF 2.1.0** (CodeQL, Semgrep, Snyk, Trivy SARIF), **Trivy JSON** (filesystem SCA, container OS packages, Dockerfile misconfigs), **Semgrep JSON**, and **Anchore Grype JSON** normalized into canonical `Finding` schemas.
- **Smart Deduplication & Fix-Unit Grouping:** Collapses duplicate scanner alerts and groups N CVEs into **1 clean PR per FixUnit** prioritized by severity, KEV, EPSS, and runtime exposure.
- **Deterministic-First Routing:**
  - `deterministic_bump`: Zero-LLM manifest version upgrades (`requirements.txt`, `package.json`, `pom.xml`, `go.mod`).
  - `dockerfile_fix`: Zero-LLM Dockerfile security hardening (`DS002` non-root `USER`, `DS005` `ADD` -> `COPY`).
  - `renovate`: Self-hosted Renovate adapter for enterprise SCA & Dockerfile base-image updates.
  - `copacetic`: Project Copacetic (`copa`) adapter for Trivy-driven container OS layer patching.
  - `llm_agent`: OpenAI-compatible coding agent (works with on-prem **vLLM**, **SGLang**, **Ollama**, or cloud APIs) for SAST & breaking upgrades.
- **Fix-Memory RAG (`openremedy memory`):** Automatically stores verified patches and injects matching past fixes (by rule ID, CWE, ecosystem, and code pattern) into future LLM prompts with zero GPU fine-tuning required.
- **Reproducible Benchmark Evaluator (`openremedy eval`):** 9 multi-language vulnerable fixtures spanning **Java**, **Python**, **Node.js**, **Go**, and **Docker** (SCA + SAST + Container).
- **Multi-Language Ecosystem Profiles:** Out-of-the-box auto-detection for **Java**, **Python**, **Node.js**, **Go**, and **Docker**, plus repo-level `.remediate.yaml` overrides.
- **Anti-Cheat Diff Policy Guard:** Deterministically blocks scanner suppressions (`# nosec`, `// lgtm`, `nosemgrep`, `@SuppressWarnings`, `.trivyignore`), deleted test assertions, and oversized diffs before any PR is opened.
- **GitHub, GitHub Enterprise (GHE) & GitLab Native:** Opens rich PRs / Merge Requests with CVE tables, verification evidence, and rollback notes—never auto-merges.
- **Fine-Tuning Ready Trajectory Logger:** Records every run's steps, diffs, CI/scanner outcomes, and PR feedback in JSONL with built-in **SFT** and **DPO** dataset exporters.

---

## Quick Start

```bash
# Install in editable mode (Python 3.11+)
pip install -e ".[dev]"

# 1. Auto-detect repository ecosystem
openremedy detect --repo ./benchmarks/python-pkg-cve

# 2. Preview prioritized remediation plan from Trivy / CodeQL SARIF
openremedy plan \
  --trivy ./benchmarks/python-pkg-cve/trivy.json \
  --sarif ./benchmarks/python-sast-sqli/codeql.sarif

# 3. Run verification-gated remediation in local dry-run mode (0 GPUs required for deterministic bumps)
openremedy remediate \
  --repo ./benchmarks/python-pkg-cve \
  --trivy ./benchmarks/python-pkg-cve/trivy.json \
  --sandbox local \
  --dry-run

# 4. Run SAST remediation with a local vLLM / Ollama OpenAI-compatible endpoint
openremedy remediate \
  --repo ./benchmarks/python-sast-sqli \
  --sarif ./benchmarks/python-sast-sqli/codeql.sarif \
  --enable-llm \
  --llm-base-url http://localhost:8000/v1 \
  --llm-model Qwen/Qwen3-Coder-30B-A3B-Instruct \
  --sandbox docker \
  --dry-run

# 5. Run the multi-language benchmark scorecard (deterministic or against any local/API LLM)
openremedy eval --benchmarks-dir ./benchmarks --sandbox local

# 6. Search or sync Fix-Memory RAG store from verified trajectories
openremedy memory sync --trajectories trajectories/runs.jsonl --memory-file memory/fix_memory.jsonl
openremedy memory search --cwe CWE-089 --ecosystem python --memory-file memory/fix_memory.jsonl

# 7. Export logged trajectories into SFT or DPO fine-tuning datasets
openremedy export-dataset --input trajectories/runs.jsonl --format dpo --output trajectories/dpo.jsonl
```

---

## Using On-Prem with GitHub Enterprise Server

```bash
export GITHUB_TOKEN="ghp_..."
export GITHUB_API_URL="https://ghe.example.com/api/v3"

openremedy remediate \
  --repo /workspaces/example-service \
  --trivy trivy.json \
  --sarif codeql.sarif \
  --sandbox docker \
  --github-repo example-org/example-service \
  --open-pr
```

---

## Extending OpenRemedy (Plugins & New Languages)

- **Add a new language:** Drop a 15-line YAML profile in `src/openremedy/ecosystems/profiles/<lang>.yaml` (or add `.remediate.yaml` to any repository).
- **Add a scanner, fixer, sandbox, or SCM plugin:** Implement the corresponding `Protocol` in `src/openremedy/plugins/base.py` and register it via Python entry points in `pyproject.toml`.

---

## License

Apache License 2.0 — see [LICENSE](LICENSE).
