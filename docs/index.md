# OpenRemedy

**Open-source, scanner-agnostic, verification-gated End-to-End Vulnerability Remediation Control Plane.**

OpenRemedy turns raw security findings from your existing scanners into **verified, blast-radius-analyzed, policy-guarded Pull Requests** across **Packages (SCA), Containers, Code (SAST), Cloud & IaC, API Security, CI/CD Supply Chain, and Secrets**—without vendor lock-in or mandatory cloud GPUs.

[Try Live Browser Playground (Zero Retention) →](playground/index.html){ .md-button .md-button--primary }
[Open 1-Click Codespaces Sandbox →](https://codespaces.new/qlucent/openremedy){ .md-button }

---

## Try Instantly (Zero Retention)

- **Browser Playground (5 seconds, \$0):** Paste any public GitHub repo URL (live OSV.dev scan) or drop a private Trivy/SARIF JSON file locally in [Try Live Playground](playground.md) — strictly in browser RAM, 100% wiped on tab close.
- **1-Line Ephemeral Docker (Enterprise / Private Repos):**

```bash
docker run --rm -p 8080:8080 ghcr.io/qlucent/openremedy:latest \
  serve --host 0.0.0.0 --port 8080 --with-worker
# Open http://127.0.0.1:8080/ui
```

---

## Plug & Play in 3 Minutes

```bash
# 1. Install OpenRemedy
pip install openremedy

# 2. Auto-detect your stack and generate openremedy.yaml + GitHub Actions workflow
openremedy init --repo .

# 3. Drop any scanner JSON/SARIF files into ./openremedy-reports and run
openremedy remediate --repo . --reports-dir ./openremedy-reports --dry-run
```

Want to inspect everything visually in your browser?

```bash
openremedy serve --host 127.0.0.1 --port 8080
# Open http://127.0.0.1:8080/ui
```

---

## Why Teams Adopt OpenRemedy

| Capability | How OpenRemedy Helps |
| :--- | :--- |
| **Zero-Config Report Ingestion (`--reports-dir`)** | Drop Trivy, SARIF (CodeQL), Checkov, Semgrep, OSV-Scanner, Grype, Gitleaks, Prowler, or Spectral files into one folder—OpenRemedy auto-detects every format. |
| **Deterministic-First, LLM-Fallback** | Fixes packages, Dockerfiles, Terraform, Kubernetes, Helm, GitHub Actions, and OpenAPI in `< 0.5s` with **zero GPU cost**; invokes local Ollama/vLLM or OpenAI-compatible LLMs only for complex SAST code patches. |
| **Pre-PR Blast Radius & Auto-Draft Gate** | Offline dependency conflict, call-site, runtime side-effect, and service consumer analysis automatically opens `MEDIUM`/`HIGH`/`CRITICAL` impact PRs as **Draft PRs**—never blindly breaking production. |
| **Enterprise Scale Out of the Box** | Fleet Campaigns (Canary Wave 0 + automatic failure-rate circuit breaker), SLA & Expiring Waivers, Root-Cause Routing, Rollup PR Mode, and Runtime Exposure Enrichment. |
| **Closed-Loop Self-Learning** | Merged PRs feed **Fix-Memory RAG**; rejected PRs emit **OpenVEX v0.2.0**; passes, failures, and human edits export redacted **SFT / DPO / RLVR** fine-tuning datasets. |

---

## Live Proven Results on Real Repositories

- **`GoogleCloudPlatform/microservices-demo` (Online Boutique, 21k+ stars):** Cross-scanner deduplicated 160 findings across 12 services; Root-Cause Routing prevented **7 duplicate downstream PRs**; auto-detected both K8s internet endpoints (`Ingress/frontend-ingress`, `LoadBalancer/frontend-external`).
- **`WebGoat/WebGoat` (9.5k+ stars, Java 25 / Spring Boot 4):** Resolved Maven `<xstream.version>` property indirection clearing **23 CVEs** in a 1-line PR with **136/136 JUnit 5 tests passing**.
- **`OWASP/NodeGoat` (Node.js):** **5/5 PRs passed real `npm ci` + `node -c`** with native lockfile sync and `CRITICAL` peer conflict auto-drafting; Rollup Mode batched 7 patch/minor upgrades into 1 atomic PR.
- **8 Real Vulnerable OSS Benchmarks:** **1,139 / 1,505 findings eliminated (75.7%)** across Trivy, Checkov, Semgrep, and `govulncheck` in 97 seconds with zero GPU.

---

## Explore the Documentation

- **[Plug & Play Setup](getting-started.md)** — Install, run `openremedy init`, and wire GitHub Actions / GitLab CI / Harness CI.
- **[Domains, Scanners & Formats](domains-and-scanners.md)** — Exact scanner formats and copy-paste commands for all 7 domains.
- **[Remediation & Blast Radius](remediation-and-blast-radius.md)** — How fixes are generated, verified, policy-guarded, and risk-tiered.
- **[Executive Intelligence, Crown Jewels & Graph](executive-intelligence.md)** — CISO/CTO Command Center, Crown Jewels (`Tier-0`..`Tier-3`), Zero-Day War Room, Toxic Combinations, Board Brief export, and Interactive Dependency & Blast-Radius Graphs.
- **[Enterprise Plug & Play](enterprise-integrations.md)** — OCSF & YAML commercial scanner mappers (Wiz/Qualys/Tenable/Traceable/Akamai), Splunk/Datadog/Elastic/S3 sinks, OIDC RBAC + audit log, Teams/ServiceNow/PagerDuty, proxy/CA `doctor`, and zero-touch `discover` + `--shadow-mode`.
- **[Enterprise Scale](fleet-campaigns.md)** — Fleet Campaigns, SLA & Time-Bound Waivers, Root-Cause Routing, Rollup PRs, and Runtime Exposure.
- **[Control Plane UI & REST API](control-plane-ui.md)** — Live UI screenshots, webhooks, Bearer auth, and Prometheus metrics.
- **[Local LLMs & Fine-Tuning](llm-and-finetuning.md)** — Running with Ollama/vLLM, Fix-Memory RAG, and LoRA SFT/DPO/RLVR exports.
