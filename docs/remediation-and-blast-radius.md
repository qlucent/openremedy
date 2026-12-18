# Remediation Engine & Pre-PR Blast Radius

OpenRemedy never blindly opens breaking auto-PRs. Every single remediation candidate passes through four layered safety gates before a Pull Request is created.

---

## 1. Deterministic-First Fixers (Zero GPU, Sub-Second)

| Strategy | Fixer Plugin | What It Solves |
| :--- | :--- | :--- |
| `deterministic_bump` | `DeterministicBumpFixer` | Direct & transitive SCA bumps across 10 ecosystems, Maven `<properties>`, Gradle `ext`/Version Catalogs, NuGet CPM, atomic breaking co-upgrades (`urllib3 >= 2.0` + `requests`), Rollup batch PRs, and native lockfile sync (`--sync-lockfiles`). |
| `dockerfile_fix` | `DockerfileFixer` | Cross-scanner deduplicated Dockerfile hardening (`USER`, `--no-install-recommends`, `COPY`, `HEALTHCHECK`, tag pinning). |
| `iac_fix` | `IaCHardeningFixer` | Terraform HCL, anchor-free & comment-preserving Kubernetes YAML, Helm `values.yaml`, GitHub Actions workflows, and OpenAPI 3.x specs. |
| `semgrep_autofix` / `openrewrite` / `copacetic` | Native Tool Wrappers | Delegates to native deterministic autofixers when installed. |
| `llm_agent` | `LLMAgentFixer` | Used only when deterministic fixers cannot fix SAST code vulnerabilities. Supports multi-step tool-calling & single-shot modes with Fix-Memory RAG. |

---

## 2. Verification Sandbox & Anti-Cheat Policy Guard

Before any PR opens:
1. **`PatchPolicyGuard`:** Enforces max diff lines (`250`), max changed files (`10`), blocks inline scanner suppressions (`# nosec`, `nosemgrep`, `@SuppressWarnings`), blocks deleted test assertions, blocks hardcoded secrets, and honors `blocked_paths`.
2. **Build, Unit Tests & Rescan (`LocalSandbox` / `DockerSandbox` / `KubernetesSandbox`):** Auto-detects the ecosystem build & test commands (`pytest`, `npm test`, `go test`, `./mvnw test`, `./gradlew test`, `dotnet test`, `cargo test`) and verifies the patch compiles and passes tests.
3. **Optional PoC Exploit Verification (`--verify-poc`):** Reproduces the exploit pre-patch and verifies the patch blocks the exploit without breaking benign functionality.

---

## 3. Pre-PR Blast Radius & Dependency Impact Analyzer

Every PR includes a structured **Blast Radius Impact Report** computed 100% offline:

| Risk Tier | Default Action (`auto_draft_min_risk: medium`) | Typical Triggers |
| :---: | :--- | :--- |
| **CRITICAL** | **Auto-Draft PR** | Sibling peer dependency conflict (`requests < 2.31` vs `urllib3 2.8.0`), Terraform public-access restriction breaking external readers, or major breaking upgrade with high call-site fan-out. |
| **HIGH** | **Auto-Draft PR** | Major SemVer jump, Dockerfile `USER` / K8s `readOnlyRootFilesystem` runtime side-effects with linked manifests, or public function signature change. |
| **MEDIUM** | **Auto-Draft PR** | Minor version jump with direct code call-sites or multiple downstream internal modules. |
| **LOW** | **Ready-for-Review PR** | Surgical patch bump with zero conflicts and clean verification. |

Every PR body transparently separates:
- **Verified E2E by OpenRemedy** (policy guard, lockfile sync, build, tests)
- **Not Verified / Blind Spots** (staging traffic, external service consumers, live `terraform plan`)
- **Pre-Merge Developer Checklist**
