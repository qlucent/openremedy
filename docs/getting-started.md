# Plug & Play Setup Guide

Go from zero to automated, verification-gated remediation PRs in **under 3 minutes**.

---

## 1. Install OpenRemedy

=== "pip (Recommended)"
    ```bash
    pip install openremedy
    # Optional: FastAPI Control Plane & PostgreSQL backend
    pip install "openremedy[server,postgres]"
    ```

=== "Docker / Container"
    ```bash
    docker pull ghcr.io/qlucent/openremedy:latest
    docker run --rm ghcr.io/qlucent/openremedy:latest --help
    ```

=== "Kubernetes (Helm)"
    ```bash
    helm upgrade --install openremedy ./charts/openremedy \
      -n openremedy --create-namespace
    ```

---

## 2. One-Command Repository Setup (`openremedy init`)

Run `openremedy init` inside any repository. OpenRemedy inspects your stack (Python, Node, Go, Java Maven/Gradle, .NET, Rust, Ruby, PHP, Docker, Terraform, Kubernetes, Helm, OpenAPI) and generates:

1. **`openremedy.yaml`** — safe Policy-as-Code defaults (Auto-Draft Gate, Rollup PR Mode, Root-Cause Routing, SLA windows).
2. **`.github/workflows/openremedy.yml`** — a ready-to-run GitHub Actions workflow that runs open-source scanners into `openremedy-reports/` and opens verified PRs automatically.

```bash
openremedy init --repo .
git add openremedy.yaml .github/workflows/openremedy.yml
git commit -m "Enable OpenRemedy automated remediation"
git push
```

---

## 3. Local Dry-Run (Zero PRs Opened Until You Are Ready)

Drop **any** scanner reports (`.json` or `.sarif`) into a folder and run with `--reports-dir`:

```bash
mkdir -p openremedy-reports

# Run whichever scanners you already use:
trivy fs --format json -o openremedy-reports/trivy.json .
checkov -d . -o json --soft-fail > openremedy-reports/checkov.json

# Preview the prioritized plan + Blast Radius risk tiers:
openremedy plan --repo . --reports-dir openremedy-reports

# Generate & locally verify patches without pushing to GitHub:
openremedy remediate --repo . --reports-dir openremedy-reports --dry-run
```

Verified diffs are written locally to `.openremedy-patches/` for inspection. When ready to open live PRs, swap `--dry-run` for `--open-pr --github-repo owner/repo` (with `GITHUB_TOKEN` set).

---

## 4. CI/CD Pipeline Integration

=== "GitHub Actions / GHE"
    ```yaml
    jobs:
      remediate:
        uses: qlucent/openremedy/.github/workflows/reusable-remediate.yml@main
        with:
          trivy-report: openremedy-reports/trivy.json
          checkov-report: openremedy-reports/checkov.json
          sarif-report: openremedy-reports/codeql.sarif
          open-pr: true
          max-prs: "5"
    ```

=== "GitLab CI"
    ```yaml
    include:
      - remote: "https://raw.githubusercontent.com/qlucent/openremedy/main/ci/gitlab-remediate.yml"

    security-remediate:
      extends: .openremedy_remediate
      variables:
        OPENREMEDY_TRIVY_REPORT: "openremedy-reports/trivy.json"
        OPENREMEDY_DRY_RUN: "false"
    ```

=== "Harness / Jenkins / Argo"
    ```bash
    docker run --rm -v "$PWD:/workspace" \
      -e GITHUB_TOKEN="$GITHUB_TOKEN" \
      ghcr.io/qlucent/openremedy:latest remediate \
        --repo /workspace \
        --reports-dir /workspace/openremedy-reports \
        --github-repo my-org/my-service \
        --open-pr --sync-lockfiles
    ```
