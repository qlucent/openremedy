# Runtime Reachability, Root-Cause Routing & Rollup PR Mode

OpenRemedy v2.0 ships three enterprise signal & noise-reduction engines that work cleanly offline and in air-gapped CI pipelines:

## 1. Runtime Reachability & Production Exposure Enrichment

Ingests **CycloneDX runtime SBOMs**, **Tetragon / Falco eBPF process snapshots**, or declarative runtime YAML/JSON, and automatically scans repository Kubernetes manifests for internet-facing `Ingress`, `LoadBalancer`, and `NodePort` services:

```bash
openremedy remediate --repo . --trivy trivy.json \
  --runtime-context runtime-sbom.cdx.json \
  --skip-unreachable
```

- Internet-exposed + runtime-loaded vulnerabilities are automatically boosted to top priority.
- Confirmed unloaded build-time dependencies can be deprioritized or skipped via `--skip-unreachable`.

## 2. Root-Cause Routing & Upstream Deduplication

Detects when multiple services share the same **Docker runtime base image** (including multi-stage `AS` alias resolution), **remote Terraform module**, or **Maven `<parent>` POM/BOM**—preventing duplicate downstream PRs:

```bash
openremedy root-cause --repo . --trivy trivy.json --checkov checkov.json \
  --upstream-map upstreams.yaml --markdown-out root-cause.md

openremedy remediate --repo . --trivy trivy.json --dedup-root-cause
```

## 3. Rollup / Batch PR Mode

Eliminates developer PR fatigue by batching eligible **non-critical, non-major** SCA upgrades sharing a manifest into **1 atomic PR**, while keeping `CRITICAL`, CISA KEV, and breaking major upgrades isolated in dedicated fast-track or Draft PRs:

```bash
openremedy remediate --repo . --trivy trivy.json --rollup --rollup-max-packages 15
```
