# Contributing to OpenRemedy

We welcome contributions across scanners, language ecosystem profiles, deterministic fixers, sandbox verifiers, and vulnerable benchmark apps!

## Development Setup

```bash
pip install -e ".[dev]"
pytest
ruff check src tests
```

## High-Impact Ways to Contribute

1. **Ecosystem Profiles:** Add `src/openremedy/ecosystems/profiles/<lang>.yaml` for Rust, .NET, Ruby, PHP, or Terraform.
2. **Scanner Plugins:** Add adapters for Semgrep JSON, Grype, Checkmarx, SonarQube, or DefectDojo.
3. **SCM Providers:** Add GitLab, Bitbucket, or Azure DevOps adapters implementing `SCMPlugin`.
4. **Benchmark Fixtures:** Add small, self-contained vulnerable apps with unit tests under `benchmarks/` to test fixer pass rates across models.

## Security Policy

All PRs touching sandbox execution or diff policy guardrails must preserve strict anti-cheat checks and zero-secret container isolation.
