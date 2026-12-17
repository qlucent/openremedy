# Security Policy

## Reporting a Vulnerability

Please report security issues privately via **GitHub Security Advisories** on `qlucent/openremedy` rather than opening a public issue. Include reproduction steps, affected component (sandbox, policy guard, redactor, or SCM plugin), and impact.

## Core Security Guarantees

OpenRemedy enforces defense-in-depth by default:

1. **Pre-LLM & Telemetry Redaction:** `SecretRedactor` scrubs cloud keys, VCS tokens, private keys, JWTs, database credentials, and PII before context leaves the workspace or enters trajectory/memory logs.
2. **Workspace Jail:** Multi-turn agent tools (`WorkspaceToolBelt`) reject absolute paths and `..` traversals outside the target repository.
3. **Ephemeral Hardened Sandboxes:** `DockerSandbox` runs with `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, strict memory/CPU/PID limits, zero SCM tokens, and `--network=none` during SAST test verification.
4. **Anti-Cheat & Secret-Leak Diff Policy Guard:** Blocks scanner suppressions (`# nosec`, `// lgtm`, `nosemgrep`, `@SuppressWarnings`, `.trivyignore`), deleted test assertions, CI workflow modifications, hardcoded secrets, and `[REDACTED:...]` corruption before any PR is created.
5. **Human-in-the-Loop Governance:** OpenRemedy never auto-merges Pull Requests or Merge Requests.
