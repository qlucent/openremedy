# Try OpenRemedy Live (Zero Setup, Zero Retention)

Choose the zero-setup option that fits your repository privacy and testing needs:

---

## Option 1: Instant Browser Playground (GitHub Pages — Zero Retention)

Try OpenRemedy directly in your browser in **5 seconds** — with **zero installation, zero backend, zero cookies, and zero data retention**. Closing the browser tab wipes 100% of session memory.

[Launch Live Ephemeral Playground →](playground/index.html){ .md-button .md-button--primary }

**What you can do inside the Playground:**
- **Paste any public GitHub repository URL** (e.g. `qlucent/openremedy-demo-app`, `OWASP/NodeGoat`) for live **OSV.dev** CVE detection + Dockerfile & GitHub Actions hardening + blast-radius diffs + Dependency Graph.
- **Upload a private local Trivy, SARIF (CodeQL/Semgrep), or Checkov JSON report** — parsed 100% locally in your browser (`FileReader`), **zero bytes uploaded** to any server.
- Explore the **C-Level Exec View**, **War Room**, **Crown Jewels**, **Dependency Graph**, and **Custom Printable PDF / Markdown / CSV Reports**.

---

## Option 2: 1-Click Full Real Sandbox (GitHub Codespaces — Ephemeral Container)

Want the **complete Python backend**, real **Trivy / Semgrep / Checkov** scanners, full **sandboxed `pytest` / `mvn` / `npm test` verification**, and the live Control Plane UI with `--with-worker` — without installing anything on your laptop?

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/qlucent/openremedy)

- Runs inside your own private, isolated ephemeral GitHub Codespace container (free GitHub tier includes 60 hours/month).
- Automatically installs OpenRemedy, starts `openremedy serve --host 0.0.0.0 --port 8080 --with-worker`, and forwards port `8080` directly to `/ui`.
- Destroy the Codespace when finished — zero shared state, zero data retention.

---

## Option 3: 1-Line Ephemeral Docker Self-Run (Enterprise / Private Repos)

Test OpenRemedy against **private or internal repositories behind your corporate firewall** with a single self-cleaning Docker command (`--rm` wipes the container on exit):

```bash
# Run the full Control Plane UI + Embedded Worker locally on http://127.0.0.1:8080/ui
docker run --rm -p 8080:8080 ghcr.io/qlucent/openremedy:latest \
  serve --host 0.0.0.0 --port 8080 --with-worker
```

Or run a zero-PR **Shadow Mode** audit directly against a local repository mounted read-write:

```bash
docker run --rm -v "$(pwd):/workspace" ghcr.io/qlucent/openremedy:latest \
  remediate --repo /workspace --reports-dir /workspace/openremedy-reports \
  --shadow-mode --shadow-report /workspace/shadow-readiness.md
```
