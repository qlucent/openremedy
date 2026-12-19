# Executive Intelligence, Crown Jewels & Dependency Graph

OpenRemedy goes beyond BAU ("business as usual") scanner counts to deliver **decision-grade executive intelligence** for **CISOs, CTOs, VPs of Engineering, and ProdSec leads** alongside **interactive dependency & blast-radius graphs** for engineers.

---

## 1. CISO / CTO Executive Command Center (`/ui` → CISO / CTO Command)

![OpenRemedy CISO and CTO Command Center](screenshots/ciso-command-center.png)

### Zero-Day War Room — *"Are Our Crown Jewels Exposed Right Now?"*
Type any CVE ID, package name, or keyword (e.g., `CVE-2026-XXXXX`, `openssl`, `urllib3`, `xstream`) to immediately see:
- Which **Tier-0 / Tier-1 Crown Jewels** are affected
- Which exposed assets are **internet-facing** or **PCI/PII** regulated
- Whether a **sandbox-verified patch** is already ready
- **1-Click Launch Canary Campaign** to roll out fixes Wave-0 Canary first across all affected repositories

```bash
openremedy zero-day --query openssl --db openremedy.db --campaign-out zeroday-campaign.yaml
```

### Toxic Combinations Spotlight
Instead of drowning leadership in thousands of flat CVEs, OpenRemedy surfaces the critical few **Toxic Combinations**:
**Crown Jewel (`Tier-0` / `Tier-1`) + Internet-Facing / Runtime-Exposed / PCI / PII + Critical/High/KEV + Verified Fix Ready**, ranked by a 0–100 composite toxicity score.

### CTO Engineering Velocity & Bottleneck Split (`MTTVP` vs. `MTTM`)
- **MTTVP (Mean Time to Verified PR):** How fast security automation generates & sandbox-verifies a fix (minutes).
- **MTTM (Mean Time to Merge):** How long PRs wait for human review & merge (hours), broken down by owning team/repo so leadership sees whether the bottleneck is security tooling or PR review velocity.
- **Developer Tax & ROI:** Live PR merge rate, reject/revert rate, noisy findings suppressed via VEX, and estimated engineering hours saved.

### 1-Click Board / Quarterly Executive Risk Brief
Export a clean, 1-page printable **HTML-to-PDF** or **Markdown** board brief directly from `/ui` (`GET /api/v1/executive/brief?format=html|markdown`) or CLI:

```bash
openremedy executive-brief --db openremedy.db --out board-brief.md --html-out board-brief.html
```

---

## 2. Crown Jewels Registry (`Tier-0`..`Tier-3`)

![OpenRemedy Crown Jewels Registry](screenshots/crown-jewels.png)

Tag business-critical applications, APIs, containers, and cloud accounts via the `/ui` Registry, CLI, REST API (`POST /api/v1/crown-jewels`), or YAML manifest (`crown_jewels_file:` in `openremedy.yaml`):

```bash
openremedy crown-jewel add \
  --asset https://github.com/org/payments-checkout \
  --name "Payments Checkout API" \
  --tier tier_0 \
  --attr internet-facing --attr pci-dss --attr revenue-critical \
  --owner vp-payments@company.com \
  --team "Payments Core"
```

**Automatic Guardrails for Tagged Crown Jewels:**
- **Mandatory Auto-Draft Gate:** `Tier-0` and `Tier-1` Crown Jewels automatically open verified remediation PRs as **Draft PRs** (`require_draft_pr: true`) so mission-critical systems never merge blindly.
- **Tighter SLA Windows:** Tier-0 defaults to `24h` for CISA KEV and `48h` for `CRITICAL` findings.
- **Waiver Debt Visibility:** Any active risk-acceptance waiver touching a Crown Jewel is flagged in the Executive Risk-Acceptance Ledger.

---

## 3. Interactive Dependency & Blast-Radius Graph

![OpenRemedy Interactive Dependency and Blast-Radius Graph](screenshots/dependency-graph.png)

OpenRemedy provides **two** visual dependency graphs out of the box—with **zero external CDN dependencies** (100% air-gap safe):

1. **Interactive Air-Gapped SVG Graph Explorer (`/ui` → Dependency Graph):**
   - Switch between **Organization Fleet Topology** (*Domains → Remediation PRs → Crown Jewels & Breaking Conflicts*) and **Per-PR Blast Radius** (*Vulnerable Package/Base Image → Modified Files → Peer Conflicts → Impacted Call-Sites → Downstream Services*).
   - Gold rings highlight **Crown Jewels**, red dashed arrows highlight **Breaking Dependency Conflicts**, and clicking any node opens the live **Node Inspector** + copyable **PR-Ready Mermaid** source.
2. **Auto-Embedded Mermaid Graph in Every Pull Request:**
   - Every GitHub and GitLab PR opened by OpenRemedy automatically includes a color-coded `mermaid` flowchart showing what depends on the patched component and which sibling packages or runtime behaviors could break.
