# CLI Reference

| Command | Purpose |
| :--- | :--- |
| `openremedy init --repo .` | Plug-and-play setup: auto-detects stack and generates `openremedy.yaml` + `.github/workflows/openremedy.yml` |
| `openremedy doctor --repo . [--llm-base-url ...] [--json-out ...]` | Pre-flight check for Python, `openremedy.yaml`, corporate proxy/CA, Git/SCM tokens, toolchains, scanners, and LLM |
| `openremedy discover --github-org <org> \| --gitlab-group <group> --out fleet-campaign.yaml` | Zero-touch org onboarding: enumerate active repos and generate a Wave-0 canary `fleet-campaign.yaml` |
| `openremedy detect --repo <path>` | Auto-detect language ecosystem and build/test/lockfile profile |
| `openremedy plan --repo . --reports-dir <dir> [--rollup] [--dedup-root-cause] [--waivers ...] [--runtime-context ...]` | Preview deduplicated, risk-scored `FixUnit` plan & Blast Radius tiers |
| `openremedy remediate --repo . --reports-dir <dir> [--shadow-mode --shadow-report ...] [--dry-run\|--open-pr] [--ocsf ...] [--mapper ... --mapped-report ...] [--event-sink-url ...] [--ndjson-sink ...]` | Full ingest → enrich → group → fix → verify → Blast Radius → Event Sinks / Shadow Report / PR / ITSM & ChatOps pipeline |
| `openremedy serve --host 0.0.0.0 --port 8080 [--db openremedy.db]` | Launch Enterprise Control Plane UI (`/ui`), REST API (`/docs`), webhooks, and Prometheus `/metrics` |
| `openremedy worker --db openremedy.db [--once]` | Run background remediation worker claiming queued jobs |
| `openremedy campaign {create\|list\|status\|advance\|pause\|resume\|abort}` | Orchestrate fleet-scale canary waves, circuit breakers, and org CVE burn-down |
| `openremedy crown-jewel {add\|list\|import}` | Tag business-critical Crown Jewel assets (`tier_0`..`tier_3`) with attributes, owners & mandatory Auto-Draft guardrails |
| `openremedy zero-day --query <CVE-or-pkg> [--campaign-out ...]` | Zero-Day War Room: pinpoint exposed Crown Jewels & emit an emergency Canary Fleet Campaign YAML |
| `openremedy executive-brief [--out brief.md] [--html-out brief.html]` | Export a 1-page CISO/CTO Executive Security & Remediation Brief (Markdown & printable HTML-to-PDF) |
| `openremedy waiver {create\|list\|revoke}` | Manage auditable, time-bound vulnerability waivers |
| `openremedy sla-report --db openremedy.db [--markdown-out ...] [--fail-on-breach]` | Audit SLA compliance, overdue deadlines, and expiring waivers |
| `openremedy root-cause --repo . --trivy ... [--upstream-map ...]` | Detect shared base images, Terraform modules, and parent POMs to prevent duplicate PRs |
| `openremedy watch-prs --trajectory-file runs.jsonl [--auto-rebase] [--self-heal]` | Inspect GitHub/GitLab PR CI status, rebase stale branches, and export self-heal feedback |
| `openremedy sync-feedback [--vex-out rejected.openvex.json]` | Sync PR/MR merge outcomes into trajectories, Fix-Memory, and OpenVEX v0.2.0 |
| `openremedy memory {list\|sync\|search}` | Inspect and search Fix-Memory RAG examples |
| `openremedy export-dataset --format {sft\|dpo\|rlvr}` | Export redacted fine-tuning datasets |
| `openremedy eval --benchmarks-dir ./benchmarks` | Run built-in multi-language evaluation scorecard |
| `openremedy eval-compare <base.json> <cand.json>` | Compare two evaluation scorecards side by side |
| `openremedy benchmark-live --targets benchmarks/live-targets.yaml` | Run live real-scanner pre/post-scan benchmarks against upstream OSS targets |
| `openremedy eval-patcheval --manifest <file.jsonl>` | Evaluate LLM agent on PatchEval-Verified CVEs with PoC exploit verification |
