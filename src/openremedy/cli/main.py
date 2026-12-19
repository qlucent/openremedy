"""OpenRemedy CLI: remediate, plan, detect, and export fine-tuning datasets."""

from __future__ import annotations

import os
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from openremedy import __version__
from openremedy.core.config import load_config
from openremedy.core.evaluator import compare_eval_reports, run_benchmark_suite
from openremedy.core.grouper import group_findings
from openremedy.core.models import Finding, Severity
from openremedy.core.orchestrator import OrchestratorConfig, RemediationOrchestrator
from openremedy.core.policy import PatchPolicyGuard
from openremedy.core.reachability import StaticReachabilityAnalyzer
from openremedy.core.vex import VexStatement, apply_vex_filter, load_vex_statements
from openremedy.ecosystems.detector import detect_ecosystem
from openremedy.plugins.fixers.copacetic import CopaceticFixer
from openremedy.plugins.fixers.deterministic import DeterministicBumpFixer
from openremedy.plugins.fixers.dockerfile import DockerfileFixer
from openremedy.plugins.fixers.iac import IaCHardeningFixer
from openremedy.plugins.fixers.llm_agent import LLMAgentFixer
from openremedy.plugins.fixers.openrewrite import OpenRewriteFixer
from openremedy.plugins.fixers.renovate import RenovateFixer
from openremedy.plugins.fixers.semgrep_autofix import SemgrepAutofixFixer
from openremedy.plugins.llm.openai_compat import OpenAICompatLLM
from openremedy.plugins.sandboxes.docker import DockerSandbox
from openremedy.plugins.sandboxes.local import LocalSandbox
from openremedy.plugins.scanners.auto import ingest_reports_directory
from openremedy.plugins.scanners.checkov import CheckovScanner
from openremedy.plugins.scanners.gitleaks import GitleaksScanner
from openremedy.plugins.scanners.grype import GrypeScanner
from openremedy.plugins.scanners.mapped import MappedJsonScanner
from openremedy.plugins.scanners.ocsf import OcsfScanner
from openremedy.plugins.scanners.osv import OsvScanner
from openremedy.plugins.scanners.prowler import ProwlerScanner
from openremedy.plugins.scanners.sarif import SarifScanner
from openremedy.plugins.scanners.semgrep import SemgrepScanner
from openremedy.plugins.scanners.spectral import SpectralScanner
from openremedy.plugins.scanners.trivy import TrivyScanner
from openremedy.plugins.scm.github import GitHubSCM
from openremedy.plugins.scm.gitlab import GitLabSCM
from openremedy.plugins.scm.local_git import LocalGitSCM
from openremedy.telemetry.feedback import sync_pr_feedback
from openremedy.telemetry.memory import FixMemoryStore
from openremedy.telemetry.trajectory import TrajectoryStore

app = typer.Typer(
    name="openremedy",
    help="Open-source, verification-gated E2E vulnerability remediation CLI.",
    no_args_is_help=True,
)
memory_app = typer.Typer(
    name="memory",
    help="Manage Fix-Memory RAG store of verified remediation examples.",
    no_args_is_help=True,
)
app.add_typer(memory_app, name="memory")
campaign_app = typer.Typer(
    name="campaign",
    help="Orchestrate fleet-scale remediation campaigns (canary waves, circuit breakers, org CVE burn-down).",
    no_args_is_help=True,
)
app.add_typer(campaign_app, name="campaign")
waiver_app = typer.Typer(
    name="waiver",
    help="Manage auditable, time-bound vulnerability waivers and SLA risk acceptances.",
    no_args_is_help=True,
)
app.add_typer(waiver_app, name="waiver")
console = Console()


def _ingest_reports(
    sarif: list[Path],
    trivy: list[Path],
    semgrep: list[Path] | None = None,
    grype: list[Path] | None = None,
    checkov: list[Path] | None = None,
    osv: list[Path] | None = None,
    gitleaks: list[Path] | None = None,
    prowler: list[Path] | None = None,
    spectral: list[Path] | None = None,
    ocsf: list[Path] | None = None,
    mapper: Path | None = None,
    mapped_report: list[Path] | None = None,
    reports_dir: Path | None = None,
    repo_url: str = "",
) -> list[Finding]:
    findings: list[Finding] = []
    sarif_scanner = SarifScanner()
    trivy_scanner = TrivyScanner()
    semgrep_scanner = SemgrepScanner()
    grype_scanner = GrypeScanner()
    checkov_scanner = CheckovScanner()
    osv_scanner = OsvScanner()
    gitleaks_scanner = GitleaksScanner()
    prowler_scanner = ProwlerScanner()
    spectral_scanner = SpectralScanner()
    ocsf_scanner = OcsfScanner()

    for path in sarif:
        findings.extend(sarif_scanner.ingest(path, repo_url=repo_url))
    for path in trivy:
        findings.extend(trivy_scanner.ingest(path, repo_url=repo_url))
    for path in semgrep or []:
        findings.extend(semgrep_scanner.ingest(path, repo_url=repo_url))
    for path in grype or []:
        findings.extend(grype_scanner.ingest(path, repo_url=repo_url))
    for path in checkov or []:
        findings.extend(checkov_scanner.ingest(path, repo_url=repo_url))
    for path in osv or []:
        findings.extend(osv_scanner.ingest(path, repo_url=repo_url))
    for path in gitleaks or []:
        findings.extend(gitleaks_scanner.ingest(path, repo_url=repo_url))
    for path in prowler or []:
        findings.extend(prowler_scanner.ingest(path, repo_url=repo_url))
    for path in spectral or []:
        findings.extend(spectral_scanner.ingest(path, repo_url=repo_url))
    for path in ocsf or []:
        findings.extend(ocsf_scanner.ingest(path, repo_url=repo_url))
    if mapper is not None and mapped_report:
        m_scanner = MappedJsonScanner.from_yaml(mapper)
        for path in mapped_report:
            findings.extend(m_scanner.ingest(path, repo_url=repo_url))
    if reports_dir is not None:
        auto_findings, _ = ingest_reports_directory(reports_dir, repo_url=repo_url)
        findings.extend(auto_findings)
    return findings


def _load_vex_files(vex_paths: list[Path]) -> list[VexStatement]:
    statements: list[VexStatement] = []
    for path in vex_paths:
        statements.extend(load_vex_statements(path))
    return statements


def _publish_outcomes_to_control_plane(
    *,
    control_plane_url: str,
    token: str | None,
    repo_url: str,
    outcomes: list,
) -> int:
    """Stream opened/verified PRs, diffs, and Blast Radius ImpactReports to `POST /api/v1/prs`."""
    import httpx

    base = control_plane_url.rstrip("/")
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    sent = 0
    with httpx.Client(timeout=15.0) as client:
        for o in outcomes:
            if o.status not in {"pr_opened", "dry_run_verified", "shadow_verified"}:
                continue
            pr_url = o.pr_url or (f"shadow://{repo_url}/{o.fix_unit.id}" if o.status == "shadow_verified" else f"dry-run://{repo_url}/{o.fix_unit.id}")
            compact_findings = [
                {
                    "cve_id": f.cve_id,
                    "rule_id": f.rule_id,
                    "package_name": f.package_name,
                    "installed_version": f.installed_version,
                    "fixed_version": f.fixed_version,
                    "severity": f.severity.value,
                    "scanner": f.scanner,
                    "title": f.title,
                    "is_kev": bool(f.is_kev),
                }
                for f in o.fix_unit.findings[:50]
            ]
            payload = {
                "pr_url": pr_url,
                "repo_url": repo_url,
                "fix_unit_id": o.fix_unit.id,
                "severity": o.fix_unit.max_severity.value,
                "domain": o.fix_unit.domain.value,
                "risk_level": o.impact.risk_level.value if o.impact else "low",
                "draft": bool(o.draft),
                "impact": o.impact.model_dump() if o.impact else {},
                "patch_diff": o.patch.diff if o.patch else "",
                "findings": compact_findings,
            }
            try:
                resp = client.post(f"{base}/api/v1/prs", json=payload, headers=headers)
                if resp.status_code < 300:
                    sent += 1
            except httpx.HTTPError:
                continue
    return sent


@app.command()
def version() -> None:
    """Show OpenRemedy version."""
    console.print(f"openremedy {__version__}")


@app.command()
def detect(
    repo: Path = typer.Option(Path("."), "--repo", help="Path to target repository"),
) -> None:
    """Auto-detect repository ecosystem and build/test profile."""
    profile = detect_ecosystem(repo)
    console.print_json(data=profile)


@app.command()
def plan(
    repo: Path = typer.Option(Path("."), "--repo", help="Local path to repository (for reachability analysis)"),
    sarif: list[Path] = typer.Option([], "--sarif", help="SARIF 2.1.0 report(s) (CodeQL, Semgrep, etc.)"),
    trivy: list[Path] = typer.Option([], "--trivy", help="Trivy JSON report(s)"),
    semgrep: list[Path] = typer.Option([], "--semgrep", help="Semgrep JSON report(s)"),
    grype: list[Path] = typer.Option([], "--grype", help="Anchore Grype JSON report(s)"),
    checkov: list[Path] = typer.Option([], "--checkov", help="Checkov IaC JSON report(s)"),
    osv: list[Path] = typer.Option([], "--osv", help="Google OSV-Scanner JSON report(s)"),
    gitleaks: list[Path] = typer.Option([], "--gitleaks", help="Gitleaks JSON report(s) (secrets auto-redacted)"),
    prowler: list[Path] = typer.Option([], "--prowler", help="Prowler Cloud CSPM OCSF/JSON report(s)"),
    spectral: list[Path] = typer.Option([], "--spectral", help="Spectral OpenAPI security linter JSON report(s)"),
    ocsf: list[Path] = typer.Option([], "--ocsf", help="Generic OCSF JSON/NDJSON report(s) (Wiz, AWS Security Hub, Tenable, CrowdStrike)"),
    mapper: Path | None = typer.Option(None, "--mapper", help="Declarative YAML field-mapper (e.g. examples/mappers/wiz.yaml)"),
    mapped_report: list[Path] = typer.Option([], "--mapped-report", help="Vendor JSON/NDJSON report(s) to ingest via --mapper"),
    reports_dir: Path | None = typer.Option(
        None,
        "--reports-dir",
        help="Plug-and-play directory: auto-detects and ingests any Trivy/SARIF/Checkov/Semgrep/OSV/Grype/Gitleaks/Prowler/Spectral reports",
    ),
    vex: list[Path] = typer.Option([], "--vex", help="OpenVEX or CycloneDX VEX JSON file(s)"),
    analyze_reachability: bool = typer.Option(
        False,
        "--analyze-reachability",
        help="Run static import & govulncheck reachability analysis against --repo",
    ),
    govulncheck: Path | None = typer.Option(None, "--govulncheck", help="Optional `govulncheck -json` report"),
    skip_unreachable: bool = typer.Option(False, "--skip-unreachable", help="Skip proven-unreachable findings"),
    waivers: Path | None = typer.Option(None, "--waivers", help="YAML/JSON file of time-bound waivers"),
    dedup_root_cause: bool = typer.Option(
        False,
        "--dedup-root-cause",
        help="Collapse duplicate downstream PRs sharing the same base image, Terraform module, or parent POM",
    ),
    rollup: bool = typer.Option(
        False,
        "--rollup",
        help="Batch eligible non-critical, non-major package upgrades per manifest into 1 Rollup PR",
    ),
    rollup_max_packages: int = typer.Option(15, "--rollup-max-packages", help="Max packages per Rollup PR"),
    runtime_context: Path | None = typer.Option(
        None,
        "--runtime-context",
        help="Runtime SBOM (CycloneDX), eBPF/Tetragon snapshot, or runtime exposure YAML/JSON",
    ),
    repo_url: str = typer.Option("", "--repo-url", help="Repository URL for asset attribution"),
    min_severity: Severity = typer.Option(Severity.MEDIUM, "--min-severity"),
) -> None:
    """Ingest findings, deduplicate, group into FixUnits, and print the prioritized remediation plan."""
    from openremedy.core.root_cause import analyze_root_causes
    from openremedy.core.runtime_exposure import RuntimeExposureEnricher
    from openremedy.core.sla import apply_waiver_filter, load_waivers_file

    findings = _ingest_reports(
        sarif,
        trivy,
        semgrep=semgrep,
        grype=grype,
        checkov=checkov,
        osv=osv,
        gitleaks=gitleaks,
        prowler=prowler,
        spectral=spectral,
        ocsf=ocsf,
        mapper=mapper,
        mapped_report=mapped_report,
        reports_dir=reports_dir,
        repo_url=repo_url,
    )
    if analyze_reachability or govulncheck is not None:
        findings = StaticReachabilityAnalyzer().analyze(
            findings,
            workspace_dir=repo,
            govulncheck_report=govulncheck,
        ).findings
    rt_path = runtime_context
    if rt_path is not None and rt_path.exists():
        rt_res = RuntimeExposureEnricher().enrich(
            findings,
            workspace_dir=repo,
            runtime_context_path=rt_path,
        )
        findings = rt_res.findings
    vex_res = apply_vex_filter(findings, _load_vex_files(vex))
    active_findings = vex_res.active_findings
    waived_count = 0
    if waivers is not None and waivers.exists():
        active_findings, waived_list, expired_w = apply_waiver_filter(
            active_findings, load_waivers_file(waivers), repo_url=repo_url
        )
        waived_count = len(waived_list)
        if expired_w:
            console.print(
                f"[yellow]Warning: {len(expired_w)} expired waiver(s) re-surfaced findings: "
                f"{', '.join(w.id for w in expired_w)}[/yellow]"
            )
    units = group_findings(
        active_findings,
        min_severity=min_severity,
        skip_unreachable=skip_unreachable,
        rollup_low_risk=rollup,
        rollup_max_packages=rollup_max_packages,
    )
    if dedup_root_cause:
        units, rc_res = analyze_root_causes(units, repo)
        if rc_res.suppressed_downstream_units:
            console.print(
                f"[cyan]Root-Cause Routing collapsed {rc_res.suppressed_downstream_units} duplicate downstream FixUnit(s) "
                f"across {len(rc_res.clusters)} shared upstream cluster(s).[/cyan]"
            )

    suppressed_bits: list[str] = []
    if vex_res.suppressed:
        suppressed_bits.append(f"{len(vex_res.suppressed)} VEX-suppressed")
    if waived_count:
        suppressed_bits.append(f"{waived_count} waived")
    suppressed_note = f", {', '.join(suppressed_bits)}" if suppressed_bits else ""
    table = Table(title=f"OpenRemedy Plan ({len(findings)} findings -> {len(units)} FixUnits{suppressed_note})")
    table.add_column("FixUnit ID", style="cyan", no_wrap=True)
    table.add_column("Domain", no_wrap=True)
    table.add_column("Sev", no_wrap=True)
    table.add_column("Risk", no_wrap=True)
    table.add_column("Score", justify="right", no_wrap=True)
    table.add_column("Strategy", style="green", no_wrap=True)
    table.add_column("Summary")

    from openremedy.core.impact import ImpactAnalyzer

    analyzer = ImpactAnalyzer()
    for u in units:
        imp = analyzer.analyze(repo, u)
        table.add_row(
            u.id,
            u.domain.value,
            u.max_severity.value.upper(),
            imp.risk_level.value.upper(),
            str(u.priority_score),
            u.recommended_strategy.value,
            u.summary,
        )
    console.print(table)


@app.command()
def remediate(
    repo: Path = typer.Option(Path("."), "--repo", help="Local path to target repository"),
    sarif: list[Path] = typer.Option([], "--sarif", help="SARIF 2.1.0 report(s)"),
    trivy: list[Path] = typer.Option([], "--trivy", help="Trivy JSON report(s)"),
    semgrep: list[Path] = typer.Option([], "--semgrep", help="Semgrep JSON report(s)"),
    grype: list[Path] = typer.Option([], "--grype", help="Anchore Grype JSON report(s)"),
    checkov: list[Path] = typer.Option([], "--checkov", help="Checkov IaC JSON report(s)"),
    osv: list[Path] = typer.Option([], "--osv", help="Google OSV-Scanner JSON report(s)"),
    gitleaks: list[Path] = typer.Option([], "--gitleaks", help="Gitleaks JSON report(s) (secrets auto-redacted)"),
    prowler: list[Path] = typer.Option([], "--prowler", help="Prowler Cloud CSPM OCSF/JSON report(s)"),
    spectral: list[Path] = typer.Option([], "--spectral", help="Spectral OpenAPI security linter JSON report(s)"),
    ocsf: list[Path] = typer.Option([], "--ocsf", help="Generic OCSF JSON/NDJSON report(s) (Wiz, AWS Security Hub, Tenable, CrowdStrike)"),
    mapper: Path | None = typer.Option(None, "--mapper", help="Declarative YAML field-mapper (e.g. examples/mappers/wiz.yaml)"),
    mapped_report: list[Path] = typer.Option([], "--mapped-report", help="Vendor JSON/NDJSON report(s) to ingest via --mapper"),
    reports_dir: Path | None = typer.Option(
        None,
        "--reports-dir",
        help="Plug-and-play directory: auto-detects and ingests any Trivy/SARIF/Checkov/Semgrep/OSV/Grype/Gitleaks/Prowler/Spectral reports",
    ),
    vex: list[Path] = typer.Option([], "--vex", help="OpenVEX or CycloneDX VEX JSON file(s)"),
    analyze_reachability: bool = typer.Option(
        False,
        "--analyze-reachability",
        help="Run static import & govulncheck reachability analysis against --repo",
    ),
    govulncheck: Path | None = typer.Option(None, "--govulncheck", help="Optional `govulncheck -json` report"),
    skip_unreachable: bool = typer.Option(False, "--skip-unreachable", help="Skip proven-unreachable findings"),
    verify_poc: bool = typer.Option(False, "--verify-poc", help="Enable PoC-first exploit verification for SAST patches"),
    sandbox: str = typer.Option("local", "--sandbox", help="Verification sandbox: 'docker' or 'local'"),
    enable_llm: bool = typer.Option(False, "--enable-llm", help="Enable OpenAI-compatible LLM agent fixer"),
    llm_base_url: str | None = typer.Option(None, "--llm-base-url", help="vLLM / Ollama / OpenAI base URL"),
    llm_model: str | None = typer.Option(None, "--llm-model", help="Model name"),
    llm_reasoning_effort: str | None = typer.Option(None, "--llm-reasoning-effort", help="none | low | medium | high"),
    llm_timeout: float = typer.Option(180.0, "--llm-timeout", help="LLM HTTP timeout in seconds"),
    agent_mode: str = typer.Option("auto", "--agent-mode", help="LLM agent mode: auto | tools | single"),
    github_repo: str | None = typer.Option(None, "--github-repo", help="GitHub owner/repo for PR creation"),
    github_api_url: str | None = typer.Option(None, "--github-api-url", help="GitHub or GHE /api/v3 URL"),
    gitlab_project: str | None = typer.Option(None, "--gitlab-project", help="GitLab group/repo for MR creation"),
    gitlab_url: str | None = typer.Option(None, "--gitlab-url", help="GitLab.com or self-hosted GitLab URL"),
    dry_run: bool = typer.Option(True, "--dry-run/--open-pr", help="Export verified patches locally or open PRs"),
    max_prs: int | None = typer.Option(None, "--max-prs", help="Maximum PRs per run (overrides openremedy.yaml)"),
    min_severity: Severity | None = typer.Option(None, "--min-severity", help="Minimum severity (overrides openremedy.yaml)"),
    config_file: Path | None = typer.Option(None, "--config", help="Path to openremedy.yaml policy config"),
    trajectory_file: Path = typer.Option(Path("trajectories/runs.jsonl"), "--trajectory-file"),
    memory_file: Path | None = typer.Option(None, "--memory-file", help="Fix-Memory JSONL store for RAG"),
    summary_out: Path | None = typer.Option(None, "--summary-out", help="Write Markdown CI job summary"),
    json_out: Path | None = typer.Option(None, "--json-out", help="Write machine-readable JSON outcomes"),
    backstage_catalog: list[Path] = typer.Option([], "--backstage-catalog", help="Backstage catalog-info.yaml file(s)"),
    asset_map: Path | None = typer.Option(None, "--asset-map", help="Declarative asset-map.yaml ownership map"),
    slack_webhook: str | None = typer.Option(None, "--slack-webhook", envvar="SLACK_WEBHOOK_URL"),
    slack_channel: str | None = typer.Option(None, "--slack-channel", help="Slack channel override"),
    jira_url: str | None = typer.Option(None, "--jira-url", help="Jira base URL"),
    jira_project: str | None = typer.Option(None, "--jira-project", help="Jira project key"),
    jira_email: str | None = typer.Option(None, "--jira-email", help="Jira email for Basic Auth"),
    jira_token: str | None = typer.Option(None, "--jira-token", envvar="JIRA_API_TOKEN"),
    control_plane_url: str | None = typer.Option(
        None,
        "--control-plane-url",
        envvar="OPENREMEDY_CONTROL_PLANE_URL",
        help="Optional OpenRemedy Control Plane URL to stream PRs, diffs & impact reports into /ui",
    ),
    control_plane_token: str | None = typer.Option(
        None,
        "--control-plane-token",
        envvar="OPENREMEDY_API_TOKEN",
        help="Optional Bearer token for --control-plane-url",
    ),
    sync_lockfiles: bool = typer.Option(
        True,
        "--sync-lockfiles/--no-sync-lockfiles",
        help="Regenerate native lockfiles (npm/go/poetry/cargo/bundle) when native toolchain is installed",
    ),
    waivers: Path | None = typer.Option(None, "--waivers", help="YAML/JSON file of time-bound waivers"),
    dedup_root_cause: bool = typer.Option(
        False,
        "--dedup-root-cause",
        help="Collapse duplicate downstream PRs sharing the same base image, Terraform module, or parent POM",
    ),
    rollup: bool = typer.Option(
        False,
        "--rollup",
        help="Batch eligible non-critical, non-major package upgrades per manifest into 1 Rollup PR",
    ),
    rollup_max_packages: int = typer.Option(15, "--rollup-max-packages", help="Max packages per Rollup PR"),
    runtime_context: Path | None = typer.Option(
        None,
        "--runtime-context",
        help="Runtime SBOM (CycloneDX), eBPF/Tetragon snapshot, or runtime exposure YAML/JSON",
    ),
    event_sink_url: str | None = typer.Option(
        None,
        "--event-sink-url",
        help="Stream CloudEvents/OCSF remediation events directly to Splunk HEC, Datadog, Elastic, Kafka REST, or webhook URL",
    ),
    event_sink_preset: str = typer.Option(
        "generic_webhook",
        "--event-sink-preset",
        help="Sink preset: generic_webhook | splunk_hec | datadog | elastic",
    ),
    ndjson_sink: Path | None = typer.Option(
        None,
        "--ndjson-sink",
        help="Directory or .jsonl path for partitioned CloudEvents/OCSF output (S3/GCS/Snowflake/BigQuery)",
    ),
    event_format: str = typer.Option("cloudevents", "--event-format", help="Event schema: cloudevents | ocsf"),
    shadow_mode: bool = typer.Option(
        False,
        "--shadow-mode",
        help="Audit-only rollout mode: generate & sandbox-verify patches with ZERO PRs opened and ZERO remote writes",
    ),
    shadow_report: Path | None = typer.Option(
        None,
        "--shadow-report",
        help="Optional Markdown output path for the executive Shadow Rollout Readiness Report",
    ),
    fail_on_error: bool = typer.Option(False, "--fail-on-error", help="Exit with code 2 if any FixUnit fails"),
) -> None:
    """Run the full ingest -> group -> fix -> verify -> PR remediation loop."""
    from openremedy.core.runtime_exposure import RuntimeExposureEnricher
    from openremedy.core.sla import apply_waiver_filter, load_waivers_file

    policy_cfg = load_config(config_file, workspace_dir=repo)
    effective_repo_url = github_repo or gitlab_project or str(repo)
    findings = _ingest_reports(
        sarif,
        trivy,
        semgrep=semgrep,
        grype=grype,
        checkov=checkov,
        osv=osv,
        gitleaks=gitleaks,
        prowler=prowler,
        spectral=spectral,
        ocsf=ocsf,
        mapper=mapper,
        mapped_report=mapped_report,
        reports_dir=reports_dir,
        repo_url=effective_repo_url,
    )
    waiver_path = waivers or (repo / policy_cfg.waivers_file if policy_cfg.waivers_file else None)
    if waiver_path is not None and waiver_path.exists():
        findings, waived_list, expired_w = apply_waiver_filter(
            findings, load_waivers_file(waiver_path), repo_url=effective_repo_url
        )
        if waived_list:
            console.print(f"[cyan]Suppressed {len(waived_list)} finding(s) via active time-bound waiver(s).[/cyan]")
        if expired_w:
            console.print(
                f"[yellow]Expired waiver(s) re-surfaced findings: {', '.join(w.id for w in expired_w)}[/yellow]"
            )
    if not findings:
        console.print(
            "[yellow]No findings ingested. Pass --sarif, --trivy, --semgrep, --grype, or --checkov reports.[/yellow]"
        )
        raise typer.Exit(code=0)

    if analyze_reachability or govulncheck is not None:
        findings = StaticReachabilityAnalyzer().analyze(
            findings,
            workspace_dir=repo,
            govulncheck_report=govulncheck,
        ).findings
    rt_path = runtime_context or (repo / policy_cfg.runtime_context if policy_cfg.runtime_context else None)
    if rt_path is not None and rt_path.exists():
        rt_res = RuntimeExposureEnricher().enrich(
            findings,
            workspace_dir=repo,
            runtime_context_path=rt_path,
        )
        findings = rt_res.findings
        console.print(
            f"[cyan]Runtime Exposure Enrichment: {rt_res.runtime_exposed_count} exposed, "
            f"{rt_res.runtime_loaded_count} runtime-loaded, {rt_res.runtime_unloaded_count} unloaded.[/cyan]"
        )

    fix_memory = FixMemoryStore(memory_file) if memory_file else None
    fixers = {
        "deterministic_bump": DeterministicBumpFixer(sync_lockfiles=sync_lockfiles),
        "dockerfile_fix": DockerfileFixer(),
        "iac_fix": IaCHardeningFixer(),
        "semgrep_autofix": SemgrepAutofixFixer(),
        "openrewrite": OpenRewriteFixer(),
        "renovate": RenovateFixer(),
        "copacetic": CopaceticFixer(trivy_report_path=trivy[0] if trivy else None),
    }
    poc_provider = None
    if enable_llm:
        llm = OpenAICompatLLM(
            base_url=llm_base_url,
            default_model=llm_model,
            timeout_seconds=llm_timeout,
            reasoning_effort=llm_reasoning_effort,
        )
        fixers["llm_agent"] = LLMAgentFixer(
            llm=llm,
            model=llm_model,
            fix_memory=fix_memory,
            agent_mode=agent_mode,
        )
        if verify_poc:
            from openremedy.core.poc_verifier import LLMPoCGenerator

            poc_provider = LLMPoCGenerator(llm=llm, model=llm_model)

    policy_cfg.network.apply_to_process()
    policy_guard = PatchPolicyGuard(policy_cfg.to_policy_config())
    verifier = (
        DockerSandbox(policy_guard=policy_guard)
        if sandbox == "docker"
        else LocalSandbox(policy_guard=policy_guard, extra_env=policy_cfg.network.to_env_dict())
    )
    if not dry_run and not shadow_mode and github_repo:
        scm = GitHubSCM(repo=github_repo, api_base_url=github_api_url)
    elif not dry_run and not shadow_mode and gitlab_project:
        scm = GitLabSCM(project_path=gitlab_project, gitlab_url=gitlab_url)
    else:
        scm = LocalGitSCM()

    from openremedy.core.ownership import OwnershipResolver
    from openremedy.plugins.notifications import dispatch_notifications

    bs_paths = list(backstage_catalog) or [Path(p) for p in policy_cfg.ownership.backstage_catalogs]
    eff_asset_map = asset_map or (Path(policy_cfg.ownership.asset_map) if policy_cfg.ownership.asset_map else None)
    ownership_resolver = (
        OwnershipResolver.from_files(backstage_paths=bs_paths, asset_map_path=eff_asset_map)
        if (bs_paths or eff_asset_map)
        else None
    )

    orchestrator = RemediationOrchestrator(
        fixers=fixers,
        sandbox=verifier,
        scm=scm,
        trajectory_store=TrajectoryStore(trajectory_file),
        fix_memory=fix_memory,
        vex_statements=_load_vex_files(vex),
        policy_config=policy_cfg,
        poc_provider=poc_provider,
        ownership_resolver=ownership_resolver,
        config=OrchestratorConfig(
            min_severity=min_severity if min_severity is not None else policy_cfg.min_severity,
            max_prs_per_run=max_prs if max_prs is not None else policy_cfg.max_prs_per_run,
            max_retries=policy_cfg.max_retries,
            dry_run=True if shadow_mode else dry_run,
            shadow_mode=shadow_mode,
            skip_unfixed_packages=policy_cfg.skip_unfixed_packages,
            skip_unreachable=skip_unreachable or policy_cfg.skip_unreachable,
            verify_poc=verify_poc,
            dedup_root_cause=dedup_root_cause or policy_cfg.dedup_root_cause,
            rollup_low_risk=rollup or policy_cfg.rollup_low_risk,
            rollup_max_packages=rollup_max_packages,
        ),
    )

    outcomes = orchestrator.run(findings, workspace_dir=repo)
    effective_repo = github_repo or gitlab_project or str(repo)
    from openremedy.telemetry.sinks import EventSinkConfig, dispatch_events_to_sinks

    eff_sinks = list(policy_cfg.sinks)
    if event_sink_url:
        eff_sinks.append(
            EventSinkConfig(
                type=event_sink_preset,
                url=event_sink_url,
                token_env="OPENREMEDY_EVENT_SINK_TOKEN",
                hmac_secret_env="OPENREMEDY_EVENT_SINK_HMAC_SECRET",
                format=event_format,
            )
        )
    if ndjson_sink is not None:
        eff_sinks.append(EventSinkConfig(type="ndjson_file", path=str(ndjson_sink), format=event_format))
    if eff_sinks:
        delivered = dispatch_events_to_sinks(outcomes, repo_url=effective_repo, sinks=eff_sinks)
        console.print(f"[cyan]Streamed remediation events to {len(delivered)} enterprise sink(s): {delivered}[/cyan]")
    owner = ownership_resolver.resolve(repo_url=effective_repo) if ownership_resolver else None
    if shadow_mode:
        console.print(
            "[cyan]Shadow Mode active: verified fixes in sandbox with 0 PRs opened and 0 ITSM/ChatOps notifications sent.[/cyan]"
        )
    else:
        dispatch_notifications(
            outcomes,
            repo_url=effective_repo,
            owner=owner,
            slack_webhook=slack_webhook,
            slack_channel=slack_channel or policy_cfg.notifications.slack_channel,
            jira_url=jira_url or policy_cfg.notifications.jira_url,
            jira_token=jira_token,
            jira_project=jira_project or policy_cfg.notifications.jira_project,
            jira_email=jira_email or policy_cfg.notifications.jira_email,
            teams_webhook=os.environ.get(policy_cfg.notifications.teams_webhook_env),
            servicenow_url=policy_cfg.notifications.servicenow_url or os.environ.get("SERVICENOW_URL"),
            servicenow_token=os.environ.get(policy_cfg.notifications.servicenow_token_env),
            servicenow_table=policy_cfg.notifications.servicenow_table,
            servicenow_group=policy_cfg.notifications.servicenow_group,
            pagerduty_routing_key=os.environ.get(policy_cfg.notifications.pagerduty_routing_key_env),
        )
    if shadow_report is not None:
        from openremedy.core.discovery import render_shadow_readiness_markdown

        shadow_report.parent.mkdir(parents=True, exist_ok=True)
        shadow_report.write_text(render_shadow_readiness_markdown(outcomes, effective_repo), encoding="utf-8")
        console.print(f"[green]Wrote Shadow Rollout Readiness Report to {shadow_report}[/green]")
    if control_plane_url:
        _publish_outcomes_to_control_plane(
            control_plane_url=control_plane_url,
            token=control_plane_token,
            repo_url=effective_repo,
            outcomes=outcomes,
        )
    table = Table(title="OpenRemedy Remediation Results")
    table.add_column("FixUnit", style="cyan")
    table.add_column("Status")
    table.add_column("Blast Risk", no_wrap=True)
    table.add_column("Output / PR")
    table.add_column("Details")

    for o in outcomes:
        risk_str = (
            f"{o.impact.risk_level.value.upper()}{' (DRAFT)' if o.draft else ''}"
            if o.impact is not None
            else "-"
        )
        table.add_row(o.fix_unit.id, o.status, risk_str, o.pr_url or "-", o.message)
    console.print(table)

    if summary_out is not None:
        summary_out.parent.mkdir(parents=True, exist_ok=True)
        md_lines = [
            "## OpenRemedy Remediation Summary\n",
            "| FixUnit | Domain | Blast Risk | Status | Output / PR | Details |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
        for o in outcomes:
            risk_md = (
                f"`{o.impact.risk_level.value.upper()}`{' *(Draft)*' if o.draft else ''}"
                if o.impact is not None
                else "-"
            )
            md_lines.append(
                f"| `{o.fix_unit.id}` | `{o.fix_unit.domain.value}` | {risk_md} | `{o.status}` | {o.pr_url or '-'} | {o.message} |"
            )
        with summary_out.open("a", encoding="utf-8") as fh:
            fh.write("\n".join(md_lines) + "\n")

    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        payload = "[" + ",\n".join(o.model_dump_json() for o in outcomes) + "]\n"
        json_out.write_text(payload, encoding="utf-8")

    if fail_on_error and any(o.status == "failed" for o in outcomes):
        raise typer.Exit(code=2)


@app.command("serve")
def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host"),
    port: int = typer.Option(8080, "--port", help="Bind port"),
    db_path: Path = typer.Option(Path("openremedy.db"), "--db", help="SQLite job store path"),
    database_url: str | None = typer.Option(
        None,
        "--database-url",
        envvar="OPENREMEDY_DATABASE_URL",
        help="Optional PostgreSQL URL (postgresql://...) for multi-replica deployments",
    ),
    max_open_prs: int = typer.Option(3, "--max-open-prs-per-repo", help="Per-repo open PR cap"),
    with_worker: bool = typer.Option(
        False,
        "--with-worker",
        help="Run an embedded background RemediationWorker thread inside the server to process queued jobs automatically",
    ),
    worker_interval: float = typer.Option(
        3.0,
        "--worker-interval",
        help="Polling interval (seconds) when --with-worker is enabled",
    ),
) -> None:
    """Start the OpenRemedy control-plane HTTP server (webhooks, /ui dashboard, job API, Prometheus /metrics)."""
    import uvicorn

    from openremedy.server.app import create_app

    api = create_app(
        db_path=db_path,
        database_url=database_url,
        max_open_prs_per_repo=max_open_prs,
        enable_embedded_worker=with_worker,
        worker_poll_interval=worker_interval,
    )
    uvicorn.run(api, host=host, port=port)


@app.command("worker")
def run_worker(
    db_path: Path = typer.Option(Path("openremedy.db"), "--db", help="SQLite job store path"),
    database_url: str | None = typer.Option(
        None,
        "--database-url",
        envvar="OPENREMEDY_DATABASE_URL",
        help="Optional PostgreSQL URL (postgresql://...) for multi-replica workers",
    ),
    poll_interval: float = typer.Option(5.0, "--poll-interval", help="Polling interval in seconds"),
    once: bool = typer.Option(False, "--once", help="Process a single queued job and exit"),
) -> None:
    """Run the OpenRemedy background worker processing queued remediation jobs."""
    from openremedy.server.store import create_job_store
    from openremedy.server.worker import RemediationWorker

    store = create_job_store(db_path=db_path, database_url=database_url)
    worker = RemediationWorker(store=store, poll_interval=poll_interval)
    if once:
        res = worker.run_once()
        if res is None:
            console.print("[yellow]No queued jobs found.[/yellow]")
        else:
            console.print(f"[green]Processed {res['id']} -> {res['status']} ({res['prs_opened']} PR/patch(es))[/green]")
        return
    console.print(f"[cyan]OpenRemedy worker polling every {poll_interval}s...[/cyan]")
    worker.run_forever()


@app.command("sync-feedback")
def sync_feedback_cmd(
    trajectory_file: Path = typer.Option(Path("trajectories/runs.jsonl"), "--trajectory-file"),
    memory_file: Path | None = typer.Option(Path("memory/fix_memory.jsonl"), "--memory-file"),
    vex_out: Path | None = typer.Option(None, "--vex-out", help="Write OpenVEX v0.2.0 statements from rejected PRs"),
) -> None:
    """Sync GitHub/GHE & GitLab PR/MR merge outcomes and human edits back into telemetry, Fix-Memory & OpenVEX."""
    store = TrajectoryStore(trajectory_file)
    mem = FixMemoryStore(memory_file) if memory_file else None
    summary = sync_pr_feedback(store, fix_memory=mem, vex_out=vex_out)
    vex_note = f", {summary.vex_statements_generated} OpenVEX statement(s) written" if vex_out else ""
    console.print(
        f"[green]Checked {summary.checked} PR(s): "
        f"{summary.merged_as_is} merged_as_is, "
        f"{summary.merged_with_edits} merged_with_edits, "
        f"{summary.closed_rejected} closed_rejected, "
        f"{summary.promoted_to_memory} promoted to Fix-Memory{vex_note}.[/green]"
    )


@app.command("watch-prs")
def watch_prs(
    trajectory_file: Path = typer.Option(Path("trajectories/runs.jsonl"), "--trajectory-file"),
    github_token: str | None = typer.Option(None, "--github-token", envvar="GITHUB_TOKEN"),
    gitlab_token: str | None = typer.Option(None, "--gitlab-token", envvar="GITLAB_TOKEN"),
    repo: Path | None = typer.Option(None, "--repo", help="Local git repo path for --auto-rebase / --self-heal"),
    base_branch: str = typer.Option("main", "--base-branch", help="Base branch for safe rebase"),
    auto_rebase: bool = typer.Option(False, "--auto-rebase", help="Safely rebase BEHIND_BASE PR branches onto base"),
    self_heal: bool = typer.Option(False, "--self-heal", help="Export sanitized CI failure feedback for FAILED PRs"),
    heal_feedback_dir: Path = typer.Option(
        Path(".openremedy-heal"),
        "--heal-feedback-dir",
        help="Directory to write sanitized self-heal CI feedback prompts",
    ),
) -> None:
    """Inspect remote GitHub/GHE & GitLab CI checks with optional safe rebase and self-heal feedback export."""
    from openremedy.core.ci_watcher import CIState, RemoteCIWatcher

    store = TrajectoryStore(trajectory_file)
    pr_urls = sorted({r.pr_url for r in store.load_all() if r.pr_url and r.pr_url.startswith("http")})
    if not pr_urls:
        console.print("[yellow]No remote PR/MR URLs found in trajectory log.[/yellow]")
        return

    watcher = RemoteCIWatcher()
    table = Table(title=f"OpenRemedy Remote PR CI Watch ({len(pr_urls)} PR/MRs)")
    table.add_column("PR / MR URL", style="cyan")
    table.add_column("Branch", no_wrap=True)
    table.add_column("CI State", no_wrap=True)
    table.add_column("Failed Checks")
    table.add_column("Action")

    for url in pr_urls:
        status = watcher.inspect_pr_url(
            url,
            github_token=github_token or "",
            gitlab_token=gitlab_token or "",
        )
        if status is None:
            table.add_row(url, "-", "skipped (missing token or unsupported URL)", "-", "-")
            continue

        action_note = "-"
        if auto_rebase and status.state == CIState.BEHIND_BASE and repo is not None and status.branch:
            ok, msg = watcher.safe_rebase_branch(repo, status.branch, base_branch=base_branch)
            action_note = f"rebase: {'ok' if ok else 'aborted'} ({msg})"
        elif self_heal and status.state == CIState.FAILED:
            heal_feedback_dir.mkdir(parents=True, exist_ok=True)
            safe_name = (status.branch or "pr").replace("/", "_").replace("..", "_")
            fb_file = heal_feedback_dir / f"{safe_name}.feedback.md"
            fb_file.write_text(watcher.build_self_heal_feedback(status), encoding="utf-8")
            action_note = f"self-heal feedback -> {fb_file}"

        table.add_row(
            status.pr_url,
            status.branch or "-",
            status.state.value,
            ", ".join(status.failed_checks) or "-",
            action_note,
        )
    console.print(table)


@app.command("export-dataset")
def export_dataset(
    trajectory_file: Path = typer.Option(Path("trajectories/runs.jsonl"), "--input"),
    fmt: str = typer.Option("sft", "--format", help="Dataset format: 'sft', 'dpo', or 'rlvr'"),
    output: Path = typer.Option(Path("trajectories/dataset.jsonl"), "--output"),
) -> None:
    """Export logged remediation trajectories into SFT, DPO, or RLVR/GRPO fine-tuning JSONL datasets."""
    store = TrajectoryStore(trajectory_file)
    if fmt == "dpo":
        count = store.export_dpo_pairs_jsonl(output)
    elif fmt == "rlvr":
        count = store.export_rlvr_jsonl(output)
    else:
        count = store.export_sft_jsonl(output)
    console.print(f"[green]Exported {count} {fmt.upper()} training record(s) to {output}[/green]")


@app.command("eval-compare")
def eval_compare(
    baseline: Path = typer.Argument(..., help="Baseline eval report JSON"),
    candidate: Path = typer.Argument(..., help="Candidate eval report JSON"),
) -> None:
    """Compare two `openremedy eval --json-out` scorecards side by side."""
    diff = compare_eval_reports(baseline, candidate)
    table = Table(
        title=f"OpenRemedy Eval Comparison: {diff['baseline_model']} vs {diff['candidate_model']}"
    )
    table.add_column("Benchmark", style="cyan", no_wrap=True)
    table.add_column("Baseline", justify="right")
    table.add_column("Candidate", justify="right")
    table.add_column("Pass Delta", justify="right")
    table.add_column("Time Delta (s)", justify="right")

    for row in diff["rows"]:
        delta = row["pass_rate_delta"]
        sign = "+" if delta > 0 else ""
        t_delta = row["speed_delta_seconds"]
        t_sign = "+" if t_delta > 0 else ""
        table.add_row(
            row["benchmark"],
            f"{row['baseline_pass_rate']:.1f}%",
            f"{row['candidate_pass_rate']:.1f}%",
            f"{sign}{delta:.1f}%",
            f"{t_sign}{t_delta:.2f}s",
        )
    console.print(table)
    overall = diff["overall_pass_rate_delta"]
    console.print(f"[bold]Overall Pass Rate Delta:[/bold] {'+' if overall > 0 else ''}{overall:.1f}%")


@app.command("eval")
def eval_benchmarks(
    benchmarks_dir: Path = typer.Option(Path("benchmarks"), "--benchmarks-dir", help="Benchmark suite directory"),
    sandbox: str = typer.Option("local", "--sandbox", help="Verification sandbox: 'docker' or 'local'"),
    enable_llm: bool = typer.Option(False, "--enable-llm", help="Evaluate an OpenAI-compatible LLM fixer"),
    llm_base_url: str | None = typer.Option(None, "--llm-base-url", help="vLLM / Ollama / OpenAI base URL"),
    llm_model: str | None = typer.Option(None, "--llm-model", help="Model name to evaluate"),
    llm_reasoning_effort: str | None = typer.Option(None, "--llm-reasoning-effort", help="none | low | medium | high"),
    llm_timeout: float = typer.Option(180.0, "--llm-timeout", help="LLM HTTP timeout in seconds"),
    agent_mode: str = typer.Option("auto", "--agent-mode", help="LLM agent mode: auto | tools | single"),
    min_severity: Severity = typer.Option(Severity.MEDIUM, "--min-severity"),
    json_out: Path | None = typer.Option(None, "--json-out", help="Optional path to write JSON scorecard"),
    trajectory_file: Path | None = typer.Option(None, "--trajectory-file", help="Optional JSONL trajectory log"),
) -> None:
    """Run the multi-language vulnerability remediation benchmark suite and print a pass-rate scorecard."""
    fixers = {
        "deterministic_bump": DeterministicBumpFixer(),
        "dockerfile_fix": DockerfileFixer(),
        "iac_fix": IaCHardeningFixer(),
        "renovate": RenovateFixer(),
        "copacetic": CopaceticFixer(),
    }
    if enable_llm:
        llm = OpenAICompatLLM(
            base_url=llm_base_url,
            default_model=llm_model,
            timeout_seconds=llm_timeout,
            reasoning_effort=llm_reasoning_effort,
        )
        fixers["llm_agent"] = LLMAgentFixer(llm=llm, model=llm_model, agent_mode=agent_mode)

    verifier = DockerSandbox() if sandbox == "docker" else LocalSandbox()
    report = run_benchmark_suite(
        benchmarks_dir=benchmarks_dir,
        fixers=fixers,
        sandbox=verifier,
        min_severity=min_severity,
        model_name=llm_model if enable_llm else "deterministic-only",
        trajectory_file=trajectory_file,
    )

    table = Table(title=f"OpenRemedy Eval Scorecard ({report.model_name})")
    table.add_column("Benchmark", style="cyan", no_wrap=True)
    table.add_column("Ecosystem", no_wrap=True)
    table.add_column("Units", justify="right")
    table.add_column("Verified", justify="right", style="green")
    table.add_column("Failed", justify="right", style="red")
    table.add_column("Skipped", justify="right", style="yellow")
    table.add_column("Pass Rate", justify="right")
    table.add_column("Time (s)", justify="right")

    for r in report.results:
        table.add_row(
            r.benchmark,
            r.ecosystem,
            str(r.fix_units_total),
            str(r.verified_count),
            str(r.failed_count),
            str(r.skipped_count),
            f"{r.pass_rate:.1f}%",
            f"{r.duration_seconds:.2f}",
        )
    console.print(table)
    console.print(
        f"[bold]Overall Attempted Pass Rate:[/bold] {report.overall_pass_rate:.1f}% "
        f"({report.total_verified}/{report.total_verified + report.total_failed} verified, "
        f"{report.total_skipped} skipped)"
    )

    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"[green]Wrote JSON eval report to {json_out}[/green]")


@app.command("benchmark-live")
def benchmark_live(
    targets_file: Path = typer.Option(Path("benchmarks/live-targets.yaml"), "--targets", help="Live targets YAML"),
    target: list[str] = typer.Option([], "--target", help="Filter to specific target name(s)"),
    sandbox: str = typer.Option("local", "--sandbox", help="Verification sandbox: 'docker' or 'local'"),
    skip_build_commands: bool = typer.Option(
        False,
        "--skip-build-commands",
        help="Skip repo build/test commands and verify via PatchPolicyGuard + real post-scan delta",
    ),
    enable_llm: bool = typer.Option(False, "--enable-llm", help="Enable LLM fixer for live benchmark"),
    llm_base_url: str | None = typer.Option(None, "--llm-base-url"),
    llm_model: str | None = typer.Option(None, "--llm-model"),
    llm_reasoning_effort: str | None = typer.Option(None, "--llm-reasoning-effort"),
    min_severity: Severity = typer.Option(Severity.MEDIUM, "--min-severity"),
    json_out: Path | None = typer.Option(None, "--json-out", help="Write JSON live benchmark report"),
    markdown_out: Path | None = typer.Option(None, "--markdown-out", help="Write Markdown scorecard"),
) -> None:
    """Run real-scanner live benchmarks (pre-scan -> remediate -> apply -> post-scan delta)."""
    from openremedy.benchmarks.live_runner import (
        LiveBenchmarkRunner,
        load_live_targets,
        render_live_markdown_summary,
    )

    fixers = {
        "deterministic_bump": DeterministicBumpFixer(),
        "dockerfile_fix": DockerfileFixer(),
        "iac_fix": IaCHardeningFixer(),
        "semgrep_autofix": SemgrepAutofixFixer(),
    }
    if enable_llm:
        llm = OpenAICompatLLM(
            base_url=llm_base_url,
            default_model=llm_model,
            reasoning_effort=llm_reasoning_effort,
        )
        fixers["llm_agent"] = LLMAgentFixer(llm=llm, model=llm_model)

    targets = load_live_targets(targets_file, selected=target or None)
    from openremedy.core.policy import PolicyConfig

    live_policy = PatchPolicyGuard(PolicyConfig(max_diff_lines=600))
    runner = LiveBenchmarkRunner(
        fixers=fixers,
        sandbox=(
            DockerSandbox(policy_guard=live_policy)
            if sandbox == "docker"
            else LocalSandbox(policy_guard=live_policy, run_commands=not skip_build_commands)
        ),
        min_severity=min_severity,
        model_name=llm_model if enable_llm and llm_model else "deterministic-only",
    )
    report = runner.run_targets(targets)

    table = Table(title=f"OpenRemedy Live Benchmark ({report.model_name})")
    table.add_column("Target", style="cyan", no_wrap=True)
    table.add_column("Pre", justify="right")
    table.add_column("Post", justify="right")
    table.add_column("Eliminated", justify="right", style="green")
    table.add_column("Reduction", justify="right")
    table.add_column("Status", no_wrap=True)

    for r in report.results:
        table.add_row(
            r.target,
            str(r.pre_findings),
            str(r.post_findings),
            str(r.findings_eliminated),
            f"{r.reduction_pct:.1f}%",
            r.status,
        )
    console.print(table)

    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    if markdown_out is not None:
        markdown_out.parent.mkdir(parents=True, exist_ok=True)
        markdown_out.write_text(render_live_markdown_summary(report), encoding="utf-8")


@app.command("eval-patcheval")
def eval_patcheval(
    manifest: Path = typer.Option(..., "--manifest", help="PatchEval-Verified JSON/JSONL manifest"),
    workspaces_dir: Path | None = typer.Option(None, "--workspaces-dir", help="Root dir of per-CVE checkouts"),
    llm_base_url: str | None = typer.Option(None, "--llm-base-url", help="vLLM / Ollama / OpenAI base URL"),
    llm_model: str = typer.Option("qwen3.5:4b", "--llm-model", help="Model name to evaluate"),
    llm_reasoning_effort: str | None = typer.Option(None, "--llm-reasoning-effort"),
    agent_mode: str = typer.Option("auto", "--agent-mode"),
    max_retries: int = typer.Option(2, "--max-retries", help="Max feedback retry attempts per CVE"),
    predictions_out: Path = typer.Option(Path("patcheval_predictions.jsonl"), "--predictions-out"),
    json_out: Path | None = typer.Option(None, "--json-out"),
) -> None:
    """Run OpenRemedy's LLM agent against a PatchEval-Verified CVE manifest and export predictions JSONL."""
    from openremedy.benchmarks.patcheval import load_patcheval_manifest, run_patcheval

    llm = OpenAICompatLLM(
        base_url=llm_base_url,
        default_model=llm_model,
        reasoning_effort=llm_reasoning_effort,
    )
    fixer = LLMAgentFixer(llm=llm, model=llm_model, agent_mode=agent_mode)
    tasks = load_patcheval_manifest(manifest)
    report = run_patcheval(
        tasks,
        fixer=fixer,
        workspaces_root=workspaces_dir,
        model_name=llm_model,
        max_retries=max_retries,
        predictions_out=predictions_out,
    )

    table = Table(title=f"OpenRemedy PatchEval-Verified Scorecard ({report.model_name})")
    table.add_column("CVE ID", style="cyan", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Attempts", justify="right")
    table.add_column("Policy", justify="center")
    table.add_column("PoC", justify="center")
    table.add_column("Time (s)", justify="right")

    for pred in report.predictions:
        poc_col = "-" if pred.poc_passed is None else ("PASS" if pred.poc_passed else "FAIL")
        table.add_row(
            pred.cve_id,
            pred.status,
            str(pred.attempts),
            "PASS" if pred.policy_passed else "FAIL",
            poc_col,
            f"{pred.duration_seconds:.2f}",
        )
    console.print(table)
    console.print(
        f"[bold]Policy Pass Rate:[/bold] {report.policy_pass_rate:.1f}% "
        f"({report.policy_passed}/{report.total_tasks}) | "
        f"[bold]Predictions:[/bold] {predictions_out}"
    )

    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(report.model_dump_json(indent=2), encoding="utf-8")


@memory_app.command("list")
def memory_list(
    memory_file: Path = typer.Option(Path("memory/fix_memory.jsonl"), "--memory-file"),
) -> None:
    """List verified security fixes stored in Fix-Memory."""
    entries = FixMemoryStore(memory_file).load_all()
    table = Table(title=f"OpenRemedy Fix-Memory ({len(entries)} entries)")
    table.add_column("ID", style="cyan", no_wrap=True)
    table.add_column("Domain", no_wrap=True)
    table.add_column("Ecosystem", no_wrap=True)
    table.add_column("Rules / CWEs")
    table.add_column("Summary")

    for e in entries:
        tags = ", ".join([*e.rule_ids, *e.cwe_ids]) or "-"
        table.add_row(e.id, e.domain.value, e.ecosystem, tags, e.summary)
    console.print(table)


@memory_app.command("sync")
def memory_sync(
    trajectories: Path = typer.Option(Path("trajectories/runs.jsonl"), "--trajectories"),
    memory_file: Path = typer.Option(Path("memory/fix_memory.jsonl"), "--memory-file"),
) -> None:
    """Sync verified passing trajectories into Fix-Memory."""
    added = FixMemoryStore(memory_file).sync_from_trajectories(TrajectoryStore(trajectories))
    console.print(f"[green]Synced {added} new verified fix(es) into {memory_file}[/green]")


@memory_app.command("search")
def memory_search(
    query: str = typer.Option("", "--query", help="Free-text query"),
    rule: list[str] = typer.Option([], "--rule", help="Scanner rule ID(s)"),
    cwe: list[str] = typer.Option([], "--cwe", help="CWE ID(s)"),
    ecosystem: str | None = typer.Option(None, "--ecosystem"),
    top_k: int = typer.Option(3, "--top-k"),
    memory_file: Path = typer.Option(Path("memory/fix_memory.jsonl"), "--memory-file"),
) -> None:
    """Search Fix-Memory for relevant verified past remediation examples."""
    matches = FixMemoryStore(memory_file).search(
        ecosystem=ecosystem,
        rule_ids=set(rule),
        cwe_ids=set(cwe),
        query_text=query,
        top_k=top_k,
    )
    if not matches:
        console.print("[yellow]No matching reference fixes found in Fix-Memory.[/yellow]")
        return
    console.print(FixMemoryStore.format_for_prompt(matches))


@campaign_app.command("create")
def campaign_create(
    manifest: Path | None = typer.Option(None, "--manifest", help="YAML or JSON fleet campaign manifest"),
    name: str | None = typer.Option(None, "--name", help="Campaign name (when creating without manifest)"),
    repo: list[str] = typer.Option([], "--repo", help="Target repository URL(s) (repeatable)"),
    cve: list[str] = typer.Option([], "--cve", help="Target CVE / scanner rule ID(s) (repeatable)"),
    domain: list[str] = typer.Option([], "--domain", help="Target domain(s): package, container, code, iac"),
    canary_count: int = typer.Option(1, "--canary-count", help="Number of Wave 0 canary repos"),
    wave_size: int = typer.Option(5, "--wave-size", help="Max repos per rollout wave"),
    max_failure_rate: float = typer.Option(0.25, "--max-failure-rate", help="Auto-pause circuit breaker threshold (0.0-1.0)"),
    db: Path = typer.Option(Path("openremedy.db"), "--db", help="Control plane SQLite database path"),
    database_url: str | None = typer.Option(None, "--database-url", help="PostgreSQL DSN (overrides --db)"),
) -> None:
    """Create a fleet-scale remediation campaign with Canary (Wave 0) and phased rollout waves."""
    from openremedy.core.campaigns import (
        CampaignController,
        CampaignRolloutPolicy,
        CampaignSpec,
        CampaignTargetSpec,
        load_campaign_manifest,
    )
    from openremedy.server.store import create_job_store

    if manifest is not None:
        spec = load_campaign_manifest(manifest)
    else:
        if not name or not repo:
            console.print("[red]Provide --manifest <fleet.yaml> OR both --name and at least one --repo.[/red]")
            raise typer.Exit(code=2)
        spec = CampaignSpec(
            name=name,
            target_cves=list(cve),
            target_domains=list(domain),
            rollout=CampaignRolloutPolicy(
                canary_count=canary_count,
                wave_size=wave_size,
                max_failure_rate=max_failure_rate,
            ),
            repos=[CampaignTargetSpec(repo_url=r) for r in repo],
        )

    store = create_job_store(db_path=db, database_url=database_url)
    camp = CampaignController(store).create_campaign(spec)
    p = camp["progress"]
    console.print(
        f"[green]Created Fleet Campaign[/green] [bold]{camp['id']}[/bold] — {camp['name']} "
        f"({p['total_repos']} repos across {p['total_waves']} wave(s), {p['canary_repos']} canary)"
    )


@campaign_app.command("list")
def campaign_list(
    db: Path = typer.Option(Path("openremedy.db"), "--db"),
    database_url: str | None = typer.Option(None, "--database-url"),
) -> None:
    """List all fleet remediation campaigns and live org-wide burn-down metrics."""
    from openremedy.server.store import create_job_store

    store = create_job_store(db_path=db, database_url=database_url)
    campaigns = store.list_campaigns(limit=50)
    table = Table(title=f"OpenRemedy Fleet Campaigns ({len(campaigns)})")
    table.add_column("ID", style="cyan", no_wrap=True)
    table.add_column("Name")
    table.add_column("Status", no_wrap=True)
    table.add_column("Waves", justify="right", no_wrap=True)
    table.add_column("Burn-Down", justify="right", no_wrap=True)
    table.add_column("Repos (Merged/PR/Tot)", justify="right", no_wrap=True)
    for c in campaigns:
        p = c["progress"]
        table.add_row(
            c["id"],
            c["name"],
            str(c["status"]).upper(),
            f"{c['current_wave']}/{max(p['total_waves'] - 1, 0)}",
            f"{p['burndown_pct']}%",
            f"{p['merged_repos']}/{p['pr_opened_repos']}/{p['total_repos']}",
        )
    console.print(table)


@campaign_app.command("status")
def campaign_status(
    campaign_id: str = typer.Argument(..., help="Campaign ID (e.g. CMP-...)"),
    sync: bool = typer.Option(True, "--sync/--no-sync", help="Reconcile target states with tracked PRs & jobs"),
    markdown_out: Path | None = typer.Option(None, "--markdown-out", help="Write executive Markdown burn-down report"),
    db: Path = typer.Option(Path("openremedy.db"), "--db"),
    database_url: str | None = typer.Option(None, "--database-url"),
) -> None:
    """Show detailed wave status, canary health, circuit breaker, and repo progress for a campaign."""
    from openremedy.core.campaigns import CampaignController
    from openremedy.server.store import create_job_store

    store = create_job_store(db_path=db, database_url=database_url)
    ctrl = CampaignController(store)
    try:
        camp = ctrl.sync_campaign(campaign_id) if sync else store.get_campaign(campaign_id)
    except KeyError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc
    if camp is None:
        console.print(f"[red]Campaign not found: {campaign_id}[/red]")
        raise typer.Exit(code=1)

    p = camp["progress"]
    console.print(
        f"[bold]{camp['name']}[/bold] ([cyan]{camp['id']}[/cyan]) | "
        f"Status: [bold]{camp['status'].upper()}[/bold] | "
        f"Burn-Down: [green]{p['burndown_pct']}%[/green] | "
        f"Failure Rate: {round(p['failure_rate'] * 100.0, 1)}% (limit {round(p['max_failure_rate'] * 100.0, 1)}%)"
    )
    if camp.get("pause_reason"):
        console.print(f"[yellow]Pause Reason:[/yellow] {camp['pause_reason']}")

    table = Table(title="Wave Rollout Targets")
    table.add_column("Wave", no_wrap=True)
    table.add_column("Repository")
    table.add_column("Owner")
    table.add_column("Status", no_wrap=True)
    table.add_column("Findings", justify="right", no_wrap=True)
    table.add_column("PR / Job")
    for t in camp.get("targets", []):
        w_lbl = "Canary (0)" if t["wave"] == 0 else f"Wave {t['wave']}"
        table.add_row(
            w_lbl,
            t["repo_url"],
            t.get("owner") or "-",
            str(t["status"]),
            f"{t.get('findings_remediated', 0)}/{t.get('findings_initial', 0)}",
            t.get("pr_url") or t.get("job_id") or "-",
        )
    console.print(table)

    if markdown_out is not None:
        markdown_out.parent.mkdir(parents=True, exist_ok=True)
        markdown_out.write_text(ctrl.render_campaign_markdown(campaign_id), encoding="utf-8")
        console.print(f"[green]Wrote campaign burn-down report to {markdown_out}[/green]")


@campaign_app.command("advance")
def campaign_advance(
    campaign_id: str = typer.Argument(..., help="Campaign ID (e.g. CMP-...)"),
    force: bool = typer.Option(False, "--force", help="Bypass canary gate / circuit breaker check"),
    db: Path = typer.Option(Path("openremedy.db"), "--db"),
    database_url: str | None = typer.Option(None, "--database-url"),
) -> None:
    """Launch the next pending rollout wave (enforces Canary Gate & Circuit Breaker)."""
    from openremedy.core.campaigns import CampaignController
    from openremedy.server.store import create_job_store

    store = create_job_store(db_path=db, database_url=database_url)
    try:
        res = CampaignController(store).advance_wave(campaign_id, force=force)
    except KeyError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    if res.blocked_reason:
        console.print(f"[red]Wave advance blocked:[/red] {res.blocked_reason}")
        raise typer.Exit(code=1)

    wave_label = "Canary (Wave 0)" if res.wave == 0 else f"Wave {res.wave}"
    console.print(
        f"[green]Launched {wave_label}[/green] for [bold]{campaign_id}[/bold]: "
        f"{len(res.launched_repos)} repo job(s) queued"
        + (f", {len(res.skipped_rate_limited)} rate-limited" if res.skipped_rate_limited else "")
    )


@campaign_app.command("pause")
def campaign_pause(
    campaign_id: str = typer.Argument(...),
    reason: str = typer.Option("Paused by operator", "--reason"),
    db: Path = typer.Option(Path("openremedy.db"), "--db"),
    database_url: str | None = typer.Option(None, "--database-url"),
) -> None:
    """Pause an active fleet campaign."""
    from openremedy.core.campaigns import CampaignController
    from openremedy.server.store import create_job_store

    store = create_job_store(db_path=db, database_url=database_url)
    try:
        camp = CampaignController(store).pause_campaign(campaign_id, reason=reason)
    except KeyError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc
    console.print(f"[yellow]Paused[/yellow] {camp['id']} — {camp['pause_reason']}")


@campaign_app.command("resume")
def campaign_resume(
    campaign_id: str = typer.Argument(...),
    db: Path = typer.Option(Path("openremedy.db"), "--db"),
    database_url: str | None = typer.Option(None, "--database-url"),
) -> None:
    """Resume a paused fleet campaign."""
    from openremedy.core.campaigns import CampaignController
    from openremedy.server.store import create_job_store

    store = create_job_store(db_path=db, database_url=database_url)
    try:
        camp = CampaignController(store).resume_campaign(campaign_id)
    except KeyError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc
    console.print(f"[green]Resumed[/green] {camp['id']} (status={camp['status']})")


@campaign_app.command("abort")
def campaign_abort(
    campaign_id: str = typer.Argument(...),
    reason: str = typer.Option("Aborted by operator", "--reason"),
    db: Path = typer.Option(Path("openremedy.db"), "--db"),
    database_url: str | None = typer.Option(None, "--database-url"),
) -> None:
    """Permanently abort a fleet campaign."""
    from openremedy.core.campaigns import CampaignController
    from openremedy.server.store import create_job_store

    store = create_job_store(db_path=db, database_url=database_url)
    try:
        camp = CampaignController(store).abort_campaign(campaign_id, reason=reason)
    except KeyError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc
    console.print(f"[red]Aborted[/red] {camp['id']} — {camp['pause_reason']}")


@waiver_app.command("create")
def waiver_create(
    cve: str = typer.Option(..., "--cve", help="CVE ID, scanner rule ID, or '*'"),
    reason: str = typer.Option(..., "--reason", help="Audit justification for temporary risk acceptance"),
    approved_by: str = typer.Option(..., "--approved-by", help="Approver handle or email"),
    expires_at: str = typer.Option(..., "--expires-at", help="ISO-8601 expiry timestamp (e.g. 2027-03-01T00:00:00Z)"),
    repo_url: str = typer.Option("", "--repo-url", help="Optional repository scope"),
    package: str = typer.Option("", "--package", help="Optional package scope"),
    ticket: str = typer.Option("", "--ticket", help="Tracking ticket (e.g. SEC-412)"),
    db: Path = typer.Option(Path("openremedy.db"), "--db"),
    database_url: str | None = typer.Option(None, "--database-url"),
) -> None:
    """Register an auditable, time-bound vulnerability waiver."""
    from openremedy.core.sla import WaiverRecord
    from openremedy.server.store import create_job_store

    store = create_job_store(db_path=db, database_url=database_url)
    rec = WaiverRecord(
        cve_or_rule_id=cve,
        repo_url=repo_url,
        package_name=package,
        reason=reason,
        approved_by=approved_by,
        ticket_id=ticket,
        expires_at=expires_at,
    )
    saved = store.create_waiver(rec)
    console.print(
        f"[green]Registered Waiver[/green] [bold]{saved['id']}[/bold] for `{saved['cve_or_rule_id']}` "
        f"(expires {saved['expires_at'][:10]}, approved by {saved['approved_by']})"
    )


@waiver_app.command("list")
def waiver_list(
    db: Path = typer.Option(Path("openremedy.db"), "--db"),
    database_url: str | None = typer.Option(None, "--database-url"),
) -> None:
    """List all time-bound waivers with live active/expired/revoked status."""
    from openremedy.server.store import create_job_store

    store = create_job_store(db_path=db, database_url=database_url)
    waivers = store.list_waivers(limit=200)
    table = Table(title=f"OpenRemedy Time-Bound Waivers ({len(waivers)})")
    table.add_column("ID", style="cyan", no_wrap=True)
    table.add_column("CVE / Rule", no_wrap=True)
    table.add_column("Scope")
    table.add_column("Approver")
    table.add_column("Status", no_wrap=True)
    table.add_column("Expires", no_wrap=True)
    for w in waivers:
        table.add_row(
            w["id"],
            w["cve_or_rule_id"],
            w.get("repo_url") or "*",
            f"{w['approved_by']} ({w['ticket_id']})" if w.get("ticket_id") else w["approved_by"],
            str(w.get("effective_status", w["status"])).upper(),
            str(w["expires_at"])[:10],
        )
    console.print(table)


@waiver_app.command("revoke")
def waiver_revoke(
    waiver_id: str = typer.Argument(...),
    db: Path = typer.Option(Path("openremedy.db"), "--db"),
    database_url: str | None = typer.Option(None, "--database-url"),
) -> None:
    """Immediately revoke an active waiver."""
    from openremedy.server.store import create_job_store

    store = create_job_store(db_path=db, database_url=database_url)
    if not store.revoke_waiver(waiver_id):
        console.print(f"[red]Waiver not found: {waiver_id}[/red]")
        raise typer.Exit(code=1)
    console.print(f"[yellow]Revoked waiver {waiver_id}[/yellow]")


@app.command("sla-report")
def sla_report(
    db: Path = typer.Option(Path("openremedy.db"), "--db"),
    database_url: str | None = typer.Option(None, "--database-url"),
    config_file: Path | None = typer.Option(None, "--config", help="Optional openremedy.yaml for custom SLA days"),
    markdown_out: Path | None = typer.Option(None, "--markdown-out", help="Write Markdown SLA compliance report"),
    fail_on_breach: bool = typer.Option(False, "--fail-on-breach", help="Exit with code 2 if any PR breaches SLA"),
) -> None:
    """Audit remediation SLA compliance, overdue breaches, and expiring waivers."""
    from openremedy.core.sla import WaiverRecord, render_sla_markdown, summarize_sla_posture
    from openremedy.server.store import create_job_store

    cfg = load_config(config_file)
    store = create_job_store(db_path=db, database_url=database_url)
    prs = store.list_prs(limit=500)
    waivers = [WaiverRecord.model_validate(w) for w in store.list_waivers(limit=500)]
    summary = summarize_sla_posture(prs, cfg.sla, waivers)

    console.print(
        f"[bold]SLA Compliance:[/bold] {summary['sla_compliance_pct']}% | "
        f"[red]Breached: {summary['breached']}[/red] | "
        f"[yellow]At-Risk: {summary['at_risk']}[/yellow] | "
        f"[green]On-Track/Met: {summary['on_track'] + summary['met']}[/green] | "
        f"Active Waivers: {summary['waivers_active']} ({summary['waivers_expiring_soon']} expiring soon)"
    )
    if markdown_out is not None:
        markdown_out.parent.mkdir(parents=True, exist_ok=True)
        markdown_out.write_text(render_sla_markdown(summary, waivers), encoding="utf-8")
        console.print(f"[green]Wrote SLA report to {markdown_out}[/green]")
    if fail_on_breach and summary["breached"] > 0:
        raise typer.Exit(code=2)


@app.command("init")
def init_cmd(
    repo: Path = typer.Option(Path("."), "--repo", help="Repository directory to bootstrap"),
    force: bool = typer.Option(False, "--force", help="Overwrite existing openremedy.yaml / workflow"),
    no_workflow: bool = typer.Option(False, "--no-workflow", help="Skip generating .github/workflows/openremedy.yml"),
) -> None:
    """Plug-and-play setup: auto-detect repo stack and generate openremedy.yaml + GitHub Actions workflow."""
    from openremedy.core.bootstrap import bootstrap_repository

    res = bootstrap_repository(repo, force=force, with_workflow=not no_workflow)
    prof = res["profile"]
    console.print(
        f"[bold green]OpenRemedy initialized[/bold green] for ecosystem [cyan]{prof['ecosystem']}[/cyan]"
    )
    for path in res["created"]:
        console.print(f"  [green]+ Created[/green] {path}")
    for path in res["skipped"]:
        console.print(f"  [yellow]= Skipped (exists, use --force to overwrite)[/yellow] {path}")
    console.print(
        "\n[bold]Next step:[/bold] commit these files & push, or run locally with "
        "`openremedy remediate --repo . --reports-dir ./openremedy-reports`"
    )


@app.command("root-cause")
def root_cause_cmd(
    repo: Path = typer.Option(Path("."), "--repo", help="Local path to monorepo or workspace"),
    trivy: list[Path] = typer.Option([], "--trivy"),
    checkov: list[Path] = typer.Option([], "--checkov"),
    sarif: list[Path] = typer.Option([], "--sarif"),
    semgrep: list[Path] = typer.Option([], "--semgrep"),
    upstream_map: Path | None = typer.Option(None, "--upstream-map", help="Optional YAML/JSON map of base image/module -> upstream repo"),
    markdown_out: Path | None = typer.Option(None, "--markdown-out", help="Write Markdown root-cause report"),
    min_severity: Severity = typer.Option(Severity.MEDIUM, "--min-severity"),
) -> None:
    """Detect shared upstream base images, Terraform modules, and parent POMs to prevent duplicate PRs."""
    from openremedy.core.root_cause import (
        analyze_root_causes,
        load_upstream_map,
        render_root_cause_markdown,
    )

    findings = _ingest_reports(sarif, trivy, semgrep=semgrep, checkov=checkov, repo_url=str(repo))
    units = group_findings(findings, min_severity=min_severity)
    up_map = load_upstream_map(upstream_map)
    _, rc = analyze_root_causes(units, repo, upstream_map=up_map)

    console.print(
        f"[bold]Root-Cause Routing:[/bold] {rc.original_fix_units} FixUnits -> "
        f"[green]{rc.deduplicated_fix_units}[/green] "
        f"({rc.suppressed_downstream_units} duplicate downstream PR(s) prevented across {len(rc.clusters)} cluster(s))"
    )
    for c in rc.clusters:
        console.print(f"  [cyan]{c.root_id}[/cyan] ({c.root_type}): {c.recommendation}")
    if markdown_out is not None:
        markdown_out.parent.mkdir(parents=True, exist_ok=True)
        markdown_out.write_text(render_root_cause_markdown(rc), encoding="utf-8")
        console.print(f"[green]Wrote root-cause report to {markdown_out}[/green]")


@app.command("doctor")
def doctor_cmd(
    repo: Path = typer.Option(Path("."), "--repo", help="Workspace directory to inspect"),
    config: Path | None = typer.Option(None, "--config", help="Optional path to openremedy.yaml"),
    llm_base_url: str | None = typer.Option(None, "--llm-base-url", help="Optional OpenAI-compatible LLM URL to probe"),
    json_out: Path | None = typer.Option(None, "--json-out", help="Optional path to save machine-readable diagnostics"),
) -> None:
    """Run enterprise pre-flight checks (Python, config, corporate proxy/CA, Git/SCM, toolchains, scanners, LLM)."""
    import json as _json

    from openremedy.core.doctor import run_doctor_checks

    report = run_doctor_checks(repo, config_path=config, llm_base_url=llm_base_url)
    table = Table(title="OpenRemedy Pre-Flight Doctor")
    table.add_column("Category", style="cyan")
    table.add_column("Check")
    table.add_column("Status")
    table.add_column("Details")
    for c in report.checks:
        color = {"ok": "green", "warn": "yellow", "fail": "red"}.get(c.status, "white")
        detail = c.detail if not c.remediation else f"{c.detail}\nTip: {c.remediation}"
        table.add_row(c.category, c.name, f"[{color}]{c.status.upper()}[/{color}]", detail)
    console.print(table)
    console.print(
        f"[bold]Summary:[/bold] {report.ok_count} OK, {report.warn_count} WARN, {report.fail_count} FAIL "
        f"-> {'[green]READY[/green]' if report.ready else '[red]BLOCKED[/red]'}"
    )
    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(_json.dumps(report.to_dict(), indent=2), encoding="utf-8")
        console.print(f"[green]Wrote doctor report to {json_out}[/green]")
    if not report.ready:
        raise typer.Exit(code=1)


@app.command("discover")
def discover_cmd(
    github_org: str | None = typer.Option(None, "--github-org", help="GitHub Organization name to auto-discover"),
    gitlab_group: str | None = typer.Option(None, "--gitlab-group", help="GitLab Group path to auto-discover"),
    github_api_url: str = typer.Option("https://api.github.com", "--github-api-url", help="GitHub or GHES API URL"),
    gitlab_url: str = typer.Option("https://gitlab.com", "--gitlab-url", help="GitLab or self-hosted GitLab URL"),
    topic: list[str] = typer.Option([], "--topic", help="Optional topic filter (repeatable)"),
    language: list[str] = typer.Option([], "--language", help="Optional primary language filter (repeatable)"),
    canary_count: int = typer.Option(2, "--canary-count", help="Number of Wave-0 canary repositories"),
    wave_size: int = typer.Option(10, "--wave-size", help="Repositories per rollout wave after canary"),
    min_severity: str = typer.Option("high", "--min-severity", help="Default campaign minimum severity"),
    out: Path = typer.Option(Path("fleet-campaign.yaml"), "--out", help="Output path for generated Fleet Campaign YAML"),
) -> None:
    """Zero-touch org onboarding: enumerate GitHub Org / GitLab Group repos and emit a canary-first fleet-campaign.yaml."""
    from openremedy.core.discovery import (
        build_fleet_campaign_from_repos,
        discover_github_org_repos,
        discover_gitlab_group_repos,
        write_fleet_campaign_yaml,
    )

    if not github_org and not gitlab_group:
        console.print("[red]Specify either --github-org <org> or --gitlab-group <group>.[/red]")
        raise typer.Exit(code=2)

    if github_org:
        org_name = github_org
        repos = discover_github_org_repos(
            github_org,
            token=os.environ.get("GITHUB_TOKEN"),
            api_base_url=github_api_url,
            include_topics=topic or None,
            languages=language or None,
        )
    else:
        assert gitlab_group is not None
        org_name = gitlab_group
        repos = discover_gitlab_group_repos(
            gitlab_group,
            token=os.environ.get("GITLAB_TOKEN"),
            gitlab_url=gitlab_url,
            include_topics=topic or None,
        )

    campaign = build_fleet_campaign_from_repos(
        org_name,
        repos,
        canary_count=canary_count,
        wave_size=wave_size,
        min_severity=min_severity,
    )
    write_fleet_campaign_yaml(campaign, out)
    canary_n = sum(1 for r in campaign["repos"] if r["tier"] == "canary")
    console.print(
        f"[bold green]Discovered {len(repos)} repository(ies)[/bold green] in [cyan]{org_name}[/cyan] "
        f"({canary_n} Wave-0 canary, {len(repos) - canary_n} phased rollout) -> [bold]{out}[/bold]"
    )
    console.print(
        "Next: run `openremedy remediate --shadow-mode --shadow-report shadow-readiness.md ...` "
        "or create the fleet campaign via `openremedy campaign create --manifest " + str(out) + "`."
    )


crown_jewel_app = typer.Typer(help="Manage business-critical Crown Jewel assets (Tier-0..Tier-3).")
app.add_typer(crown_jewel_app, name="crown-jewel")


@crown_jewel_app.command("add")
def crown_jewel_add(
    asset_key: str = typer.Option(..., "--asset", help="Repo URL/slug, API name, container image, or cloud account"),
    name: str = typer.Option(..., "--name", help="Human-readable service/application name"),
    tier: str = typer.Option("tier_0", "--tier", help="Business tier: tier_0 | tier_1 | tier_2 | tier_3"),
    attribute: list[str] = typer.Option([], "--attr", help="Business attribute (e.g. internet-facing, pci-dss, pii)"),
    owner: str = typer.Option("", "--owner", help="Primary executive/engineering owner"),
    team: str = typer.Option("", "--team", help="Owning team name"),
    domain: str = typer.Option("app", "--domain", help="Asset domain: app | api | cloud | container | data | identity"),
    db: Path = typer.Option(Path("openremedy.db"), "--db", help="Control plane SQLite DB path"),
) -> None:
    """Tag an application, API, container, or cloud asset as a Crown Jewel."""
    from openremedy.core.crown_jewels import BusinessTier
    from openremedy.server.store import create_job_store

    parsed_tier = BusinessTier(tier.lower())
    store = create_job_store(db_path=db)
    saved = store.upsert_crown_jewel(
        {
            "asset_key": asset_key,
            "name": name,
            "tier": parsed_tier.value,
            "attributes": list(attribute),
            "owner": owner,
            "team": team,
            "domain": domain,
        }
    )
    console.print(
        f"[bold green]Tagged Crown Jewel[/bold green] [cyan]{saved['id']}[/cyan] "
        f"({saved['name']} -> {parsed_tier.label}, attrs={', '.join(saved['attributes']) or 'none'})"
    )


@crown_jewel_app.command("list")
def crown_jewel_list(
    tier: str | None = typer.Option(None, "--tier", help="Optional tier filter"),
    db: Path = typer.Option(Path("openremedy.db"), "--db", help="Control plane SQLite DB path"),
) -> None:
    """List registered Crown Jewel assets."""
    from openremedy.server.store import create_job_store

    store = create_job_store(db_path=db)
    items = store.list_crown_jewels(tier=tier)
    table = Table(title="OpenRemedy Crown Jewels Registry")
    table.add_column("ID", style="cyan")
    table.add_column("Name")
    table.add_column("Tier")
    table.add_column("Attributes")
    table.add_column("Owner")
    table.add_column("Asset Key")
    for item in items:
        table.add_row(
            item["id"],
            item["name"],
            item["tier"].upper(),
            ", ".join(item["attributes"]) or "-",
            item["owner"] or item["team"] or "-",
            item["asset_key"],
        )
    console.print(table)


@crown_jewel_app.command("import")
def crown_jewel_import(
    manifest: Path = typer.Option(..., "--file", help="YAML/JSON file of Crown Jewel asset definitions"),
    db: Path = typer.Option(Path("openremedy.db"), "--db", help="Control plane SQLite DB path"),
) -> None:
    """Bulk-import Crown Jewel asset tags from a YAML/JSON file."""
    from openremedy.core.crown_jewels import load_crown_jewels_file
    from openremedy.server.store import create_job_store

    assets = load_crown_jewels_file(manifest)
    store = create_job_store(db_path=db)
    for a in assets:
        store.upsert_crown_jewel(a.model_dump())
    console.print(f"[bold green]Imported {len(assets)} Crown Jewel asset(s)[/bold green] from {manifest}")


@app.command("zero-day")
def zero_day_cmd(
    query: str = typer.Option(..., "--query", "-q", help="CVE ID, package name, or keyword (e.g. CVE-2026-12345 or openssl)"),
    db: Path = typer.Option(Path("openremedy.db"), "--db", help="Control plane SQLite DB path"),
    campaign_out: Path | None = typer.Option(None, "--campaign-out", help="Optional path to save suggested Canary Campaign YAML"),
) -> None:
    """Zero-Day War Room: instantly check which Crown Jewels are exposed and generate a Canary Campaign."""
    import yaml as _yaml

    from openremedy.core.crown_jewels import CrownJewelAsset, query_zero_day_exposure
    from openremedy.server.store import create_job_store

    store = create_job_store(db_path=db)
    prs = store.list_prs(limit=500)
    jewels = [CrownJewelAsset.model_validate(j) for j in store.list_crown_jewels(limit=500)]
    res = query_zero_day_exposure(query, prs, jewels)
    console.print(
        f"[bold]Zero-Day Exposure for '{res['query']}':[/bold] "
        f"[red]{res['crown_jewels_affected']} Crown Jewel(s)[/red] | "
        f"[yellow]{res['internet_facing_affected']} Internet-Facing[/yellow] | "
        f"[green]{res['verified_prs_ready']} Verified Fix(es) Ready[/green] "
        f"across {res['unique_repos_affected']} repo(s)"
    )
    table = Table(title=f"Zero-Day Impact: {res['query']}")
    table.add_column("Asset", style="cyan")
    table.add_column("Tier")
    table.add_column("Internet")
    table.add_column("FixUnit")
    table.add_column("Severity")
    table.add_column("Owner")
    for item in res["items"]:
        table.add_row(
            item["asset_name"],
            item["tier_label"],
            "YES" if item["internet_facing"] else "no",
            str(item["fix_unit_id"]),
            str(item["severity"]).upper(),
            item["owner"],
        )
    console.print(table)
    if campaign_out is not None and res["suggested_campaign"] is not None:
        campaign_out.parent.mkdir(parents=True, exist_ok=True)
        campaign_out.write_text(_yaml.safe_dump(res["suggested_campaign"], sort_keys=False), encoding="utf-8")
        console.print(f"[green]Wrote emergency Canary Campaign manifest to {campaign_out}[/green]")


@app.command("executive-brief")
def executive_brief_cmd(
    db: Path = typer.Option(Path("openremedy.db"), "--db", help="Control plane SQLite DB path"),
    markdown_out: Path | None = typer.Option(None, "--out", help="Write Board/CISO Executive Brief Markdown"),
    html_out: Path | None = typer.Option(None, "--html-out", help="Write printable HTML-to-PDF Executive Brief"),
) -> None:
    """Generate a 1-page CISO / CTO Executive Security & Remediation Brief."""
    from openremedy.core.crown_jewels import (
        CrownJewelAsset,
        compute_executive_summary,
        render_executive_brief_html,
        render_executive_brief_markdown,
    )
    from openremedy.core.sla import WaiverRecord
    from openremedy.server.store import create_job_store

    store = create_job_store(db_path=db)
    prs = store.list_prs(limit=500)
    jewels = [CrownJewelAsset.model_validate(j) for j in store.list_crown_jewels(limit=500)]
    waivers = [WaiverRecord.model_validate(w) for w in store.list_waivers(limit=500)]
    campaigns = store.list_campaigns(limit=200)
    summary = compute_executive_summary(prs, jewels, waivers, campaigns, store.compute_metrics())
    md = render_executive_brief_markdown(summary)
    if markdown_out is not None:
        markdown_out.parent.mkdir(parents=True, exist_ok=True)
        markdown_out.write_text(md, encoding="utf-8")
        console.print(f"[green]Wrote Executive Brief Markdown to {markdown_out}[/green]")
    if html_out is not None:
        html_out.parent.mkdir(parents=True, exist_ok=True)
        html_out.write_text(render_executive_brief_html(summary), encoding="utf-8")
        console.print(f"[green]Wrote printable Executive Brief HTML to {html_out}[/green]")
    if markdown_out is None and html_out is None:
        console.print(md)


if __name__ == "__main__":
    app()
