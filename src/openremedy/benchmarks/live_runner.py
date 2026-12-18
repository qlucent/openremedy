"""Real-scanner live benchmark replay harness (`openremedy benchmark-live`).

Clones real vulnerable OSS repos (or uses local checkouts), executes real Trivy/Checkov/Semgrep
pre-scans, runs OpenRemedy remediation, applies verified patches, and executes real post-scans
to compute exact finding reduction deltas.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
from collections.abc import Callable
from pathlib import Path

import yaml
from pydantic import BaseModel, Field

from openremedy.core.models import Finding, Severity
from openremedy.core.orchestrator import OrchestratorConfig, RemediationOrchestrator
from openremedy.core.reachability import StaticReachabilityAnalyzer
from openremedy.ecosystems.detector import detect_ecosystem
from openremedy.plugins.base import FixerPlugin, SandboxPlugin
from openremedy.plugins.sandboxes.local import apply_edits
from openremedy.plugins.scanners.checkov import CheckovScanner
from openremedy.plugins.scanners.semgrep import SemgrepScanner
from openremedy.plugins.scanners.trivy import TrivyScanner
from openremedy.plugins.scm.local_git import LocalGitSCM


class LiveBenchmarkTarget(BaseModel):
    name: str
    repo_url: str = ""
    ref: str = "main"
    scanners: list[str] = Field(default_factory=lambda: ["trivy"])
    subpath: str = ""
    max_prs: int = 5
    local_path: str | None = None
    image_ref: str | None = None
    analyze_reachability: bool = False
    description: str = ""


class LiveTargetResult(BaseModel):
    target: str
    scanners_used: list[str] = Field(default_factory=list)
    pre_findings: int = 0
    post_findings: int = 0
    findings_eliminated: int = 0
    reduction_pct: float = 0.0
    verified_patches: int = 0
    failed_patches: int = 0
    duration_seconds: float = 0.0
    status: str = "completed"
    notes: str = ""


class LiveBenchmarkReport(BaseModel):
    model_name: str = "deterministic-only"
    total_targets: int = 0
    total_pre_findings: int = 0
    total_post_findings: int = 0
    total_eliminated: int = 0
    overall_reduction_pct: float = 0.0
    total_verified_patches: int = 0
    results: list[LiveTargetResult] = Field(default_factory=list)


ScannerRunnerFn = Callable[[str, Path, Path], list[Finding]]


def load_live_targets(manifest_path: Path, selected: list[str] | None = None) -> list[LiveBenchmarkTarget]:
    data = yaml.safe_load(manifest_path.read_text(encoding="utf-8")) or {}
    targets = [LiveBenchmarkTarget(**item) for item in (data.get("targets") or []) if isinstance(item, dict)]
    if selected:
        wanted = {s.lower() for s in selected}
        targets = [t for t in targets if t.name.lower() in wanted]
    return targets


def default_scanner_runner(scanner_name: str, scan_dir: Path, report_dir: Path) -> list[Finding]:
    """Run a real installed CLI scanner (trivy, checkov, semgrep) and ingest findings."""
    name = scanner_name.lower()
    report_dir.mkdir(parents=True, exist_ok=True)

    if name == "trivy":
        if not shutil.which("trivy"):
            return []
        out_file = report_dir / "trivy.json"
        subprocess.run(
            ["trivy", "fs", "--scanners", "vuln,misconfig", "--format", "json", "-o", str(out_file), str(scan_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        return TrivyScanner().ingest(out_file) if out_file.exists() else []

    if name == "checkov":
        if not shutil.which("checkov"):
            return []
        out_file = report_dir / "checkov.json"
        proc = subprocess.run(
            ["checkov", "-d", str(scan_dir), "-o", "json", "--soft-fail"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.stdout.strip():
            out_file.write_text(proc.stdout, encoding="utf-8")
            return CheckovScanner().ingest(out_file)
        return []

    if name == "trivy_config":
        if not shutil.which("trivy"):
            return []
        out_file = report_dir / "trivy-config.json"
        subprocess.run(
            ["trivy", "config", "--format", "json", "-o", str(out_file), str(scan_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        return TrivyScanner().ingest(out_file) if out_file.exists() else []

    if name == "trivy_image":
        if not shutil.which("trivy"):
            return []
        image_ref = str(scan_dir)
        out_file = report_dir / "trivy-image.json"
        subprocess.run(
            ["trivy", "image", "--format", "json", "-o", str(out_file), image_ref],
            capture_output=True,
            text=True,
            check=False,
        )
        return TrivyScanner().ingest(out_file) if out_file.exists() else []

    if name == "semgrep":
        if not shutil.which("semgrep"):
            return []
        out_file = report_dir / "semgrep.json"
        subprocess.run(
            [
                "semgrep",
                "--config",
                "p/python",
                "--config",
                "p/owasp-top-ten",
                "--json",
                "--quiet",
                "--output",
                str(out_file.resolve()),
                ".",
            ],
            cwd=scan_dir,
            capture_output=True,
            text=True,
            check=False,
        )
        return SemgrepScanner().ingest(out_file) if out_file.exists() else []

    return []


class LiveBenchmarkRunner:
    """Executes real pre-scan -> OpenRemedy remediate -> apply patches -> post-scan benchmarks."""

    def __init__(
        self,
        fixers: dict[str, FixerPlugin],
        sandbox: SandboxPlugin,
        min_severity: Severity = Severity.MEDIUM,
        model_name: str = "deterministic-only",
        scanner_runner: ScannerRunnerFn | None = None,
    ) -> None:
        self.fixers = fixers
        self.sandbox = sandbox
        self.min_severity = min_severity
        self.model_name = model_name
        self.scanner_runner = scanner_runner or default_scanner_runner

    def run_targets(self, targets: list[LiveBenchmarkTarget]) -> LiveBenchmarkReport:
        results = [self.run_single(t) for t in targets]
        total_pre = sum(r.pre_findings for r in results)
        total_post = sum(r.post_findings for r in results)
        total_elim = max(0, total_pre - total_post)
        overall_pct = round((total_elim / total_pre) * 100.0, 1) if total_pre > 0 else 0.0
        total_verified = sum(r.verified_patches for r in results)
        return LiveBenchmarkReport(
            model_name=self.model_name,
            total_targets=len(results),
            total_pre_findings=total_pre,
            total_post_findings=total_post,
            total_eliminated=total_elim,
            overall_reduction_pct=overall_pct,
            total_verified_patches=total_verified,
            results=results,
        )

    def run_single(self, target: LiveBenchmarkTarget) -> LiveTargetResult:
        start = time.monotonic()
        with tempfile.TemporaryDirectory(prefix=f"openremedy-live-{target.name}-") as tmp:
            tmp_path = Path(tmp)
            repo_dir = tmp_path / "repo"

            if target.local_path:
                shutil.copytree(
                    Path(target.local_path),
                    repo_dir,
                    ignore=shutil.ignore_patterns(".git", ".venv", "__pycache__"),
                )
            else:
                clone = subprocess.run(
                    ["git", "clone", "--depth", "1", "--branch", target.ref, target.repo_url, str(repo_dir)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if clone.returncode != 0:
                    return LiveTargetResult(
                        target=target.name,
                        scanners_used=list(target.scanners),
                        status="clone_failed",
                        notes=clone.stderr.strip()[:300],
                        duration_seconds=round(time.monotonic() - start, 2),
                    )

            scan_dir = (repo_dir / target.subpath) if target.subpath else repo_dir
            if not scan_dir.exists():
                return LiveTargetResult(
                    target=target.name,
                    scanners_used=list(target.scanners),
                    status="invalid_subpath",
                    notes=f"Subpath not found: {target.subpath}",
                    duration_seconds=round(time.monotonic() - start, 2),
                )

            pre_findings: list[Finding] = []
            for scanner in target.scanners:
                if scanner.lower() == "trivy_image" and target.image_ref:
                    pre_findings.extend(self.scanner_runner(scanner, Path(target.image_ref), tmp_path / "pre"))
                else:
                    pre_findings.extend(self.scanner_runner(scanner, scan_dir, tmp_path / "pre"))

            if target.analyze_reachability:
                govuln_out: Path | None = None
                if (scan_dir / "go.mod").exists() and shutil.which("govulncheck"):
                    govuln_file = tmp_path / "govulncheck.json"
                    gv = subprocess.run(
                        ["govulncheck", "-json", "./..."],
                        cwd=scan_dir,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    if gv.stdout.strip():
                        govuln_file.write_text(gv.stdout, encoding="utf-8")
                        govuln_out = govuln_file
                pre_findings = StaticReachabilityAnalyzer().analyze(
                    pre_findings,
                    workspace_dir=scan_dir,
                    govulncheck_report=govuln_out,
                ).findings

            pre_filtered = [f for f in pre_findings if f.severity.rank >= self.min_severity.rank]

            orch = RemediationOrchestrator(
                fixers=self.fixers,
                sandbox=self.sandbox,
                scm=LocalGitSCM(output_dir=tmp_path / "patches"),
                config=OrchestratorConfig(
                    min_severity=self.min_severity,
                    max_prs_per_run=target.max_prs,
                    dry_run=True,
                ),
            )
            fix_units = orch.plan(pre_filtered)
            eco_profile = detect_ecosystem(scan_dir)

            verified = 0
            failed = 0
            for unit in fix_units:
                if verified >= target.max_prs:
                    break
                outcome = orch.remediate_unit(unit, workspace_dir=scan_dir, ecosystem_profile=eco_profile)
                if outcome.status in {"dry_run_verified", "pr_opened"} and outcome.patch is not None:
                    verified += 1
                    # Apply immediately so subsequent FixUnits touching the same manifest
                    # (e.g. multiple packages in requirements.txt) accumulate cleanly.
                    apply_edits(scan_dir, outcome.patch)
                elif outcome.status == "failed":
                    failed += 1

            post_findings: list[Finding] = []
            for scanner in target.scanners:
                post_findings.extend(self.scanner_runner(scanner, scan_dir, tmp_path / "post"))
            post_filtered = [f for f in post_findings if f.severity.rank >= self.min_severity.rank]

            pre_count = len(pre_filtered)
            post_count = len(post_filtered)
            eliminated = max(0, pre_count - post_count)
            reduction_pct = round((eliminated / pre_count) * 100.0, 1) if pre_count > 0 else 0.0

            return LiveTargetResult(
                target=target.name,
                scanners_used=list(target.scanners),
                pre_findings=pre_count,
                post_findings=post_count,
                findings_eliminated=eliminated,
                reduction_pct=reduction_pct,
                verified_patches=verified,
                failed_patches=failed,
                duration_seconds=round(time.monotonic() - start, 2),
                status="completed",
            )


def render_live_markdown_summary(report: LiveBenchmarkReport) -> str:
    lines = [
        f"## OpenRemedy Live Scanner Benchmark Scorecard (`{report.model_name}`)",
        "",
        "| Target | Scanners | Pre-Scan | Post-Scan | Eliminated | Reduction | Verified Patches | Time (s) |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for r in report.results:
        lines.append(
            f"| `{r.target}` | {', '.join(r.scanners_used)} | {r.pre_findings} | {r.post_findings} | "
            f"**{r.findings_eliminated}** | **{r.reduction_pct:.1f}%** | {r.verified_patches} | {r.duration_seconds:.2f} |"
        )
    lines.extend(
        [
            "",
            f"**Overall:** Eliminated **{report.total_eliminated}/{report.total_pre_findings}** findings "
            f"(**{report.overall_reduction_pct:.1f}%**) across {report.total_targets} target(s) with "
            f"**{report.total_verified_patches}** verified patch(es).",
        ]
    )
    return "\n".join(lines) + "\n"
