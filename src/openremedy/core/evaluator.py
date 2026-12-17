"""Multi-language benchmark evaluation runner (`openremedy eval`)."""

from __future__ import annotations

import shutil
import tempfile
import time
from pathlib import Path

from pydantic import BaseModel, Field

from openremedy.core.models import Finding, Severity
from openremedy.core.orchestrator import OrchestratorConfig, RemediationOrchestrator
from openremedy.ecosystems.detector import detect_ecosystem
from openremedy.plugins.base import FixerPlugin, SandboxPlugin
from openremedy.plugins.scanners.checkov import CheckovScanner
from openremedy.plugins.scanners.sarif import SarifScanner
from openremedy.plugins.scanners.trivy import TrivyScanner
from openremedy.plugins.scm.local_git import LocalGitSCM
from openremedy.telemetry.trajectory import TrajectoryStore


class BenchmarkResult(BaseModel):
    benchmark: str
    ecosystem: str
    findings_count: int
    fix_units_total: int
    verified_count: int
    failed_count: int
    skipped_count: int
    pass_rate: float
    duration_seconds: float


class EvalReport(BaseModel):
    benchmarks_dir: str
    model_name: str | None = None
    total_benchmarks: int
    total_fix_units: int
    total_verified: int
    total_failed: int
    total_skipped: int
    overall_pass_rate: float
    results: list[BenchmarkResult] = Field(default_factory=list)


def run_benchmark_suite(
    benchmarks_dir: Path,
    fixers: dict[str, FixerPlugin],
    sandbox: SandboxPlugin,
    min_severity: Severity = Severity.MEDIUM,
    max_retries: int = 2,
    model_name: str | None = None,
    trajectory_file: Path | None = None,
) -> EvalReport:
    """Discover and execute all vulnerable benchmark suites in isolated temp workspaces."""
    sarif_scanner = SarifScanner()
    trivy_scanner = TrivyScanner()
    checkov_scanner = CheckovScanner()
    results: list[BenchmarkResult] = []
    traj_store = TrajectoryStore(trajectory_file) if trajectory_file else None

    bench_dirs = sorted(p for p in benchmarks_dir.iterdir() if p.is_dir() and not p.name.startswith("."))

    for bench_dir in bench_dirs:
        sarif_files = sorted(bench_dir.glob("*.sarif"))
        trivy_files = sorted(bench_dir.glob("trivy*.json"))
        checkov_files = sorted(bench_dir.glob("checkov*.json"))
        if not sarif_files and not trivy_files and not checkov_files:
            continue

        start = time.monotonic()
        with tempfile.TemporaryDirectory(prefix=f"openremedy-eval-{bench_dir.name}-") as tmp:
            temp_repo = Path(tmp) / bench_dir.name
            shutil.copytree(
                bench_dir,
                temp_repo,
                ignore=shutil.ignore_patterns(".openremedy-patches", "__pycache__"),
            )

            findings: list[Finding] = []
            for sf in sarif_files:
                findings.extend(sarif_scanner.ingest(sf, repo_url=f"benchmark/{bench_dir.name}"))
            for tf in trivy_files:
                findings.extend(trivy_scanner.ingest(tf, repo_url=f"benchmark/{bench_dir.name}"))
            for cf in checkov_files:
                findings.extend(checkov_scanner.ingest(cf, repo_url=f"benchmark/{bench_dir.name}"))

            ecosystem = str(detect_ecosystem(temp_repo).get("name", "unknown"))
            orch = RemediationOrchestrator(
                fixers=fixers,
                sandbox=sandbox,
                scm=LocalGitSCM(output_dir=Path(tmp) / "patches"),
                trajectory_store=traj_store,
                config=OrchestratorConfig(
                    min_severity=min_severity,
                    max_retries=max_retries,
                    max_prs_per_run=20,
                    dry_run=True,
                ),
            )
            outcomes = orch.run(findings, workspace_dir=temp_repo)

        verified = sum(1 for o in outcomes if o.status in {"dry_run_verified", "pr_opened"})
        failed = sum(1 for o in outcomes if o.status == "failed")
        skipped = sum(1 for o in outcomes if o.status in {"skipped", "suggest_only"})
        attempted = verified + failed
        pass_rate = round((verified / attempted) * 100.0, 1) if attempted > 0 else 0.0

        results.append(
            BenchmarkResult(
                benchmark=bench_dir.name,
                ecosystem=ecosystem,
                findings_count=len(findings),
                fix_units_total=len(outcomes),
                verified_count=verified,
                failed_count=failed,
                skipped_count=skipped,
                pass_rate=pass_rate,
                duration_seconds=round(time.monotonic() - start, 2),
            )
        )

    total_units = sum(r.fix_units_total for r in results)
    total_verified = sum(r.verified_count for r in results)
    total_failed = sum(r.failed_count for r in results)
    total_skipped = sum(r.skipped_count for r in results)
    total_attempted = total_verified + total_failed
    overall_rate = round((total_verified / total_attempted) * 100.0, 1) if total_attempted > 0 else 0.0

    return EvalReport(
        benchmarks_dir=str(benchmarks_dir),
        model_name=model_name,
        total_benchmarks=len(results),
        total_fix_units=total_units,
        total_verified=total_verified,
        total_failed=total_failed,
        total_skipped=total_skipped,
        overall_pass_rate=overall_rate,
        results=results,
    )


def compare_eval_reports(baseline_path: Path, candidate_path: Path) -> dict:
    """Compare two EvalReport JSON files side by side for model/prompt regression tracking."""
    base = EvalReport.model_validate_json(baseline_path.read_text(encoding="utf-8"))
    cand = EvalReport.model_validate_json(candidate_path.read_text(encoding="utf-8"))

    base_map = {r.benchmark: r for r in base.results}
    cand_map = {r.benchmark: r for r in cand.results}
    all_names = sorted(set(base_map) | set(cand_map))

    rows = []
    for name in all_names:
        b = base_map.get(name)
        c = cand_map.get(name)
        b_rate = b.pass_rate if b else 0.0
        c_rate = c.pass_rate if c else 0.0
        b_time = b.duration_seconds if b else 0.0
        c_time = c.duration_seconds if c else 0.0
        rows.append({
            "benchmark": name,
            "baseline_pass_rate": b_rate,
            "candidate_pass_rate": c_rate,
            "pass_rate_delta": round(c_rate - b_rate, 1),
            "baseline_seconds": b_time,
            "candidate_seconds": c_time,
            "speed_delta_seconds": round(c_time - b_time, 2),
        })

    return {
        "baseline_model": base.model_name or baseline_path.name,
        "candidate_model": cand.model_name or candidate_path.name,
        "overall_pass_rate_delta": round(cand.overall_pass_rate - base.overall_pass_rate, 1),
        "rows": rows,
    }
