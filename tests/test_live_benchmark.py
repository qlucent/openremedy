"""Tests for `openremedy benchmark-live` real-scanner replay harness."""

from pathlib import Path

from openremedy.benchmarks.live_runner import (
    LiveBenchmarkRunner,
    LiveBenchmarkTarget,
    load_live_targets,
    render_live_markdown_summary,
)
from openremedy.core.models import Domain, Finding, Severity
from openremedy.plugins.fixers.deterministic import DeterministicBumpFixer
from openremedy.plugins.fixers.iac import IaCHardeningFixer
from openremedy.plugins.sandboxes.local import LocalSandbox


def test_live_targets_manifest_parses_cleanly() -> None:
    manifest = Path(__file__).resolve().parents[1] / "benchmarks" / "live-targets.yaml"
    targets = load_live_targets(manifest)
    names = [t.name for t in targets]
    assert "terragoat" in names
    assert "kubernetes-goat" in names
    assert "pygoat" in names

    only_tg = load_live_targets(manifest, selected=["terragoat"])
    assert len(only_tg) == 1
    assert only_tg[0].name == "terragoat"


def test_live_benchmark_runner_computes_real_pre_post_delta(tmp_path: Path) -> None:
    # Prepare a local vulnerable checkout with requirements.txt + Terraform S3 bucket
    repo = tmp_path / "sample-target"
    repo.mkdir()
    (repo / "requirements.txt").write_text("urllib3==1.26.5\nrequests==2.28.0\n", encoding="utf-8")
    (repo / "test_smoke.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    (repo / "main.tf").write_text(
        'resource "aws_s3_bucket" "data" {\n  bucket = "demo"\n  acl = "public-read"\n}\n',
        encoding="utf-8",
    )

    def mock_scanner(scanner_name: str, scan_dir: Path, _report_dir: Path) -> list[Finding]:
        found: list[Finding] = []
        if scanner_name == "trivy":
            req = (scan_dir / "requirements.txt").read_text(encoding="utf-8")
            if "urllib3==1.26.5" in req:
                found.append(
                    Finding(
                        scanner="trivy",
                        domain=Domain.PACKAGE,
                        severity=Severity.HIGH,
                        cve_id="CVE-2024-37891",
                        title="urllib3 vuln",
                        package_name="urllib3",
                        installed_version="1.26.5",
                        fixed_version="2.2.2",
                        ecosystem="pip",
                        manifest_path="requirements.txt",
                    )
                )
            if "requests==2.28.0" in req:
                found.append(
                    Finding(
                        scanner="trivy",
                        domain=Domain.PACKAGE,
                        severity=Severity.HIGH,
                        cve_id="CVE-2024-35195",
                        title="requests vuln",
                        package_name="requests",
                        installed_version="2.28.0",
                        fixed_version="2.32.3",
                        ecosystem="pip",
                        manifest_path="requirements.txt",
                    )
                )
        elif scanner_name == "checkov":
            tf = (scan_dir / "main.tf").read_text(encoding="utf-8")
            if 'acl = "public-read"' in tf:
                found.append(
                    Finding(
                        scanner="checkov",
                        domain=Domain.IAC,
                        severity=Severity.HIGH,
                        rule_id="CKV_AWS_20",
                        title="S3 Bucket has an ACL defined which allows public READ access",
                        manifest_path="main.tf",
                    )
                )
        return found

    runner = LiveBenchmarkRunner(
        fixers={
            "deterministic_bump": DeterministicBumpFixer(),
            "iac_fix": IaCHardeningFixer(),
        },
        sandbox=LocalSandbox(),
        scanner_runner=mock_scanner,
    )
    report = runner.run_targets(
        [
            LiveBenchmarkTarget(
                name="local-mixed",
                local_path=str(repo),
                scanners=["trivy", "checkov"],
                max_prs=5,
            )
        ]
    )

    assert report.total_pre_findings == 3
    assert report.total_post_findings == 0
    assert report.total_eliminated == 3
    assert report.overall_reduction_pct == 100.0
    # urllib3 2.x + requests co-upgraded in 1 atomic patch + main.tf = 2 patches clearing all 3 findings
    assert report.total_verified_patches == 2

    md = render_live_markdown_summary(report)
    assert "| `local-mixed` |" in md
    assert "**100.0%**" in md
