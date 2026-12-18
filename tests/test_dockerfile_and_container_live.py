"""Tests for expanded Dockerfile hardening (Trivy DS* & Checkov CKV_DOCKER_*) and container/reachability live runner."""

from pathlib import Path

from openremedy.benchmarks.live_runner import LiveBenchmarkRunner, LiveBenchmarkTarget
from openremedy.core.grouper import select_strategy
from openremedy.core.models import Domain, Finding, FixStrategy, FixUnit, Severity
from openremedy.plugins.fixers.dockerfile import DockerfileFixer
from openremedy.plugins.sandboxes.local import LocalSandbox


def test_dockerfile_fixer_handles_trivy_and_checkov_rules(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text(
        "FROM python:3.12-slim\n"
        "RUN sudo apt-get update && apt-get install -y curl\n"
        "ADD app.py /app/app.py\n"
        'CMD ["python", "/app/app.py"]\n',
        encoding="utf-8",
    )

    findings = [
        Finding(scanner="checkov", domain=Domain.IAC, severity=Severity.HIGH, rule_id="CKV_DOCKER_2", title="Missing HEALTHCHECK", manifest_path="Dockerfile"),
        Finding(scanner="checkov", domain=Domain.IAC, severity=Severity.HIGH, rule_id="CKV_DOCKER_3", title="Missing USER", manifest_path="Dockerfile"),
        Finding(scanner="checkov", domain=Domain.IAC, severity=Severity.MEDIUM, rule_id="CKV_DOCKER_4", title="Use COPY instead of ADD", manifest_path="Dockerfile"),
        Finding(scanner="trivy", domain=Domain.CONTAINER, severity=Severity.MEDIUM, rule_id="DS010", title="Avoid sudo", manifest_path="Dockerfile"),
        Finding(scanner="trivy", domain=Domain.CONTAINER, severity=Severity.MEDIUM, rule_id="DS029", title="Use --no-install-recommends", manifest_path="Dockerfile"),
    ]
    assert select_strategy(Domain.IAC, findings[:3]) == FixStrategy.DOCKERFILE_FIX

    unit = FixUnit(
        id="FU-DF-1",
        repo_url="example/app",
        domain=Domain.IAC,
        findings=findings,
        recommended_strategy=FixStrategy.DOCKERFILE_FIX,
        target_files=["Dockerfile"],
    )
    prop = DockerfileFixer().propose_fix(unit, tmp_path)
    assert prop is not None
    out = prop.edits[0].new_content

    assert "COPY app.py /app/app.py" in out
    assert "sudo " not in out
    assert "--no-install-recommends" in out
    assert "HEALTHCHECK --interval=30s" in out
    assert "USER appuser" in out


def test_live_runner_dockerfile_trivy_config_elimination(tmp_path: Path) -> None:
    repo = tmp_path / "docker-target"
    repo.mkdir()
    (repo / "Dockerfile").write_text(
        "FROM alpine:3.20\nADD app.sh /app.sh\nCMD [\"/app.sh\"]\n",
        encoding="utf-8",
    )

    def mock_scanner(scanner: str, scan_dir: Path, _report_dir: Path) -> list[Finding]:
        text = (scan_dir / "Dockerfile").read_text(encoding="utf-8")
        out: list[Finding] = []
        if "USER " not in text:
            out.append(Finding(scanner="trivy", domain=Domain.CONTAINER, severity=Severity.HIGH, rule_id="DS002", title="root user", manifest_path="Dockerfile"))
        if "ADD " in text:
            out.append(Finding(scanner="trivy", domain=Domain.CONTAINER, severity=Severity.MEDIUM, rule_id="DS005", title="use COPY", manifest_path="Dockerfile"))
        if "HEALTHCHECK" not in text:
            out.append(Finding(scanner="trivy", domain=Domain.CONTAINER, severity=Severity.MEDIUM, rule_id="DS026", title="missing healthcheck", manifest_path="Dockerfile"))
        return out

    runner = LiveBenchmarkRunner(
        fixers={"dockerfile_fix": DockerfileFixer()},
        sandbox=LocalSandbox(run_commands=False),
        scanner_runner=mock_scanner,
    )
    report = runner.run_targets(
        [LiveBenchmarkTarget(name="docker-local", local_path=str(repo), scanners=["trivy_config"], max_prs=5)]
    )
    assert report.total_pre_findings == 3
    assert report.total_post_findings == 0
    assert report.overall_reduction_pct == 100.0


def test_semgrep_autofix_works_via_byte_offsets_when_lines_redacted(tmp_path: Path) -> None:
    import json

    from openremedy.plugins.fixers.semgrep_autofix import SemgrepAutofixFixer
    from openremedy.plugins.scanners.semgrep import SemgrepScanner

    src = "import yaml\ndata = yaml.load(raw)\n"
    (tmp_path / "loader.py").write_text(src, encoding="utf-8")
    start_off = src.index("yaml.load(raw)")
    end_off = start_off + len("yaml.load(raw)")

    report_path = tmp_path / "semgrep.json"
    report_path.write_text(
        json.dumps(
            {
                "results": [
                    {
                        "check_id": "python.lang.security.deserialization.avoid-pyyaml-load",
                        "path": "loader.py",
                        "start": {"line": 2, "col": 8, "offset": start_off},
                        "end": {"line": 2, "col": 22, "offset": end_off},
                        "extra": {
                            "severity": "ERROR",
                            "message": "Avoid unsafe yaml.load",
                            "lines": "requires login",
                            "fix": "yaml.safe_load(raw)",
                            "metadata": {"cwe": ["CWE-502"]},
                        },
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    findings = SemgrepScanner().ingest(report_path)
    unit = FixUnit(
        id="FU-SG-OFF",
        repo_url="example/py",
        domain=Domain.CODE,
        findings=findings,
        recommended_strategy=FixStrategy.SEMGREP_AUTOFIX,
        target_files=["loader.py"],
    )
    prop = SemgrepAutofixFixer().propose_fix(unit, tmp_path)
    assert prop is not None
    assert "yaml.safe_load(raw)" in prop.edits[0].new_content
