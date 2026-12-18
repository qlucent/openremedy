"""Tests for Rollup / Batch PR Mode (eliminating PR fatigue while isolating CRITICAL & major bumps)."""

from __future__ import annotations

from pathlib import Path

from openremedy.core.grouper import group_findings
from openremedy.core.models import Domain, Finding, Severity
from openremedy.plugins.fixers.deterministic import DeterministicBumpFixer


def test_rollup_batches_non_critical_patch_minor_and_isolates_critical_and_major(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text(
        "certifi==2023.7.22\n"
        "idna==3.4\n"
        "jinja2==3.1.2\n"
        "werkzeug==3.0.1\n"
        "cryptography==41.0.0\n"
        "pydantic==1.10.12\n",
        encoding="utf-8",
    )

    findings = [
        # 4 non-critical, same-major upgrades -> should collapse into 1 Rollup FixUnit
        Finding(
            scanner="trivy", domain=Domain.PACKAGE, severity=Severity.MEDIUM, cve_id="CVE-2024-0001",
            title="certifi", package_name="certifi", installed_version="2023.7.22", fixed_version="2023.7.25",
            manifest_path="requirements.txt",
        ),
        Finding(
            scanner="trivy", domain=Domain.PACKAGE, severity=Severity.HIGH, cve_id="CVE-2024-0002",
            title="idna", package_name="idna", installed_version="3.4", fixed_version="3.7",
            manifest_path="requirements.txt",
        ),
        Finding(
            scanner="trivy", domain=Domain.PACKAGE, severity=Severity.MEDIUM, cve_id="CVE-2024-0003",
            title="jinja2", package_name="jinja2", installed_version="3.1.2", fixed_version="3.1.4",
            manifest_path="requirements.txt",
        ),
        Finding(
            scanner="trivy", domain=Domain.PACKAGE, severity=Severity.HIGH, cve_id="CVE-2024-0004",
            title="werkzeug", package_name="werkzeug", installed_version="3.0.1", fixed_version="3.0.3",
            manifest_path="requirements.txt",
        ),
        # CRITICAL severity -> MUST stay isolated in its own fast-track FixUnit
        Finding(
            scanner="trivy", domain=Domain.PACKAGE, severity=Severity.CRITICAL, cve_id="CVE-2024-9999",
            title="cryptography crit", package_name="cryptography", installed_version="41.0.0", fixed_version="41.0.7",
            manifest_path="requirements.txt",
        ),
        # Major version bump (1.x -> 2.x) -> MUST stay isolated in its own Draft FixUnit
        Finding(
            scanner="trivy", domain=Domain.PACKAGE, severity=Severity.HIGH, cve_id="CVE-2024-8888",
            title="pydantic major", package_name="pydantic", installed_version="1.10.12", fixed_version="2.7.0",
            manifest_path="requirements.txt",
        ),
    ]

    # Without rollup: 6 separate PRs
    normal_units = group_findings(findings, min_severity=Severity.MEDIUM, rollup_low_risk=False)
    assert len(normal_units) == 6

    # With rollup: 1 Rollup PR (4 packages) + 1 CRITICAL PR + 1 major-bump PR = 3 PRs!
    rolled_units = group_findings(findings, min_severity=Severity.MEDIUM, rollup_low_risk=True)
    assert len(rolled_units) == 3

    rollups = [u for u in rolled_units if u.summary.startswith("Rollup:")]
    assert len(rollups) == 1
    rollup = rollups[0]
    assert "upgrade 4 packages in requirements.txt" in rollup.summary

    # DeterministicBumpFixer applies all 4 upgrades atomically in 1 single file edit!
    patch = DeterministicBumpFixer(sync_lockfiles=False).propose_fix(rollup, tmp_path)
    assert patch is not None
    assert len(patch.edits) == 1
    new_req = patch.edits[0].new_content
    assert "certifi==2023.7.25" in new_req
    assert "idna==3.7" in new_req
    assert "jinja2==3.1.4" in new_req
    assert "werkzeug==3.0.3" in new_req
    # Untouched isolated packages remain unchanged in the rollup PR!
    assert "cryptography==41.0.0" in new_req
    assert "pydantic==1.10.12" in new_req


def test_rollup_respects_max_packages_chunk_cap() -> None:
    findings = [
        Finding(
            scanner="trivy", domain=Domain.PACKAGE, severity=Severity.MEDIUM, cve_id=f"CVE-2024-{i:04d}",
            title=f"pkg{i}", package_name=f"pkg{i}", installed_version="1.0.0", fixed_version="1.0.2",
            manifest_path="package.json",
        )
        for i in range(6)
    ]
    units = group_findings(findings, min_severity=Severity.MEDIUM, rollup_low_risk=True, rollup_max_packages=3)
    assert len(units) == 2
    assert all(u.summary.startswith("Rollup: upgrade 3 packages in package.json") for u in units)
