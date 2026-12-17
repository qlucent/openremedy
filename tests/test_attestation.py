"""Tests for in-toto Statement v1 proof-of-closure verification attestations."""

import json
from pathlib import Path

from openremedy.core.models import Domain, Finding, FixStrategy, FixUnit, PatchProposal, Severity, VerificationResult
from openremedy.telemetry.attestation import (
    IN_TOTO_STATEMENT_TYPE,
    build_attestation,
    sign_attestation,
    verify_attestation,
    write_attestation,
)


def _sample_objects() -> tuple[FixUnit, PatchProposal, VerificationResult]:
    unit = FixUnit(
        id="FIX-ATT-01",
        repo_url="example/app",
        domain=Domain.PACKAGE,
        findings=[
            Finding(
                scanner="trivy",
                domain=Domain.PACKAGE,
                severity=Severity.HIGH,
                cve_id="CVE-2024-35195",
                package_name="requests",
                installed_version="2.31.0",
                fixed_version="2.32.0",
                title="Requests verify bug",
            )
        ],
        recommended_strategy=FixStrategy.DETERMINISTIC_BUMP,
        target_files=["requirements.txt"],
    )
    patch = PatchProposal(
        fix_unit_id="FIX-ATT-01",
        fixer_name="deterministic_bump",
        summary="Upgrade requests",
        diff="--- a/requirements.txt\n+++ b/requirements.txt\n-requests==2.31.0\n+requests==2.32.0\n",
    )
    ver = VerificationResult(
        passed=True,
        policy_passed=True,
        build_passed=True,
        tests_passed=True,
        rescan_cleared=True,
        duration_seconds=0.42,
    )
    return unit, patch, ver


def test_build_and_verify_unsigned_and_hmac_signed_attestation(tmp_path: Path) -> None:
    unit, patch, ver = _sample_objects()
    stmt = build_attestation(unit, patch, ver, pr_url="https://github.com/example/app/pull/7")
    assert stmt["_type"] == IN_TOTO_STATEMENT_TYPE
    assert stmt["predicate"]["verification"]["passed"] is True

    ok, msg = verify_attestation(stmt, patch.diff)
    assert ok is True, msg

    # Tampering with patch diff must fail digest check
    tampered_ok, tampered_msg = verify_attestation(stmt, patch.diff + "# tampered\n")
    assert tampered_ok is False
    assert "mismatch" in tampered_msg.lower()

    # HMAC-signed DSSE envelope verification & tamper detection
    key = "test-signing-key-2026"
    signed = sign_attestation(stmt, key)
    assert verify_attestation(signed, patch.diff, secret_key=key)[0] is True
    assert verify_attestation(signed, patch.diff, secret_key="wrong-key")[0] is False

    out_file = write_attestation(tmp_path, unit, patch, ver, signing_key=key)
    loaded = json.loads(out_file.read_text(encoding="utf-8"))
    assert verify_attestation(loaded, patch.diff, secret_key=key)[0] is True
