"""in-toto Statement v1 Proof-of-Closure remediation attestations with integrity verification."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from openremedy import __version__
from openremedy.core.models import FixUnit, PatchProposal, VerificationResult

IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
OPENREMEDY_PREDICATE_TYPE = "https://openremedy.dev/attestations/remediation/v1"
DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json"


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def build_attestation(
    fix_unit: FixUnit,
    patch: PatchProposal,
    verification: VerificationResult,
    pr_url: str | None = None,
    poc_verification: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build an in-toto Statement v1 proof-of-closure attestation for a verified patch."""
    pre_findings = [
        {
            "id": f.id,
            "cve_id": f.cve_id,
            "rule_id": f.rule_id,
            "severity": f.severity.value,
            "scanner": f.scanner,
        }
        for f in fix_unit.findings
    ]
    pre_findings_canonical = json.dumps(pre_findings, sort_keys=True, separators=(",", ":"))

    predicate: dict[str, Any] = {
        "tool": "openremedy",
        "toolVersion": __version__,
        "timestamp": datetime.now(UTC).isoformat(),
        "fixUnitId": fix_unit.id,
        "repoUrl": fix_unit.repo_url,
        "domain": fix_unit.domain.value,
        "fixerUsed": patch.fixer_name,
        "modelName": patch.model_name,
        "targetFiles": list(fix_unit.target_files),
        "preFindings": pre_findings,
        "preFindingsDigest": {"sha256": sha256_hex(pre_findings_canonical)},
        "verification": {
            "passed": verification.passed,
            "policyGuardPassed": verification.policy_passed,
            "buildPassed": verification.build_passed,
            "testsPassed": verification.tests_passed,
            "rescanCleared": verification.rescan_cleared,
            "durationSeconds": verification.duration_seconds,
        },
        "prUrl": pr_url,
    }
    if poc_verification is not None:
        predicate["pocVerification"] = poc_verification

    return {
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": [
            {
                "name": f"{fix_unit.id}.patch",
                "digest": {"sha256": sha256_hex(patch.diff)},
            }
        ],
        "predicateType": OPENREMEDY_PREDICATE_TYPE,
        "predicate": predicate,
    }


def sign_attestation(statement: dict[str, Any], secret_key: str) -> dict[str, Any]:
    """Wrap an in-toto statement in a DSSE-compatible HMAC-SHA256 signed envelope."""
    canonical = json.dumps(statement, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload_b64 = base64.b64encode(canonical).decode("ascii")
    sig = hmac.new(secret_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return {
        "payloadType": DSSE_PAYLOAD_TYPE,
        "payload": payload_b64,
        "signatures": [{"alg": "hmac-sha256", "sig": sig}],
    }


def verify_attestation(
    doc: dict[str, Any],
    patch_diff: str,
    secret_key: str | None = None,
) -> tuple[bool, str]:
    """Verify an unsigned in-toto statement or DSSE HMAC-signed envelope against patch_diff."""
    statement = doc
    if "payload" in doc and "signatures" in doc:
        raw_bytes = base64.b64decode(doc["payload"])
        if secret_key is not None:
            expected_sig = hmac.new(secret_key.encode("utf-8"), raw_bytes, hashlib.sha256).hexdigest()
            sigs = [s.get("sig") for s in doc.get("signatures") or []]
            if not any(isinstance(s, str) and hmac.compare_digest(s, expected_sig) for s in sigs):
                return False, "Attestation HMAC signature mismatch."
        statement = json.loads(raw_bytes.decode("utf-8"))

    if statement.get("_type") != IN_TOTO_STATEMENT_TYPE:
        return False, "Invalid in-toto statement _type."

    subjects = statement.get("subject") or []
    if not subjects:
        return False, "Missing subject digest."
    expected_digest = subjects[0].get("digest", {}).get("sha256")
    actual_digest = sha256_hex(patch_diff)
    if expected_digest != actual_digest:
        return False, f"Patch diff SHA-256 mismatch (expected {expected_digest}, got {actual_digest})."

    if not statement.get("predicate", {}).get("verification", {}).get("passed"):
        return False, "Attestation indicates verification did not pass."

    return True, "Attestation verified."


def write_attestation(
    output_dir: Path,
    fix_unit: FixUnit,
    patch: PatchProposal,
    verification: VerificationResult,
    pr_url: str | None = None,
    signing_key: str | None = None,
    poc_verification: dict[str, Any] | None = None,
) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    statement = build_attestation(
        fix_unit,
        patch,
        verification,
        pr_url=pr_url,
        poc_verification=poc_verification,
    )
    payload = sign_attestation(statement, signing_key) if signing_key else statement
    out_path = output_dir / f"{fix_unit.id}.attestation.json"
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return out_path
