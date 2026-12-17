"""Tests for pre/post scanner delta verification and regression detection."""

from openremedy.core.models import CodeLocation, Domain, Finding, Severity
from openremedy.core.verifier import compare_scan_findings


def _code_finding(rule_id: str, file_path: str, severity: Severity = Severity.HIGH) -> Finding:
    return Finding(
        scanner="codeql",
        domain=Domain.CODE,
        severity=severity,
        rule_id=rule_id,
        title=rule_id,
        location=CodeLocation(file_path=file_path, start_line=10),
    )


def test_delta_verifier_passes_when_target_cleared_with_no_regressions() -> None:
    target = [_code_finding("py/sql-injection", "app.py", Severity.CRITICAL)]
    unrelated_baseline = [*target, _code_finding("py/info-leak", "other.py", Severity.LOW)]
    post = [_code_finding("py/info-leak", "other.py", Severity.LOW)]

    res = compare_scan_findings(target, post, baseline_findings=unrelated_baseline)
    assert res.passed is True
    assert res.cleared_ids == ["py/sql-injection"]
    assert res.remaining_target_ids == []
    assert res.new_regressions == []


def test_delta_verifier_fails_when_target_remains_or_new_regression_introduced() -> None:
    target = [_code_finding("py/sql-injection", "app.py", Severity.CRITICAL)]

    still_present = compare_scan_findings(target, post_findings=target)
    assert still_present.passed is False
    assert still_present.remaining_target_ids == ["py/sql-injection"]

    regression = _code_finding("py/command-injection", "app.py", Severity.HIGH)
    with_reg = compare_scan_findings(target, post_findings=[regression])
    assert with_reg.passed is False
    assert len(with_reg.new_regressions) == 1
    assert "regression" in with_reg.summary.lower()
