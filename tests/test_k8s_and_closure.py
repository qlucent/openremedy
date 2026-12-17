"""Tests for KubernetesSandbox hardened Job spec and post-merge closure verification."""

from openremedy.core.closure import verify_post_merge_closure
from openremedy.core.models import Domain, Finding, FixStrategy, FixUnit, Severity
from openremedy.plugins.sandboxes.kubernetes import KubernetesSandbox


def test_kubernetes_sandbox_generates_hardened_nonroot_job_spec() -> None:
    unit = FixUnit(
        id="FIX-K8S-01",
        repo_url="example/api",
        domain=Domain.CODE,
        findings=[],
        recommended_strategy=FixStrategy.LLM_AGENT,
    )
    sbx = KubernetesSandbox(namespace="sec-verify", cpu_limit="1", memory_limit="1Gi")
    manifest = sbx.build_job_manifest(
        unit,
        {"image": "python:3.12-slim", "build_cmd": "python -m compileall .", "test_cmd": "pytest"},
    )

    assert manifest["apiVersion"] == "batch/v1"
    assert manifest["kind"] == "Job"
    assert manifest["metadata"]["namespace"] == "sec-verify"
    pod_spec = manifest["spec"]["template"]["spec"]
    assert pod_spec["automountServiceAccountToken"] is False
    assert pod_spec["securityContext"]["runAsNonRoot"] is True
    container = pod_spec["containers"][0]
    assert container["securityContext"]["allowPrivilegeEscalation"] is False
    assert container["securityContext"]["capabilities"]["drop"] == ["ALL"]


def test_post_merge_closure_verifier_distinguishes_closed_vs_persisting() -> None:
    f1 = Finding(scanner="trivy", domain=Domain.PACKAGE, severity=Severity.HIGH, cve_id="CVE-2024-0001", package_name="urllib3", title="A")
    f2 = Finding(scanner="trivy", domain=Domain.PACKAGE, severity=Severity.HIGH, cve_id="CVE-2024-0002", package_name="requests", title="B")

    u1 = FixUnit(id="FIX-1", repo_url="example/app", domain=Domain.PACKAGE, findings=[f1], recommended_strategy=FixStrategy.DETERMINISTIC_BUMP)
    u2 = FixUnit(id="FIX-2", repo_url="example/app", domain=Domain.PACKAGE, findings=[f2], recommended_strategy=FixStrategy.DETERMINISTIC_BUMP)

    # Post-merge scan still reports f2, while f1 is cleared
    report = verify_post_merge_closure([u1, u2], post_merge_findings=[f2])
    assert report.total_checked == 2
    assert report.closed_count == 1
    assert report.persisting_count == 1
    assert report.closure_rate == 50.0
    by_id = {item.fix_unit_id: item for item in report.items}
    assert by_id["FIX-1"].closed is True
    assert by_id["FIX-2"].closed is False
    assert by_id["FIX-2"].persisting_ids == ["CVE-2024-0002"]
