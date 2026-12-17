"""Tests for atomic JobStore claiming and RemediationWorker execution."""

import shutil
from pathlib import Path

from openremedy.server.store import JobStore
from openremedy.server.worker import RemediationWorker

BENCHMARKS = Path(__file__).resolve().parents[1] / "benchmarks"


def test_atomic_claim_fifo_and_zero_double_claim(tmp_path: Path) -> None:
    store = JobStore(tmp_path / "jobs.db")
    j1 = store.enqueue_job("https://github.com/example/a", source="api")
    j2 = store.enqueue_job("https://github.com/example/b", source="api")

    c1 = store.claim_next_job()
    c2 = store.claim_next_job()
    c3 = store.claim_next_job()

    assert c1 is not None and c1["id"] == j1["id"] and c1["status"] == "running"
    assert c2 is not None and c2["id"] == j2["id"] and c2["status"] == "running"
    assert c3 is None
    assert store.requeue_stale_running_jobs(stale_seconds=0) == 2


def test_worker_processes_queued_remediation_job_end_to_end(tmp_path: Path) -> None:
    repo = tmp_path / "pkg-repo"
    shutil.copytree(BENCHMARKS / "python-pkg-cve", repo)

    store = JobStore(tmp_path / "jobs.db")
    job = store.enqueue_job(
        repo_url="https://github.com/example/pkg-repo",
        source="webhook",
        findings_count=2,
        payload={
            "workspace_dir": str(repo),
            "trivy_reports": [str(repo / "trivy.json")],
            "output_dir": str(tmp_path / "patches"),
            "dry_run": True,
        },
    )

    worker = RemediationWorker(store=store)
    finished = worker.run_once()
    assert finished is not None
    assert finished["id"] == job["id"]
    assert finished["status"] == "completed"
    assert finished["prs_opened"] == 2
    assert store.count_open_prs("https://github.com/example/pkg-repo") == 2


def test_worker_redacts_secrets_in_failed_job_errors(tmp_path: Path) -> None:
    store = JobStore(tmp_path / "jobs.db")
    store.enqueue_job("https://github.com/example/fail", source="api")
    fake_token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5"

    def _boom(_job: dict) -> dict:
        raise RuntimeError(f"Upstream auth failed for token {fake_token}")

    finished = RemediationWorker(store=store, executor=_boom).run_once()
    assert finished is not None
    assert finished["status"] == "failed"
    assert fake_token not in finished["result"]["error"]
    assert "[REDACTED:GITHUB_TOKEN]" in finished["result"]["error"]
