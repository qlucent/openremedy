"""SQLite-backed persistent job store, per-repo PR rate limiter, and Prometheus metrics."""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


class JobStore:
    """Persistent store for queued remediation jobs, open PR rate limits, and MTTR telemetry."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS remediation_jobs (
                    id TEXT PRIMARY KEY,
                    repo_url TEXT NOT NULL,
                    source TEXT NOT NULL,
                    status TEXT NOT NULL,
                    findings_count INTEGER NOT NULL DEFAULT 0,
                    prs_opened INTEGER NOT NULL DEFAULT 0,
                    vex_suppressed INTEGER NOT NULL DEFAULT 0,
                    payload_json TEXT NOT NULL DEFAULT '{}',
                    result_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    completed_at TEXT
                );

                CREATE TABLE IF NOT EXISTS tracked_prs (
                    pr_url TEXT PRIMARY KEY,
                    repo_url TEXT NOT NULL,
                    fix_unit_id TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'medium',
                    outcome TEXT NOT NULL DEFAULT 'open',
                    opened_at TEXT NOT NULL,
                    closed_at TEXT
                );
                """
            )

    def enqueue_job(
        self,
        repo_url: str,
        source: str,
        findings_count: int = 0,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        job_id = f"JOB-{uuid.uuid4().hex[:12].upper()}"
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO remediation_jobs
                    (id, repo_url, source, status, findings_count, payload_json, created_at)
                VALUES (?, ?, ?, 'queued', ?, ?, ?)
                """,
                (job_id, repo_url, source, findings_count, json.dumps(payload or {}), now),
            )
        return self.get_job(job_id) or {}

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM remediation_jobs WHERE id = ?", (job_id,)).fetchone()
        return _row_to_job(row) if row else None

    def list_jobs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM remediation_jobs ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [_row_to_job(r) for r in rows]

    def claim_next_job(self) -> dict[str, Any] | None:
        """Atomically claim the oldest queued job and transition it to `running`."""
        conn = self._connect()
        try:
            conn.isolation_level = None
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT id FROM remediation_jobs WHERE status = 'queued' ORDER BY created_at ASC LIMIT 1"
            ).fetchone()
            if row is None:
                conn.execute("COMMIT")
                return None
            job_id = str(row["id"])
            conn.execute(
                "UPDATE remediation_jobs SET status = 'running' WHERE id = ? AND status = 'queued'",
                (job_id,),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()
        return self.get_job(job_id)

    def requeue_stale_running_jobs(self, stale_seconds: int = 600) -> int:
        """Requeue jobs stuck in `running` longer than `stale_seconds` for crash recovery."""
        now = datetime.now(UTC)
        requeued = 0
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, created_at FROM remediation_jobs WHERE status = 'running'"
            ).fetchall()
            for r in rows:
                age = (now - datetime.fromisoformat(r["created_at"])).total_seconds()
                if age >= stale_seconds:
                    conn.execute(
                        "UPDATE remediation_jobs SET status = 'queued' WHERE id = ?",
                        (r["id"],),
                    )
                    requeued += 1
        return requeued

    def update_job(
        self,
        job_id: str,
        status: str,
        prs_opened: int = 0,
        vex_suppressed: int = 0,
        result: dict[str, Any] | None = None,
    ) -> None:
        completed = datetime.now(UTC).isoformat() if status in {"completed", "failed"} else None
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE remediation_jobs
                SET status = ?, prs_opened = ?, vex_suppressed = ?, result_json = ?, completed_at = ?
                WHERE id = ?
                """,
                (status, prs_opened, vex_suppressed, json.dumps(result or {}), completed, job_id),
            )

    def record_open_pr(
        self,
        pr_url: str,
        repo_url: str,
        fix_unit_id: str,
        severity: str = "medium",
        opened_at: str | None = None,
    ) -> None:
        ts = opened_at or datetime.now(UTC).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO tracked_prs
                    (pr_url, repo_url, fix_unit_id, severity, outcome, opened_at, closed_at)
                VALUES (?, ?, ?, ?, 'open', ?, NULL)
                """,
                (pr_url, repo_url, fix_unit_id, severity, ts),
            )

    def mark_pr_outcome(
        self,
        pr_url: str,
        outcome: str,
        closed_at: str | None = None,
    ) -> bool:
        ts = closed_at or datetime.now(UTC).isoformat()
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE tracked_prs SET outcome = ?, closed_at = ? WHERE pr_url = ?",
                (outcome, ts, pr_url),
            )
            return cur.rowcount > 0

    def count_open_prs(self, repo_url: str) -> int:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM tracked_prs WHERE repo_url = ? AND outcome = 'open'",
                (repo_url,),
            ).fetchone()
        return int(row["cnt"]) if row else 0

    def compute_metrics(self) -> dict[str, Any]:
        with self._connect() as conn:
            job_rows = conn.execute(
                "SELECT status, COUNT(*) AS cnt, SUM(vex_suppressed) AS vex FROM remediation_jobs GROUP BY status"
            ).fetchall()
            pr_rows = conn.execute("SELECT outcome, opened_at, closed_at FROM tracked_prs").fetchall()

        jobs_by_status = {r["status"]: int(r["cnt"]) for r in job_rows}
        vex_total = sum(int(r["vex"] or 0) for r in job_rows)

        open_prs = 0
        merged_prs = 0
        rejected_prs = 0
        mttr_samples: list[float] = []
        for pr in pr_rows:
            out = pr["outcome"]
            if out == "open":
                open_prs += 1
            elif out in {"merged", "merged_as_is", "merged_with_edits"}:
                merged_prs += 1
                if pr["opened_at"] and pr["closed_at"]:
                    t0 = datetime.fromisoformat(pr["opened_at"])
                    t1 = datetime.fromisoformat(pr["closed_at"])
                    mttr_samples.append(max(0.0, (t1 - t0).total_seconds()))
            elif out in {"closed_rejected", "rejected"}:
                rejected_prs += 1

        decided = merged_prs + rejected_prs
        merge_rate = round(merged_prs / decided, 4) if decided > 0 else 0.0
        avg_mttr = round(sum(mttr_samples) / len(mttr_samples), 2) if mttr_samples else 0.0

        return {
            "jobs_total": sum(jobs_by_status.values()),
            "jobs_by_status": jobs_by_status,
            "open_prs": open_prs,
            "merged_prs": merged_prs,
            "rejected_prs": rejected_prs,
            "pr_merge_rate": merge_rate,
            "mttr_seconds_avg": avg_mttr,
            "vex_suppressed_total": vex_total,
        }

    def render_prometheus_metrics(self) -> str:
        m = self.compute_metrics()
        lines = [
            "# HELP openremedy_jobs_total Total remediation jobs by status",
            "# TYPE openremedy_jobs_total counter",
        ]
        for status, cnt in sorted(m["jobs_by_status"].items()):
            lines.append(f'openremedy_jobs_total{{status="{status}"}} {cnt}')
        lines.extend([
            "# HELP openremedy_prs_open Currently open remediation pull requests",
            "# TYPE openremedy_prs_open gauge",
            f"openremedy_prs_open {m['open_prs']}",
            "# HELP openremedy_prs_merged_total Total merged remediation pull requests",
            "# TYPE openremedy_prs_merged_total counter",
            f"openremedy_prs_merged_total {m['merged_prs']}",
            "# HELP openremedy_pr_merge_rate Ratio of merged to closed remediation PRs",
            "# TYPE openremedy_pr_merge_rate gauge",
            f"openremedy_pr_merge_rate {m['pr_merge_rate']}",
            "# HELP openremedy_mttr_seconds_avg Average MTTR in seconds for merged PRs",
            "# TYPE openremedy_mttr_seconds_avg gauge",
            f"openremedy_mttr_seconds_avg {m['mttr_seconds_avg']}",
            "# HELP openremedy_vex_suppressed_total Total findings suppressed via VEX",
            "# TYPE openremedy_vex_suppressed_total counter",
            f"openremedy_vex_suppressed_total {m['vex_suppressed_total']}",
        ])
        return "\n".join(lines) + "\n"


def _row_to_job(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "repo_url": row["repo_url"],
        "source": row["source"],
        "status": row["status"],
        "findings_count": row["findings_count"],
        "prs_opened": row["prs_opened"],
        "vex_suppressed": row["vex_suppressed"],
        "payload": json.loads(row["payload_json"]),
        "result": json.loads(row["result_json"]),
        "created_at": row["created_at"],
        "completed_at": row["completed_at"],
    }
