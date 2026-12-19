"""SQLite-backed persistent job store, per-repo PR rate limiter, and Prometheus metrics."""

from __future__ import annotations

import json
import os
import sqlite3
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from openremedy.core.campaigns import compute_campaign_progress
from openremedy.core.sla import SlaPolicy, WaiverRecord, summarize_sla_posture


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
                    domain TEXT NOT NULL DEFAULT 'unknown',
                    risk_level TEXT NOT NULL DEFAULT 'low',
                    draft INTEGER NOT NULL DEFAULT 0,
                    impact_json TEXT NOT NULL DEFAULT '{}',
                    patch_diff TEXT NOT NULL DEFAULT '',
                    findings_json TEXT NOT NULL DEFAULT '[]',
                    outcome TEXT NOT NULL DEFAULT 'open',
                    opened_at TEXT NOT NULL,
                    closed_at TEXT
                );

                CREATE TABLE IF NOT EXISTS campaigns (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'draft',
                    pause_reason TEXT NOT NULL DEFAULT '',
                    min_severity TEXT NOT NULL DEFAULT 'high',
                    current_wave INTEGER NOT NULL DEFAULT 0,
                    target_cves_json TEXT NOT NULL DEFAULT '[]',
                    target_packages_json TEXT NOT NULL DEFAULT '[]',
                    target_domains_json TEXT NOT NULL DEFAULT '[]',
                    rollout_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS campaign_targets (
                    campaign_id TEXT NOT NULL,
                    repo_url TEXT NOT NULL,
                    wave INTEGER NOT NULL DEFAULT 0,
                    tier TEXT NOT NULL DEFAULT '',
                    owner TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'pending',
                    job_id TEXT,
                    pr_url TEXT,
                    prs_opened INTEGER NOT NULL DEFAULT 0,
                    findings_initial INTEGER NOT NULL DEFAULT 0,
                    findings_remediated INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (campaign_id, repo_url)
                );

                CREATE TABLE IF NOT EXISTS waivers (
                    id TEXT PRIMARY KEY,
                    cve_or_rule_id TEXT NOT NULL,
                    repo_url TEXT NOT NULL DEFAULT '',
                    package_name TEXT NOT NULL DEFAULT '',
                    reason TEXT NOT NULL,
                    approved_by TEXT NOT NULL,
                    ticket_id TEXT NOT NULL DEFAULT '',
                    expires_at TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_events (
                    id TEXT PRIMARY KEY,
                    actor TEXT NOT NULL,
                    role TEXT NOT NULL,
                    action TEXT NOT NULL,
                    resource_type TEXT NOT NULL,
                    resource_id TEXT NOT NULL DEFAULT '',
                    details_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS crown_jewels (
                    id TEXT PRIMARY KEY,
                    asset_key TEXT NOT NULL UNIQUE,
                    name TEXT NOT NULL,
                    tier TEXT NOT NULL DEFAULT 'tier_0',
                    attributes_json TEXT NOT NULL DEFAULT '[]',
                    owner TEXT NOT NULL DEFAULT '',
                    team TEXT NOT NULL DEFAULT '',
                    domain TEXT NOT NULL DEFAULT 'app',
                    require_draft_pr INTEGER NOT NULL DEFAULT 1,
                    sla_override_json TEXT NOT NULL DEFAULT '{}',
                    notes TEXT NOT NULL DEFAULT '',
                    source TEXT NOT NULL DEFAULT 'manual',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS connectors (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    category TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    endpoint_url TEXT NOT NULL DEFAULT '',
                    auth_env_var TEXT NOT NULL DEFAULT '',
                    config_json TEXT NOT NULL DEFAULT '{}',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    status TEXT NOT NULL DEFAULT 'configured',
                    last_tested_at TEXT,
                    last_test_message TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            existing_cols = {
                row["name"] for row in conn.execute("PRAGMA table_info(tracked_prs)").fetchall()
            }
            for col_name, col_def in (
                ("domain", "TEXT NOT NULL DEFAULT 'unknown'"),
                ("risk_level", "TEXT NOT NULL DEFAULT 'low'"),
                ("draft", "INTEGER NOT NULL DEFAULT 0"),
                ("impact_json", "TEXT NOT NULL DEFAULT '{}'"),
                ("patch_diff", "TEXT NOT NULL DEFAULT ''"),
                ("findings_json", "TEXT NOT NULL DEFAULT '[]'"),
            ):
                if col_name not in existing_cols:
                    conn.execute(f"ALTER TABLE tracked_prs ADD COLUMN {col_name} {col_def}")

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

    def cancel_job(self, job_id: str) -> bool:
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE remediation_jobs SET status = 'cancelled', completed_at = ? WHERE id = ? AND status = 'queued'",
                (now, job_id),
            )
            return cur.rowcount > 0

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
        domain: str = "unknown",
        risk_level: str = "low",
        draft: bool = False,
        impact: dict[str, Any] | None = None,
        patch_diff: str = "",
        findings: list[dict[str, Any]] | None = None,
    ) -> None:
        ts = opened_at or datetime.now(UTC).isoformat()
        clipped_diff = (patch_diff or "")[:16000]
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO tracked_prs
                    (pr_url, repo_url, fix_unit_id, severity, domain, risk_level, draft, impact_json, patch_diff, findings_json, outcome, opened_at, closed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, NULL)
                """,
                (
                    pr_url,
                    repo_url,
                    fix_unit_id,
                    severity,
                    domain,
                    risk_level,
                    1 if draft else 0,
                    json.dumps(impact or {}),
                    clipped_diff,
                    json.dumps((findings or [])[:100]),
                    ts,
                ),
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

    def list_prs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM tracked_prs ORDER BY opened_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [_row_to_pr(r) for r in rows]

    def create_campaign(
        self,
        *,
        name: str,
        description: str = "",
        target_cves: list[str] | None = None,
        target_packages: list[str] | None = None,
        target_domains: list[str] | None = None,
        min_severity: str = "high",
        rollout: dict[str, Any] | None = None,
        targets: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        cid = f"CMP-{uuid.uuid4().hex[:10].upper()}"
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO campaigns (
                    id, name, description, status, pause_reason, min_severity, current_wave,
                    target_cves_json, target_packages_json, target_domains_json, rollout_json,
                    created_at, updated_at
                ) VALUES (?, ?, ?, 'draft', '', ?, 0, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cid,
                    name,
                    description,
                    min_severity,
                    json.dumps(target_cves or []),
                    json.dumps(target_packages or []),
                    json.dumps(target_domains or []),
                    json.dumps(rollout or {}),
                    now,
                    now,
                ),
            )
            for t in targets or []:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO campaign_targets (
                        campaign_id, repo_url, wave, tier, owner, status,
                        findings_initial, findings_remediated, updated_at
                    ) VALUES (?, ?, ?, ?, ?, 'pending', ?, 0, ?)
                    """,
                    (
                        cid,
                        str(t["repo_url"]),
                        int(t.get("wave", 0)),
                        str(t.get("tier", "")),
                        str(t.get("owner", "")),
                        int(t.get("findings_initial", 0)),
                        now,
                    ),
                )
        return self.get_campaign(cid) or {}

    def get_campaign(self, campaign_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM campaigns WHERE id = ?", (campaign_id,)).fetchone()
            if row is None:
                return None
            t_rows = conn.execute(
                "SELECT * FROM campaign_targets WHERE campaign_id = ? ORDER BY wave ASC, repo_url ASC",
                (campaign_id,),
            ).fetchall()
        camp = _row_to_campaign(row)
        targets = [_row_to_campaign_target(r) for r in t_rows]
        camp["targets"] = targets
        camp["progress"] = compute_campaign_progress(camp, targets)
        return camp

    def list_campaigns(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM campaigns ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
            out: list[dict[str, Any]] = []
            for row in rows:
                camp = _row_to_campaign(row)
                t_rows = conn.execute(
                    "SELECT * FROM campaign_targets WHERE campaign_id = ? ORDER BY wave ASC, repo_url ASC",
                    (camp["id"],),
                ).fetchall()
                targets = [_row_to_campaign_target(r) for r in t_rows]
                camp["targets"] = targets
                camp["progress"] = compute_campaign_progress(camp, targets)
                out.append(camp)
        return out

    def update_campaign_status(
        self,
        campaign_id: str,
        status: str,
        pause_reason: str | None = None,
        current_wave: int | None = None,
    ) -> bool:
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            if pause_reason is not None and current_wave is not None:
                cur = conn.execute(
                    "UPDATE campaigns SET status = ?, pause_reason = ?, current_wave = ?, updated_at = ? WHERE id = ?",
                    (status, pause_reason, current_wave, now, campaign_id),
                )
            elif pause_reason is not None:
                cur = conn.execute(
                    "UPDATE campaigns SET status = ?, pause_reason = ?, updated_at = ? WHERE id = ?",
                    (status, pause_reason, now, campaign_id),
                )
            elif current_wave is not None:
                cur = conn.execute(
                    "UPDATE campaigns SET status = ?, current_wave = ?, updated_at = ? WHERE id = ?",
                    (status, current_wave, now, campaign_id),
                )
            else:
                cur = conn.execute(
                    "UPDATE campaigns SET status = ?, updated_at = ? WHERE id = ?",
                    (status, now, campaign_id),
                )
            return cur.rowcount > 0

    def update_campaign_rollout(self, campaign_id: str, rollout: dict[str, Any]) -> bool:
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE campaigns SET rollout_json = ?, updated_at = ? WHERE id = ?",
                (json.dumps(rollout), now, campaign_id),
            )
            return cur.rowcount > 0

    def delete_campaign(self, campaign_id: str) -> bool:
        with self._connect() as conn:
            conn.execute("DELETE FROM campaign_targets WHERE campaign_id = ?", (campaign_id,))
            cur = conn.execute("DELETE FROM campaigns WHERE id = ?", (campaign_id,))
            return cur.rowcount > 0

    def update_campaign_target(
        self,
        campaign_id: str,
        repo_url: str,
        *,
        status: str | None = None,
        job_id: str | None = None,
        pr_url: str | None = None,
        prs_opened: int | None = None,
        findings_remediated: int | None = None,
    ) -> bool:
        sets: list[str] = ["updated_at = ?"]
        vals: list[Any] = [datetime.now(UTC).isoformat()]
        if status is not None:
            sets.append("status = ?")
            vals.append(status)
        if job_id is not None:
            sets.append("job_id = ?")
            vals.append(job_id)
        if pr_url is not None:
            sets.append("pr_url = ?")
            vals.append(pr_url)
        if prs_opened is not None:
            sets.append("prs_opened = ?")
            vals.append(prs_opened)
        if findings_remediated is not None:
            sets.append("findings_remediated = ?")
            vals.append(findings_remediated)
        vals.extend([campaign_id, repo_url])
        with self._connect() as conn:
            cur = conn.execute(
                f"UPDATE campaign_targets SET {', '.join(sets)} WHERE campaign_id = ? AND repo_url = ?",
                tuple(vals),
            )
            return cur.rowcount > 0

    def create_waiver(self, waiver: WaiverRecord) -> dict[str, Any]:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO waivers (
                    id, cve_or_rule_id, repo_url, package_name, reason,
                    approved_by, ticket_id, expires_at, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    waiver.id,
                    waiver.cve_or_rule_id,
                    waiver.repo_url,
                    waiver.package_name,
                    waiver.reason,
                    waiver.approved_by,
                    waiver.ticket_id,
                    waiver.expires_at,
                    waiver.status,
                    waiver.created_at,
                ),
            )
        return self.get_waiver(waiver.id) or waiver.model_dump()

    def get_waiver(self, waiver_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM waivers WHERE id = ?", (waiver_id,)).fetchone()
        return _row_to_waiver(row) if row else None

    def list_waivers(self, limit: int = 200) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM waivers ORDER BY expires_at ASC LIMIT ?", (limit,)
            ).fetchall()
        return [_row_to_waiver(r) for r in rows]

    def revoke_waiver(self, waiver_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE waivers SET status = 'revoked' WHERE id = ?", (waiver_id,)
            )
            return cur.rowcount > 0

    def record_audit_event(
        self,
        *,
        actor: str,
        role: str,
        action: str,
        resource_type: str,
        resource_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ev_id = f"AUD-{uuid.uuid4().hex[:12].upper()}"
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_events (id, actor, role, action, resource_type, resource_id, details_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (ev_id, actor, role, action, resource_type, resource_id, json.dumps(details or {}), now),
            )
        return {
            "id": ev_id,
            "actor": actor,
            "role": role,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "details": details or {},
            "created_at": now,
        }

    def list_audit_events(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_events ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [
            {
                "id": r["id"],
                "actor": r["actor"],
                "role": r["role"],
                "action": r["action"],
                "resource_type": r["resource_type"],
                "resource_id": r["resource_id"],
                "details": _load_json_field(r["details_json"], {}),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def upsert_crown_jewel(self, asset: dict[str, Any]) -> dict[str, Any]:
        now = datetime.now(UTC).isoformat()
        asset_id = str(asset.get("id") or f"CJ-{uuid.uuid4().hex[:8].upper()}")
        asset_key = str(asset["asset_key"]).strip()
        name = str(asset.get("name") or asset_key)
        tier = str(asset.get("tier") or "tier_0")
        attributes = list(asset.get("attributes") or [])
        owner = str(asset.get("owner") or "")
        team = str(asset.get("team") or "")
        domain = str(asset.get("domain") or "app")
        require_draft_pr = 1 if asset.get("require_draft_pr", True) else 0
        sla_override = dict(asset.get("sla_override_hours") or {})
        notes = str(asset.get("notes") or "")
        source = str(asset.get("source") or "manual")
        with self._connect() as conn:
            existing = conn.execute("SELECT id, created_at FROM crown_jewels WHERE asset_key = ?", (asset_key,)).fetchone()
            created_at = existing["created_at"] if existing else now
            if existing:
                asset_id = existing["id"]
            conn.execute(
                """
                INSERT INTO crown_jewels
                (id, asset_key, name, tier, attributes_json, owner, team, domain, require_draft_pr, sla_override_json, notes, source, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(asset_key) DO UPDATE SET
                    name = excluded.name,
                    tier = excluded.tier,
                    attributes_json = excluded.attributes_json,
                    owner = excluded.owner,
                    team = excluded.team,
                    domain = excluded.domain,
                    require_draft_pr = excluded.require_draft_pr,
                    sla_override_json = excluded.sla_override_json,
                    notes = excluded.notes,
                    source = excluded.source,
                    updated_at = excluded.updated_at
                """,
                (
                    asset_id,
                    asset_key,
                    name,
                    tier,
                    json.dumps(attributes),
                    owner,
                    team,
                    domain,
                    require_draft_pr,
                    json.dumps(sla_override),
                    notes,
                    source,
                    created_at,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM crown_jewels WHERE asset_key = ?", (asset_key,)).fetchone()
        return _row_to_crown_jewel(row)

    def list_crown_jewels(self, tier: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if tier:
                rows = conn.execute(
                    "SELECT * FROM crown_jewels WHERE tier = ? ORDER BY name ASC LIMIT ?",
                    (tier, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM crown_jewels ORDER BY tier ASC, name ASC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [_row_to_crown_jewel(r) for r in rows]

    def delete_crown_jewel(self, asset_id_or_key: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM crown_jewels WHERE id = ? OR asset_key = ?",
                (asset_id_or_key, asset_id_or_key),
            )
            return cur.rowcount > 0

    def upsert_connector(self, data: dict[str, Any]) -> dict[str, Any]:
        now = datetime.now(UTC).isoformat()
        cid = str(data.get("id") or f"CON-{uuid.uuid4().hex[:8].upper()}")
        name = str(data["name"]).strip()
        category = str(data.get("category") or "scanner").strip().lower()
        provider = str(data.get("provider") or "custom").strip().lower()
        endpoint_url = str(data.get("endpoint_url") or "").strip()
        auth_env_var = str(data.get("auth_env_var") or "").strip()
        config_obj = dict(data.get("config") or {})
        enabled = 1 if data.get("enabled", True) else 0
        status = str(data.get("status") or ("configured" if enabled else "disabled"))
        with self._connect() as conn:
            existing = conn.execute("SELECT created_at, last_tested_at, last_test_message FROM connectors WHERE id = ?", (cid,)).fetchone()
            created_at = existing["created_at"] if existing else now
            last_tested_at = existing["last_tested_at"] if existing else None
            last_test_msg = existing["last_test_message"] if existing else ""
            conn.execute(
                """
                INSERT INTO connectors
                (id, name, category, provider, endpoint_url, auth_env_var, config_json, enabled, status, last_tested_at, last_test_message, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    category = excluded.category,
                    provider = excluded.provider,
                    endpoint_url = excluded.endpoint_url,
                    auth_env_var = excluded.auth_env_var,
                    config_json = excluded.config_json,
                    enabled = excluded.enabled,
                    status = excluded.status,
                    updated_at = excluded.updated_at
                """,
                (cid, name, category, provider, endpoint_url, auth_env_var, json.dumps(config_obj), enabled, status, last_tested_at, last_test_msg, created_at, now),
            )
            row = conn.execute("SELECT * FROM connectors WHERE id = ?", (cid,)).fetchone()
        return _row_to_connector(row)

    def list_connectors(self, category: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if category:
                rows = conn.execute(
                    "SELECT * FROM connectors WHERE category = ? ORDER BY category ASC, name ASC LIMIT ?",
                    (category, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM connectors ORDER BY category ASC, name ASC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [_row_to_connector(r) for r in rows]

    def get_connector(self, connector_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM connectors WHERE id = ?", (connector_id,)).fetchone()
        return _row_to_connector(row) if row else None

    def update_connector_test(self, connector_id: str, *, status: str, message: str) -> dict[str, Any] | None:
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            conn.execute(
                "UPDATE connectors SET status = ?, last_tested_at = ?, last_test_message = ?, updated_at = ? WHERE id = ?",
                (status, now, message, now, connector_id),
            )
            row = conn.execute("SELECT * FROM connectors WHERE id = ?", (connector_id,)).fetchone()
        return _row_to_connector(row) if row else None

    def delete_connector(self, connector_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM connectors WHERE id = ?", (connector_id,))
            return cur.rowcount > 0

    def compute_metrics(self) -> dict[str, Any]:
        with self._connect() as conn:
            job_rows = conn.execute(
                "SELECT status, COUNT(*) AS cnt, SUM(vex_suppressed) AS vex FROM remediation_jobs GROUP BY status"
            ).fetchall()
            pr_rows = conn.execute(
                "SELECT * FROM tracked_prs"
            ).fetchall()
        campaigns = self.list_campaigns(limit=200)
        waivers = [WaiverRecord.model_validate(w) for w in self.list_waivers(limit=500)]
        prs = [_row_to_pr(r) for r in pr_rows]
        return _aggregate_metrics(job_rows, pr_rows, campaigns, prs, waivers)

    def render_prometheus_metrics(self) -> str:
        return _format_prometheus(self.compute_metrics())


def _row_to_connector(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    raw = dict(row)
    env_name = str(raw.get("auth_env_var") or "")
    return {
        "id": raw["id"],
        "name": raw["name"],
        "category": raw.get("category", "scanner"),
        "provider": raw.get("provider", "custom"),
        "endpoint_url": raw.get("endpoint_url", ""),
        "auth_env_var": env_name,
        "auth_env_present": bool(env_name and os.environ.get(env_name)),
        "config": _load_json_field(raw.get("config_json"), {}),
        "enabled": bool(raw.get("enabled", True)),
        "status": raw.get("status", "configured"),
        "last_tested_at": raw.get("last_tested_at"),
        "last_test_message": raw.get("last_test_message", ""),
        "created_at": raw.get("created_at", ""),
        "updated_at": raw.get("updated_at", ""),
    }


def _row_to_crown_jewel(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    raw = dict(row)
    return {
        "id": raw["id"],
        "asset_key": raw["asset_key"],
        "name": raw["name"],
        "tier": raw.get("tier", "tier_0"),
        "attributes": _load_json_field(raw.get("attributes_json"), []),
        "owner": raw.get("owner", ""),
        "team": raw.get("team", ""),
        "domain": raw.get("domain", "app"),
        "require_draft_pr": bool(raw.get("require_draft_pr", True)),
        "sla_override_hours": _load_json_field(raw.get("sla_override_json"), {}),
        "notes": raw.get("notes", ""),
        "source": raw.get("source", "manual"),
        "created_at": raw.get("created_at", ""),
        "updated_at": raw.get("updated_at", ""),
    }


def _row_to_pr(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    raw = dict(row)
    raw_impact = raw.pop("impact_json", "{}")
    if isinstance(raw_impact, str):
        try:
            impact = json.loads(raw_impact)
        except json.JSONDecodeError:
            impact = {}
    else:
        impact = raw_impact or {}
    raw["draft"] = bool(raw.get("draft", False))
    raw["domain"] = str(raw.get("domain") or "unknown")
    raw["risk_level"] = str(raw.get("risk_level") or "low")
    raw["impact"] = impact if isinstance(impact, dict) else {}
    raw["patch_diff"] = str(raw.get("patch_diff") or "")
    raw_findings = raw.pop("findings_json", "[]")
    findings_list = _load_json_field(raw_findings, [])
    if not isinstance(findings_list, list):
        findings_list = []
    raw["findings"] = findings_list
    cves: list[str] = []
    for f in findings_list:
        if isinstance(f, dict):
            cid = str(f.get("cve_id") or f.get("rule_id") or "").strip()
            if cid and cid not in cves:
                cves.append(cid)
    raw["cve_ids"] = cves
    return raw


def _row_to_job(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"],
        "repo_url": row["repo_url"],
        "source": row["source"],
        "status": row["status"],
        "findings_count": row["findings_count"],
        "prs_opened": row["prs_opened"],
        "vex_suppressed": row["vex_suppressed"],
        "payload": json.loads(row["payload_json"]) if isinstance(row["payload_json"], str) else row["payload_json"],
        "result": json.loads(row["result_json"]) if isinstance(row["result_json"], str) else row["result_json"],
        "created_at": row["created_at"],
        "completed_at": row["completed_at"],
    }


def _load_json_field(val: Any, default: Any) -> Any:
    if isinstance(val, str):
        try:
            return json.loads(val)
        except json.JSONDecodeError:
            return default
    return val if val is not None else default


def _row_to_campaign(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    raw = dict(row)
    return {
        "id": raw["id"],
        "name": raw["name"],
        "description": raw.get("description", ""),
        "status": raw.get("status", "draft"),
        "pause_reason": raw.get("pause_reason", ""),
        "min_severity": raw.get("min_severity", "high"),
        "current_wave": int(raw.get("current_wave", 0)),
        "target_cves": _load_json_field(raw.get("target_cves_json"), []),
        "target_packages": _load_json_field(raw.get("target_packages_json"), []),
        "target_domains": _load_json_field(raw.get("target_domains_json"), []),
        "rollout": _load_json_field(raw.get("rollout_json"), {}),
        "created_at": raw.get("created_at", ""),
        "updated_at": raw.get("updated_at", ""),
    }


def _row_to_campaign_target(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    raw = dict(row)
    return {
        "campaign_id": raw["campaign_id"],
        "repo_url": raw["repo_url"],
        "wave": int(raw.get("wave", 0)),
        "tier": str(raw.get("tier") or ""),
        "owner": str(raw.get("owner") or ""),
        "status": str(raw.get("status") or "pending"),
        "job_id": raw.get("job_id"),
        "pr_url": raw.get("pr_url"),
        "prs_opened": int(raw.get("prs_opened") or 0),
        "findings_initial": int(raw.get("findings_initial") or 0),
        "findings_remediated": int(raw.get("findings_remediated") or 0),
        "updated_at": raw.get("updated_at", ""),
    }


def _row_to_waiver(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    raw = dict(row)
    rec = WaiverRecord.model_validate(raw)
    out = rec.model_dump()
    out["effective_status"] = rec.effective_status().value
    out["days_until_expiry"] = rec.days_until_expiry()
    return out


class PostgresJobStore:
    """Multi-replica PostgreSQL job store using atomic FOR UPDATE SKIP LOCKED claiming."""

    def __init__(
        self,
        database_url: str,
        connect_fn: Callable[[str], Any] | None = None,
    ) -> None:
        self.database_url = database_url
        self._connect_fn = connect_fn
        self._init_schema()

    def _connect(self) -> Any:
        if self._connect_fn is not None:
            return self._connect_fn(self.database_url)
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as exc:
            raise RuntimeError(
                "PostgreSQL backend requires `psycopg`. Install with `pip install openremedy[postgres]`."
            ) from exc
        return psycopg.connect(self.database_url, row_factory=dict_row)

    def _init_schema(self) -> None:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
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
                    """
                )
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS tracked_prs (
                        pr_url TEXT PRIMARY KEY,
                        repo_url TEXT NOT NULL,
                        fix_unit_id TEXT NOT NULL,
                        severity TEXT NOT NULL DEFAULT 'medium',
                        domain TEXT NOT NULL DEFAULT 'unknown',
                        risk_level TEXT NOT NULL DEFAULT 'low',
                        draft BOOLEAN NOT NULL DEFAULT FALSE,
                        impact_json TEXT NOT NULL DEFAULT '{}',
                        patch_diff TEXT NOT NULL DEFAULT '',
                        findings_json TEXT NOT NULL DEFAULT '[]',
                        outcome TEXT NOT NULL DEFAULT 'open',
                        opened_at TEXT NOT NULL,
                        closed_at TEXT
                    );
                    """
                )
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS campaigns (
                        id TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        description TEXT NOT NULL DEFAULT '',
                        status TEXT NOT NULL DEFAULT 'draft',
                        pause_reason TEXT NOT NULL DEFAULT '',
                        min_severity TEXT NOT NULL DEFAULT 'high',
                        current_wave INTEGER NOT NULL DEFAULT 0,
                        target_cves_json TEXT NOT NULL DEFAULT '[]',
                        target_packages_json TEXT NOT NULL DEFAULT '[]',
                        target_domains_json TEXT NOT NULL DEFAULT '[]',
                        rollout_json TEXT NOT NULL DEFAULT '{}',
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                    """
                )
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS campaign_targets (
                        campaign_id TEXT NOT NULL,
                        repo_url TEXT NOT NULL,
                        wave INTEGER NOT NULL DEFAULT 0,
                        tier TEXT NOT NULL DEFAULT '',
                        owner TEXT NOT NULL DEFAULT '',
                        status TEXT NOT NULL DEFAULT 'pending',
                        job_id TEXT,
                        pr_url TEXT,
                        prs_opened INTEGER NOT NULL DEFAULT 0,
                        findings_initial INTEGER NOT NULL DEFAULT 0,
                        findings_remediated INTEGER NOT NULL DEFAULT 0,
                        updated_at TEXT NOT NULL,
                        PRIMARY KEY (campaign_id, repo_url)
                    );
                    """
                )
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS waivers (
                        id TEXT PRIMARY KEY,
                        cve_or_rule_id TEXT NOT NULL,
                        repo_url TEXT NOT NULL DEFAULT '',
                        package_name TEXT NOT NULL DEFAULT '',
                        reason TEXT NOT NULL,
                        approved_by TEXT NOT NULL,
                        ticket_id TEXT NOT NULL DEFAULT '',
                        expires_at TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'active',
                        created_at TEXT NOT NULL
                    );
                    """
                )
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS audit_events (
                        id TEXT PRIMARY KEY,
                        actor TEXT NOT NULL,
                        role TEXT NOT NULL,
                        action TEXT NOT NULL,
                        resource_type TEXT NOT NULL,
                        resource_id TEXT NOT NULL DEFAULT '',
                        details_json TEXT NOT NULL DEFAULT '{}',
                        created_at TEXT NOT NULL
                    );
                    """
                )
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS crown_jewels (
                        id TEXT PRIMARY KEY,
                        asset_key TEXT NOT NULL UNIQUE,
                        name TEXT NOT NULL,
                        tier TEXT NOT NULL DEFAULT 'tier_0',
                        attributes_json TEXT NOT NULL DEFAULT '[]',
                        owner TEXT NOT NULL DEFAULT '',
                        team TEXT NOT NULL DEFAULT '',
                        domain TEXT NOT NULL DEFAULT 'app',
                        require_draft_pr INTEGER NOT NULL DEFAULT 1,
                        sla_override_json TEXT NOT NULL DEFAULT '{}',
                        notes TEXT NOT NULL DEFAULT '',
                        source TEXT NOT NULL DEFAULT 'manual',
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                    """
                )
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS connectors (
                        id TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        category TEXT NOT NULL,
                        provider TEXT NOT NULL,
                        endpoint_url TEXT NOT NULL DEFAULT '',
                        auth_env_var TEXT NOT NULL DEFAULT '',
                        config_json TEXT NOT NULL DEFAULT '{}',
                        enabled INTEGER NOT NULL DEFAULT 1,
                        status TEXT NOT NULL DEFAULT 'configured',
                        last_tested_at TEXT,
                        last_test_message TEXT NOT NULL DEFAULT '',
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                    """
                )
            conn.commit()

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
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO remediation_jobs
                        (id, repo_url, source, status, findings_count, payload_json, created_at)
                    VALUES (%s, %s, %s, 'queued', %s, %s, %s)
                    """,
                    (job_id, repo_url, source, findings_count, json.dumps(payload or {}), now),
                )
            conn.commit()
        return self.get_job(job_id) or {}

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM remediation_jobs WHERE id = %s", (job_id,))
            row = cur.fetchone()
        return _row_to_job(row) if row else None

    def list_jobs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM remediation_jobs ORDER BY created_at DESC LIMIT %s", (limit,))
            rows = cur.fetchall()
        return [_row_to_job(r) for r in rows]

    def claim_next_job(self) -> dict[str, Any] | None:
        """Atomically claim the oldest queued job across concurrent worker replicas."""
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    WITH next_job AS (
                        SELECT id FROM remediation_jobs
                        WHERE status = 'queued'
                        ORDER BY created_at ASC
                        FOR UPDATE SKIP LOCKED
                        LIMIT 1
                    )
                    UPDATE remediation_jobs
                    SET status = 'running'
                    FROM next_job
                    WHERE remediation_jobs.id = next_job.id
                    RETURNING remediation_jobs.*
                    """
                )
                row = cur.fetchone()
            conn.commit()
        return _row_to_job(row) if row else None

    def requeue_stale_running_jobs(self, stale_seconds: int = 600) -> int:
        now = datetime.now(UTC)
        requeued = 0
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id, created_at FROM remediation_jobs WHERE status = 'running'")
                for r in cur.fetchall():
                    age = (now - datetime.fromisoformat(r["created_at"])).total_seconds()
                    if age >= stale_seconds:
                        cur.execute("UPDATE remediation_jobs SET status = 'queued' WHERE id = %s", (r["id"],))
                        requeued += 1
            conn.commit()
        return requeued

    def cancel_job(self, job_id: str) -> bool:
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE remediation_jobs SET status = 'cancelled', completed_at = %s WHERE id = %s AND status = 'queued'",
                    (now, job_id),
                )
                updated = cur.rowcount > 0
            conn.commit()
            return updated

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
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE remediation_jobs
                    SET status = %s, prs_opened = %s, vex_suppressed = %s, result_json = %s, completed_at = %s
                    WHERE id = %s
                    """,
                    (status, prs_opened, vex_suppressed, json.dumps(result or {}), completed, job_id),
                )
            conn.commit()

    def record_open_pr(
        self,
        pr_url: str,
        repo_url: str,
        fix_unit_id: str,
        severity: str = "medium",
        opened_at: str | None = None,
        domain: str = "unknown",
        risk_level: str = "low",
        draft: bool = False,
        impact: dict[str, Any] | None = None,
        patch_diff: str = "",
        findings: list[dict[str, Any]] | None = None,
    ) -> None:
        ts = opened_at or datetime.now(UTC).isoformat()
        clipped_diff = (patch_diff or "")[:16000]
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO tracked_prs
                        (pr_url, repo_url, fix_unit_id, severity, domain, risk_level, draft, impact_json, patch_diff, findings_json, outcome, opened_at, closed_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'open', %s, NULL)
                    ON CONFLICT (pr_url) DO UPDATE SET
                        repo_url = EXCLUDED.repo_url,
                        fix_unit_id = EXCLUDED.fix_unit_id,
                        severity = EXCLUDED.severity,
                        domain = EXCLUDED.domain,
                        risk_level = EXCLUDED.risk_level,
                        draft = EXCLUDED.draft,
                        impact_json = EXCLUDED.impact_json,
                        patch_diff = EXCLUDED.patch_diff,
                        findings_json = EXCLUDED.findings_json,
                        outcome = 'open',
                        opened_at = EXCLUDED.opened_at,
                        closed_at = NULL
                    """,
                    (
                        pr_url,
                        repo_url,
                        fix_unit_id,
                        severity,
                        domain,
                        risk_level,
                        draft,
                        json.dumps(impact or {}),
                        clipped_diff,
                        json.dumps((findings or [])[:100]),
                        ts,
                    ),
                )
            conn.commit()

    def mark_pr_outcome(self, pr_url: str, outcome: str, closed_at: str | None = None) -> bool:
        ts = closed_at or datetime.now(UTC).isoformat()
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE tracked_prs SET outcome = %s, closed_at = %s WHERE pr_url = %s",
                    (outcome, ts, pr_url),
                )
                updated = cur.rowcount > 0
            conn.commit()
        return updated

    def count_open_prs(self, repo_url: str) -> int:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT COUNT(*) AS cnt FROM tracked_prs WHERE repo_url = %s AND outcome = 'open'",
                (repo_url,),
            )
            row = cur.fetchone()
        return int(row["cnt"]) if row else 0

    def list_prs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM tracked_prs ORDER BY opened_at DESC LIMIT %s", (limit,))
            return [_row_to_pr(r) for r in cur.fetchall()]

    def create_campaign(
        self,
        *,
        name: str,
        description: str = "",
        target_cves: list[str] | None = None,
        target_packages: list[str] | None = None,
        target_domains: list[str] | None = None,
        min_severity: str = "high",
        rollout: dict[str, Any] | None = None,
        targets: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        cid = f"CMP-{uuid.uuid4().hex[:10].upper()}"
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO campaigns (
                        id, name, description, status, pause_reason, min_severity, current_wave,
                        target_cves_json, target_packages_json, target_domains_json, rollout_json,
                        created_at, updated_at
                    ) VALUES (%s, %s, %s, 'draft', '', %s, 0, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        cid,
                        name,
                        description,
                        min_severity,
                        json.dumps(target_cves or []),
                        json.dumps(target_packages or []),
                        json.dumps(target_domains or []),
                        json.dumps(rollout or {}),
                        now,
                        now,
                    ),
                )
                for t in targets or []:
                    cur.execute(
                        """
                        INSERT INTO campaign_targets (
                            campaign_id, repo_url, wave, tier, owner, status,
                            findings_initial, findings_remediated, updated_at
                        ) VALUES (%s, %s, %s, %s, %s, 'pending', %s, 0, %s)
                        ON CONFLICT (campaign_id, repo_url) DO UPDATE SET
                            wave = EXCLUDED.wave,
                            tier = EXCLUDED.tier,
                            owner = EXCLUDED.owner,
                            findings_initial = EXCLUDED.findings_initial,
                            updated_at = EXCLUDED.updated_at
                        """,
                        (
                            cid,
                            str(t["repo_url"]),
                            int(t.get("wave", 0)),
                            str(t.get("tier", "")),
                            str(t.get("owner", "")),
                            int(t.get("findings_initial", 0)),
                            now,
                        ),
                    )
            conn.commit()
        return self.get_campaign(cid) or {}

    def get_campaign(self, campaign_id: str) -> dict[str, Any] | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM campaigns WHERE id = %s", (campaign_id,))
            row = cur.fetchone()
            if row is None:
                return None
            cur.execute(
                "SELECT * FROM campaign_targets WHERE campaign_id = %s ORDER BY wave ASC, repo_url ASC",
                (campaign_id,),
            )
            t_rows = cur.fetchall()
        camp = _row_to_campaign(row)
        targets = [_row_to_campaign_target(r) for r in t_rows]
        camp["targets"] = targets
        camp["progress"] = compute_campaign_progress(camp, targets)
        return camp

    def list_campaigns(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM campaigns ORDER BY created_at DESC LIMIT %s", (limit,))
            rows = cur.fetchall()
            out: list[dict[str, Any]] = []
            for row in rows:
                camp = _row_to_campaign(row)
                cur.execute(
                    "SELECT * FROM campaign_targets WHERE campaign_id = %s ORDER BY wave ASC, repo_url ASC",
                    (camp["id"],),
                )
                targets = [_row_to_campaign_target(r) for r in cur.fetchall()]
                camp["targets"] = targets
                camp["progress"] = compute_campaign_progress(camp, targets)
                out.append(camp)
        return out

    def update_campaign_status(
        self,
        campaign_id: str,
        status: str,
        pause_reason: str | None = None,
        current_wave: int | None = None,
    ) -> bool:
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            with conn.cursor() as cur:
                if pause_reason is not None and current_wave is not None:
                    cur.execute(
                        "UPDATE campaigns SET status = %s, pause_reason = %s, current_wave = %s, updated_at = %s WHERE id = %s",
                        (status, pause_reason, current_wave, now, campaign_id),
                    )
                elif pause_reason is not None:
                    cur.execute(
                        "UPDATE campaigns SET status = %s, pause_reason = %s, updated_at = %s WHERE id = %s",
                        (status, pause_reason, now, campaign_id),
                    )
                elif current_wave is not None:
                    cur.execute(
                        "UPDATE campaigns SET status = %s, current_wave = %s, updated_at = %s WHERE id = %s",
                        (status, current_wave, now, campaign_id),
                    )
                else:
                    cur.execute(
                        "UPDATE campaigns SET status = %s, updated_at = %s WHERE id = %s",
                        (status, now, campaign_id),
                    )
                updated = cur.rowcount > 0
            conn.commit()
            return updated

    def update_campaign_rollout(self, campaign_id: str, rollout: dict[str, Any]) -> bool:
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE campaigns SET rollout_json = %s, updated_at = %s WHERE id = %s",
                    (json.dumps(rollout), now, campaign_id),
                )
                updated = cur.rowcount > 0
            conn.commit()
            return updated

    def delete_campaign(self, campaign_id: str) -> bool:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM campaign_targets WHERE campaign_id = %s", (campaign_id,))
                cur.execute("DELETE FROM campaigns WHERE id = %s", (campaign_id,))
                deleted = cur.rowcount > 0
            conn.commit()
            return deleted

    def update_campaign_target(
        self,
        campaign_id: str,
        repo_url: str,
        *,
        status: str | None = None,
        job_id: str | None = None,
        pr_url: str | None = None,
        prs_opened: int | None = None,
        findings_remediated: int | None = None,
    ) -> bool:
        sets: list[str] = ["updated_at = %s"]
        vals: list[Any] = [datetime.now(UTC).isoformat()]
        if status is not None:
            sets.append("status = %s")
            vals.append(status)
        if job_id is not None:
            sets.append("job_id = %s")
            vals.append(job_id)
        if pr_url is not None:
            sets.append("pr_url = %s")
            vals.append(pr_url)
        if prs_opened is not None:
            sets.append("prs_opened = %s")
            vals.append(prs_opened)
        if findings_remediated is not None:
            sets.append("findings_remediated = %s")
            vals.append(findings_remediated)
        vals.extend([campaign_id, repo_url])
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"UPDATE campaign_targets SET {', '.join(sets)} WHERE campaign_id = %s AND repo_url = %s",
                    tuple(vals),
                )
                updated = cur.rowcount > 0
            conn.commit()
            return updated

    def create_waiver(self, waiver: WaiverRecord) -> dict[str, Any]:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO waivers (
                        id, cve_or_rule_id, repo_url, package_name, reason,
                        approved_by, ticket_id, expires_at, status, created_at
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (id) DO UPDATE SET
                        reason = EXCLUDED.reason,
                        expires_at = EXCLUDED.expires_at,
                        status = EXCLUDED.status
                    """,
                    (
                        waiver.id,
                        waiver.cve_or_rule_id,
                        waiver.repo_url,
                        waiver.package_name,
                        waiver.reason,
                        waiver.approved_by,
                        waiver.ticket_id,
                        waiver.expires_at,
                        waiver.status,
                        waiver.created_at,
                    ),
                )
            conn.commit()
        return self.get_waiver(waiver.id) or waiver.model_dump()

    def get_waiver(self, waiver_id: str) -> dict[str, Any] | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM waivers WHERE id = %s", (waiver_id,))
            row = cur.fetchone()
        return _row_to_waiver(row) if row else None

    def list_waivers(self, limit: int = 200) -> list[dict[str, Any]]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM waivers ORDER BY expires_at ASC LIMIT %s", (limit,))
            return [_row_to_waiver(r) for r in cur.fetchall()]

    def revoke_waiver(self, waiver_id: str) -> bool:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("UPDATE waivers SET status = 'revoked' WHERE id = %s", (waiver_id,))
                ok = cur.rowcount > 0
            conn.commit()
            return ok

    def record_audit_event(
        self,
        *,
        actor: str,
        role: str,
        action: str,
        resource_type: str,
        resource_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ev_id = f"AUD-{uuid.uuid4().hex[:12].upper()}"
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO audit_events (id, actor, role, action, resource_type, resource_id, details_json, created_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (ev_id, actor, role, action, resource_type, resource_id, json.dumps(details or {}), now),
                )
            conn.commit()
        return {
            "id": ev_id,
            "actor": actor,
            "role": role,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "details": details or {},
            "created_at": now,
        }

    def list_audit_events(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM audit_events ORDER BY created_at DESC LIMIT %s", (limit,))
            rows = cur.fetchall()
        return [
            {
                "id": r["id"],
                "actor": r["actor"],
                "role": r["role"],
                "action": r["action"],
                "resource_type": r["resource_type"],
                "resource_id": r["resource_id"],
                "details": _load_json_field(r["details_json"], {}),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def upsert_crown_jewel(self, asset: dict[str, Any]) -> dict[str, Any]:
        now = datetime.now(UTC).isoformat()
        asset_id = str(asset.get("id") or f"CJ-{uuid.uuid4().hex[:8].upper()}")
        asset_key = str(asset["asset_key"]).strip()
        name = str(asset.get("name") or asset_key)
        tier = str(asset.get("tier") or "tier_0")
        attributes = list(asset.get("attributes") or [])
        owner = str(asset.get("owner") or "")
        team = str(asset.get("team") or "")
        domain = str(asset.get("domain") or "app")
        require_draft_pr = 1 if asset.get("require_draft_pr", True) else 0
        sla_override = dict(asset.get("sla_override_hours") or {})
        notes = str(asset.get("notes") or "")
        source = str(asset.get("source") or "manual")
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id, created_at FROM crown_jewels WHERE asset_key = %s", (asset_key,))
                existing = cur.fetchone()
                created_at = existing["created_at"] if existing else now
                if existing:
                    asset_id = existing["id"]
                cur.execute(
                    """
                    INSERT INTO crown_jewels
                    (id, asset_key, name, tier, attributes_json, owner, team, domain, require_draft_pr, sla_override_json, notes, source, created_at, updated_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT(asset_key) DO UPDATE SET
                        name = EXCLUDED.name,
                        tier = EXCLUDED.tier,
                        attributes_json = EXCLUDED.attributes_json,
                        owner = EXCLUDED.owner,
                        team = EXCLUDED.team,
                        domain = EXCLUDED.domain,
                        require_draft_pr = EXCLUDED.require_draft_pr,
                        sla_override_json = EXCLUDED.sla_override_json,
                        notes = EXCLUDED.notes,
                        source = EXCLUDED.source,
                        updated_at = EXCLUDED.updated_at
                    """,
                    (
                        asset_id,
                        asset_key,
                        name,
                        tier,
                        json.dumps(attributes),
                        owner,
                        team,
                        domain,
                        require_draft_pr,
                        json.dumps(sla_override),
                        notes,
                        source,
                        created_at,
                        now,
                    ),
                )
                cur.execute("SELECT * FROM crown_jewels WHERE asset_key = %s", (asset_key,))
                row = cur.fetchone()
            conn.commit()
        return _row_to_crown_jewel(row)

    def list_crown_jewels(self, tier: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        with self._connect() as conn, conn.cursor() as cur:
            if tier:
                cur.execute("SELECT * FROM crown_jewels WHERE tier = %s ORDER BY name ASC LIMIT %s", (tier, limit))
            else:
                cur.execute("SELECT * FROM crown_jewels ORDER BY tier ASC, name ASC LIMIT %s", (limit,))
            rows = cur.fetchall()
        return [_row_to_crown_jewel(r) for r in rows]

    def delete_crown_jewel(self, asset_id_or_key: str) -> bool:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "DELETE FROM crown_jewels WHERE id = %s OR asset_key = %s",
                    (asset_id_or_key, asset_id_or_key),
                )
                ok = cur.rowcount > 0
            conn.commit()
            return ok

    def upsert_connector(self, data: dict[str, Any]) -> dict[str, Any]:
        now = datetime.now(UTC).isoformat()
        cid = str(data.get("id") or f"CON-{uuid.uuid4().hex[:8].upper()}")
        name = str(data["name"]).strip()
        category = str(data.get("category") or "scanner").strip().lower()
        provider = str(data.get("provider") or "custom").strip().lower()
        endpoint_url = str(data.get("endpoint_url") or "").strip()
        auth_env_var = str(data.get("auth_env_var") or "").strip()
        config_obj = dict(data.get("config") or {})
        enabled = 1 if data.get("enabled", True) else 0
        status = str(data.get("status") or ("configured" if enabled else "disabled"))
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT created_at, last_tested_at, last_test_message FROM connectors WHERE id = %s", (cid,))
                existing = cur.fetchone()
                created_at = existing["created_at"] if existing else now
                last_tested_at = existing["last_tested_at"] if existing else None
                last_test_msg = existing["last_test_message"] if existing else ""
                cur.execute(
                    """
                    INSERT INTO connectors
                    (id, name, category, provider, endpoint_url, auth_env_var, config_json, enabled, status, last_tested_at, last_test_message, created_at, updated_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT(id) DO UPDATE SET
                        name = EXCLUDED.name,
                        category = EXCLUDED.category,
                        provider = EXCLUDED.provider,
                        endpoint_url = EXCLUDED.endpoint_url,
                        auth_env_var = EXCLUDED.auth_env_var,
                        config_json = EXCLUDED.config_json,
                        enabled = EXCLUDED.enabled,
                        status = EXCLUDED.status,
                        updated_at = EXCLUDED.updated_at
                    """,
                    (cid, name, category, provider, endpoint_url, auth_env_var, json.dumps(config_obj), enabled, status, last_tested_at, last_test_msg, created_at, now),
                )
                cur.execute("SELECT * FROM connectors WHERE id = %s", (cid,))
                row = cur.fetchone()
            conn.commit()
        return _row_to_connector(row)

    def list_connectors(self, category: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        with self._connect() as conn, conn.cursor() as cur:
            if category:
                cur.execute("SELECT * FROM connectors WHERE category = %s ORDER BY category ASC, name ASC LIMIT %s", (category, limit))
            else:
                cur.execute("SELECT * FROM connectors ORDER BY category ASC, name ASC LIMIT %s", (limit,))
            rows = cur.fetchall()
        return [_row_to_connector(r) for r in rows]

    def get_connector(self, connector_id: str) -> dict[str, Any] | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM connectors WHERE id = %s", (connector_id,))
            row = cur.fetchone()
        return _row_to_connector(row) if row else None

    def update_connector_test(self, connector_id: str, *, status: str, message: str) -> dict[str, Any] | None:
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE connectors SET status = %s, last_tested_at = %s, last_test_message = %s, updated_at = %s WHERE id = %s",
                    (status, now, message, now, connector_id),
                )
                cur.execute("SELECT * FROM connectors WHERE id = %s", (connector_id,))
                row = cur.fetchone()
            conn.commit()
        return _row_to_connector(row) if row else None

    def delete_connector(self, connector_id: str) -> bool:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM connectors WHERE id = %s", (connector_id,))
                ok = cur.rowcount > 0
            conn.commit()
            return ok

    def compute_metrics(self) -> dict[str, Any]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT status, COUNT(*) AS cnt, SUM(vex_suppressed) AS vex FROM remediation_jobs GROUP BY status"
            )
            job_rows = cur.fetchall()
            cur.execute("SELECT * FROM tracked_prs")
            pr_rows = cur.fetchall()
        campaigns = self.list_campaigns(limit=200)
        waivers = [WaiverRecord.model_validate(w) for w in self.list_waivers(limit=500)]
        prs = [_row_to_pr(r) for r in pr_rows]
        return _aggregate_metrics(job_rows, pr_rows, campaigns, prs, waivers)

    def render_prometheus_metrics(self) -> str:
        return _format_prometheus(self.compute_metrics())


def _aggregate_metrics(
    job_rows: list[Any],
    pr_rows: list[Any],
    campaigns: list[dict[str, Any]] | None = None,
    prs_hydrated: list[dict[str, Any]] | None = None,
    waivers: list[WaiverRecord] | None = None,
) -> dict[str, Any]:
    jobs_by_status = {r["status"]: int(r["cnt"]) for r in job_rows}
    vex_total = sum(int(r["vex"] or 0) for r in job_rows)

    open_prs = merged_prs = rejected_prs = draft_prs = high_risk_prs = 0
    mttr_samples: list[float] = []
    for pr in pr_rows:
        pr_d = dict(pr)
        out = pr_d["outcome"]
        if bool(pr_d.get("draft", False)):
            draft_prs += 1
        if str(pr_d.get("risk_level", "low")).lower() in {"high", "critical"}:
            high_risk_prs += 1
        if out == "open":
            open_prs += 1
        elif out in {"merged", "merged_as_is", "merged_with_edits"}:
            merged_prs += 1
            if pr_d["opened_at"] and pr_d["closed_at"]:
                t0 = datetime.fromisoformat(pr_d["opened_at"])
                t1 = datetime.fromisoformat(pr_d["closed_at"])
                mttr_samples.append(max(0.0, (t1 - t0).total_seconds()))
        elif out in {"closed_rejected", "rejected"}:
            rejected_prs += 1

    decided = merged_prs + rejected_prs
    camp_list = campaigns or []
    active_camps = sum(1 for c in camp_list if str(c.get("status", "")).lower() == "active")
    burndown_vals = [float((c.get("progress") or {}).get("burndown_pct", 0.0)) for c in camp_list]
    avg_burndown = round(sum(burndown_vals) / len(burndown_vals), 1) if burndown_vals else 0.0
    sla = summarize_sla_posture(prs_hydrated or [], SlaPolicy(), waivers or [])
    return {
        "jobs_total": sum(jobs_by_status.values()),
        "jobs_by_status": jobs_by_status,
        "open_prs": open_prs,
        "draft_prs": draft_prs,
        "high_risk_prs": high_risk_prs,
        "merged_prs": merged_prs,
        "rejected_prs": rejected_prs,
        "pr_merge_rate": round(merged_prs / decided, 4) if decided > 0 else 0.0,
        "mttr_seconds_avg": round(sum(mttr_samples) / len(mttr_samples), 2) if mttr_samples else 0.0,
        "vex_suppressed_total": vex_total,
        "campaigns_total": len(camp_list),
        "campaigns_active": active_camps,
        "campaign_burndown_avg_pct": avg_burndown,
        "sla_compliance_pct": sla["sla_compliance_pct"],
        "sla_breached": sla["breached"],
        "sla_at_risk": sla["at_risk"],
        "waivers_active": sla["waivers_active"],
        "waivers_expiring_soon": sla["waivers_expiring_soon"],
    }


def _format_prometheus(m: dict[str, Any]) -> str:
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
        "# HELP openremedy_campaigns_active Currently active fleet remediation campaigns",
        "# TYPE openremedy_campaigns_active gauge",
        f"openremedy_campaigns_active {m.get('campaigns_active', 0)}",
        "# HELP openremedy_campaign_burndown_avg_pct Average org-wide remediation burn-down percent across campaigns",
        "# TYPE openremedy_campaign_burndown_avg_pct gauge",
        f"openremedy_campaign_burndown_avg_pct {m.get('campaign_burndown_avg_pct', 0.0)}",
        "# HELP openremedy_sla_breached_total Tracked remediation PRs currently breaching SLA",
        "# TYPE openremedy_sla_breached_total gauge",
        f"openremedy_sla_breached_total {m.get('sla_breached', 0)}",
        "# HELP openremedy_waivers_active Currently active time-bound vulnerability waivers",
        "# TYPE openremedy_waivers_active gauge",
        f"openremedy_waivers_active {m.get('waivers_active', 0)}",
        "# HELP openremedy_waivers_expiring_soon Active waivers expiring within warning window",
        "# TYPE openremedy_waivers_expiring_soon gauge",
        f"openremedy_waivers_expiring_soon {m.get('waivers_expiring_soon', 0)}",
    ])
    return "\n".join(lines) + "\n"


def create_job_store(
    db_path: Path | None = None,
    database_url: str | None = None,
) -> JobStore | PostgresJobStore:
    """Create either a PostgreSQL store (when database_url is postgres://) or SQLite JobStore."""
    url = database_url or os.getenv("OPENREMEDY_DATABASE_URL")
    if url and url.lower().startswith(("postgres://", "postgresql://")):
        return PostgresJobStore(url)
    return JobStore(db_path or Path(os.getenv("OPENREMEDY_DB_PATH", "openremedy.db")))
