"""Tests for FastAPI /ui dashboard (including XSS escaping), /api/v1/prs, and PostgresJobStore."""

import asyncio
from pathlib import Path
from typing import Any

import httpx

from openremedy.server.app import create_app
from openremedy.server.store import JobStore, PostgresJobStore, create_job_store


def test_dashboard_ui_renders_and_escapes_xss(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "ui.db")
    store = app.state.store
    xss_repo = "acme/<script>alert(1)</script>"
    store.enqueue_job(repo_url=xss_repo, source="webhook", findings_count=4)
    store.record_open_pr(
        pr_url="https://github.com/acme/app/pull/10",
        repo_url=xss_repo,
        fix_unit_id="FU-XSS",
        severity="critical",
        domain="package",
        risk_level="critical",
        draft=True,
        impact={
            "risk_level": "critical",
            "change_type": "Major bump </script><script>alert(2)</script>",
            "peer_conflicts": ["requests==2.28.0 constrains urllib3<2.0"],
        },
    )

    async def _run() -> tuple[httpx.Response, httpx.Response]:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            ui_resp = await client.get("/ui")
            prs_resp = await client.get("/api/v1/prs")
            return ui_resp, prs_resp

    ui_resp, prs_resp = asyncio.run(_run())
    assert ui_resp.status_code == 200
    assert "OpenRemedy" in ui_resp.text
    assert "Inspect Impact" in ui_resp.text
    assert "DRAFT" in ui_resp.text
    assert "<script>alert(1)</script>" not in ui_resp.text
    assert "</script><script>alert(2)</script>" not in ui_resp.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in ui_resp.text

    assert prs_resp.status_code == 200
    prs = prs_resp.json()
    assert len(prs) == 1
    assert prs[0]["fix_unit_id"] == "FU-XSS"
    assert prs[0]["risk_level"] == "critical"
    assert prs[0]["draft"] is True
    assert prs[0]["impact"]["peer_conflicts"] == ["requests==2.28.0 constrains urllib3<2.0"]


def test_control_plane_pr_ingest_api_auth_and_diff_viewer(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "auth.db", api_token="secret-tok-123")

    async def _run() -> tuple[httpx.Response, httpx.Response, httpx.Response]:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            unauth = await client.post(
                "/api/v1/prs",
                json={
                    "pr_url": "https://github.com/acme/demo/pull/7",
                    "repo_url": "https://github.com/acme/demo",
                    "fix_unit_id": "FIX-DIFF",
                },
            )
            ok = await client.post(
                "/api/v1/prs",
                headers={"Authorization": "Bearer secret-tok-123"},
                json={
                    "pr_url": "https://github.com/acme/demo/pull/7",
                    "repo_url": "https://github.com/acme/demo",
                    "fix_unit_id": "FIX-DIFF",
                    "domain": "package",
                    "risk_level": "critical",
                    "draft": True,
                    "patch_diff": "--- a/requirements.txt\n+++ b/requirements.txt\n-urllib3==1.26.5\n+urllib3==2.8.0\n",
                },
            )
            ui = await client.get("/ui")
            return unauth, ok, ui

    unauth, ok, ui = asyncio.run(_run())
    assert unauth.status_code == 401
    assert ok.status_code == 201
    assert "Proposed Patch Diff" in ui.text
    assert "urllib3==2.8.0" in ui.text
    # Ensure static vanity benchmark percentages are gone from live coverage cards
    assert "94.4%" not in ui.text


def test_postgres_job_store_uses_skip_locked_and_factory_routes_backends(tmp_path: Path) -> None:
    executed_sql: list[str] = []

    class _FakeCursor:
        def __init__(self) -> None:
            self.rowcount = 1
            self._last_sql = ""

        def __enter__(self) -> "_FakeCursor":
            return self

        def __exit__(self, *args: Any) -> None:
            pass

        def execute(self, sql: str, params: Any = None) -> None:
            self._last_sql = sql
            executed_sql.append(sql)

        def fetchone(self) -> dict[str, Any] | None:
            if "RETURNING" in self._last_sql or "WHERE id = %s" in self._last_sql:
                return {
                    "id": "JOB-PG1",
                    "repo_url": "acme/svc",
                    "source": "api",
                    "status": "running",
                    "findings_count": 2,
                    "prs_opened": 0,
                    "vex_suppressed": 0,
                    "payload_json": "{}",
                    "result_json": "{}",
                    "created_at": "2026-12-18T00:00:00+00:00",
                    "completed_at": None,
                }
            return {"cnt": 0}

        def fetchall(self) -> list[dict[str, Any]]:
            return []

    class _FakeConn:
        def __enter__(self) -> "_FakeConn":
            return self

        def __exit__(self, *args: Any) -> None:
            pass

        def cursor(self) -> _FakeCursor:
            return _FakeCursor()

        def commit(self) -> None:
            pass

    pg = PostgresJobStore("postgresql://user:pass@localhost:5432/openremedy", connect_fn=lambda _u: _FakeConn())
    claimed = pg.claim_next_job()
    assert claimed is not None
    assert claimed["id"] == "JOB-PG1"
    assert any("FOR UPDATE SKIP LOCKED" in sql for sql in executed_sql)

    sqlite_store = create_job_store(db_path=tmp_path / "local.db")
    assert isinstance(sqlite_store, JobStore)
