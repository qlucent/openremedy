"""Tests for v2.3.0: Enterprise Connectors API (CRUD + Test + Audit), JSON Metrics, and Redesigned UI."""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx

from openremedy.server.app import create_app


def test_connectors_crud_test_and_enterprise_ui_v23(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("SPLUNK_TEST_TOKEN", "hec-token-xyz")
    db_path = tmp_path / "ui23.db"
    app = create_app(db_path=db_path)

    async def _run() -> None:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            # 1. Create two connectors (one with env var present, one missing)
            c1 = await client.post(
                "/api/v1/connectors",
                json={
                    "name": "Splunk Prod HEC",
                    "category": "siem_sink",
                    "provider": "splunk_hec",
                    "endpoint_url": "https://splunk.internal:8088/services/collector/event",
                    "auth_env_var": "SPLUNK_TEST_TOKEN",
                },
            )
            assert c1.status_code == 201, c1.text
            cid1 = c1.json()["id"]
            assert c1.json()["auth_env_present"] is True

            c2 = await client.post(
                "/api/v1/connectors",
                json={
                    "name": "Wiz Cloud",
                    "category": "scanner",
                    "provider": "wiz",
                    "endpoint_url": "https://api.us1.app.wiz.io/graphql",
                    "auth_env_var": "UNSET_WIZ_SECRET_XYZ",
                },
            )
            assert c2.status_code == 201
            cid2 = c2.json()["id"]
            assert c2.json()["auth_env_present"] is False

            # 2. Test both connectors
            t1 = await client.post(f"/api/v1/connectors/{cid1}/test")
            assert t1.status_code == 200
            assert t1.json()["status"] == "connected"

            t2 = await client.post(f"/api/v1/connectors/{cid2}/test")
            assert t2.status_code == 200
            assert t2.json()["status"] == "needs_attention"

            # 3. List & Delete
            listed = await client.get("/api/v1/connectors")
            assert listed.status_code == 200
            assert len(listed.json()) == 2

            deleted = await client.delete(f"/api/v1/connectors/{cid2}")
            assert deleted.status_code == 200
            assert deleted.json()["deleted"] is True

            # 4. JSON Metrics endpoint
            mj = await client.get("/api/v1/metrics")
            assert mj.status_code == 200
            assert "open_prs" in mj.json()

            # 5. Enterprise UI v2.3 renders all new split sections cleanly
            ui_html = (await client.get("/ui")).text
            for expected in (
                "C-Level Exec View",
                "War Room",
                "Crown Jewels",
                "Platform Overview",
                "Dependency Graph",
                "Light Isometric",
                "Dark Factory",
                "Draft PR Diff",
                "Connectors",
                "Metrics &amp; Prometheus",
                "Documentation",
                "OpenAPI /docs",
                "Proposed Patch Diff",
            ):
                assert expected in ui_html, f"Missing '{expected}' in /ui HTML"

    asyncio.run(_run())
