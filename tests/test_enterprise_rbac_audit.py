"""Tests for Pillar #3: Enterprise OIDC reverse-proxy RBAC and immutable audit log."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx

from openremedy.server.app import create_app


def test_oidc_proxy_rbac_enforces_viewer_operator_admin_and_records_audit_trail(tmp_path: Path) -> None:
    app = create_app(
        db_path=tmp_path / "rbac.db",
        trust_proxy_headers=True,
        admin_groups={"prodsec-admins"},
        operator_groups={"sec-engineers"},
    )
    future = (datetime.now(UTC) + timedelta(days=15)).isoformat()

    viewer_hdr = {"X-Forwarded-Email": "alice@example.com", "X-Forwarded-Groups": "developers"}
    operator_hdr = {"X-Forwarded-Email": "bob@example.com", "X-Forwarded-Groups": "sec-engineers"}
    admin_hdr = {"X-Forwarded-Email": "carol@example.com", "X-Forwarded-Groups": "prodsec-admins"}

    waiver_body = {
        "cve_or_rule_id": "CVE-2024-5555",
        "reason": "Temporary WAF mitigation",
        "approved_by": "bob@example.com",
        "expires_at": future,
    }

    async def _run() -> None:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            # 1. Anonymous rejected with 401
            assert (await client.post("/api/v1/waivers", json=waiver_body)).status_code == 401

            # 2. Viewer cannot create waiver (403 Forbidden), but CAN read audit log (200)
            assert (await client.post("/api/v1/waivers", json=waiver_body, headers=viewer_hdr)).status_code == 403
            assert (await client.get("/api/v1/audit", headers=viewer_hdr)).status_code == 200

            # 3. Operator CAN create waiver (201), CANNOT revoke waiver (admin-only -> 403)
            cr = await client.post("/api/v1/waivers", json=waiver_body, headers=operator_hdr)
            assert cr.status_code == 201
            wid = cr.json()["id"]
            assert (await client.post(f"/api/v1/waivers/{wid}/revoke", headers=operator_hdr)).status_code == 403

            # 4. Admin CAN revoke waiver (200)
            rev = await client.post(f"/api/v1/waivers/{wid}/revoke", headers=admin_hdr)
            assert rev.status_code == 200

            # 5. Immutable audit log recorded BOTH operator & admin actions with exact actor identities
            audit = (await client.get("/api/v1/audit", headers=admin_hdr)).json()
            assert len(audit) == 2
            actions = {(a["actor"], a["role"], a["action"]) for a in audit}
            assert ("bob@example.com", "operator", "waiver.created") in actions
            assert ("carol@example.com", "admin", "waiver.revoked") in actions

    asyncio.run(_run())
