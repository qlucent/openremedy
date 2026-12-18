"""Enterprise Reverse-Proxy OIDC / Bearer RBAC authorization and actor identity extraction."""

from __future__ import annotations

import hmac
import os
from enum import StrEnum

from fastapi import HTTPException, Request
from pydantic import BaseModel, Field


class Role(StrEnum):
    VIEWER = "viewer"
    OPERATOR = "operator"
    ADMIN = "admin"

    @property
    def rank(self) -> int:
        return {Role.VIEWER: 1, Role.OPERATOR: 2, Role.ADMIN: 3}[self]


class ActorIdentity(BaseModel):
    """Authenticated principal extracted from Bearer token or OIDC reverse-proxy headers."""

    subject: str = "anonymous"
    role: Role = Role.ADMIN
    groups: list[str] = Field(default_factory=list)
    auth_method: str = "open"  # open | bearer_token | oidc_proxy


def _parse_csv_env(name: str, default: tuple[str, ...]) -> set[str]:
    raw = os.getenv(name, "")
    if not raw.strip():
        return {g.lower() for g in default}
    return {g.strip().lower() for g in raw.split(",") if g.strip()}


class EnterpriseAuthGuard:
    """Enforces Bearer token and/or OIDC reverse-proxy RBAC (`X-Forwarded-User`, `X-Forwarded-Groups`)."""

    def __init__(
        self,
        *,
        api_token: str | None = None,
        trust_proxy_headers: bool | None = None,
        require_auth: bool | None = None,
        admin_groups: set[str] | None = None,
        operator_groups: set[str] | None = None,
    ) -> None:
        self.api_token = api_token if api_token is not None else os.getenv("OPENREMEDY_API_TOKEN")
        self.trust_proxy_headers = (
            trust_proxy_headers
            if trust_proxy_headers is not None
            else os.getenv("OPENREMEDY_TRUST_PROXY_HEADERS", "false").lower() in {"1", "true", "yes"}
        )
        self.require_auth = (
            require_auth
            if require_auth is not None
            else os.getenv("OPENREMEDY_REQUIRE_AUTH", "false").lower() in {"1", "true", "yes"}
        )
        self.admin_groups = (
            {g.lower() for g in admin_groups}
            if admin_groups is not None
            else _parse_csv_env("OPENREMEDY_ADMIN_GROUPS", ("openremedy-admins", "prodsec-admins"))
        )
        self.operator_groups = (
            {g.lower() for g in operator_groups}
            if operator_groups is not None
            else _parse_csv_env("OPENREMEDY_OPERATOR_GROUPS", ("openremedy-operators", "security-engineers"))
        )

    def authenticate(self, request: Request, min_role: Role = Role.OPERATOR) -> ActorIdentity:
        """Resolve caller identity and verify `role >= min_role`."""
        auth_hdr = request.headers.get("Authorization", "")
        supplied_token = auth_hdr.removeprefix("Bearer ").strip() if auth_hdr else ""

        # 1. Static Bearer API token (full admin automation principal)
        if self.api_token and supplied_token:
            if hmac.compare_digest(self.api_token, supplied_token):
                return ActorIdentity(subject="api-token", role=Role.ADMIN, auth_method="bearer_token")
            raise HTTPException(status_code=401, detail="Invalid Bearer API token")

        # 2. Reverse-Proxy OIDC headers (Okta / Entra ID / oauth2-proxy / Envoy / Kong / AWS ALB)
        if self.trust_proxy_headers:
            user = (
                request.headers.get("X-Forwarded-Email")
                or request.headers.get("X-Forwarded-User")
                or request.headers.get("X-Auth-Request-Email")
                or request.headers.get("X-Auth-Request-User")
                or ""
            ).strip()
            raw_groups = (
                request.headers.get("X-Forwarded-Groups")
                or request.headers.get("X-Auth-Request-Groups")
                or ""
            )
            groups = [g.strip() for g in raw_groups.split(",") if g.strip()]
            groups_low = {g.lower() for g in groups}

            if user:
                if groups_low & self.admin_groups:
                    role = Role.ADMIN
                elif groups_low & self.operator_groups:
                    role = Role.OPERATOR
                else:
                    role = Role.VIEWER

                if role.rank < min_role.rank:
                    raise HTTPException(
                        status_code=403,
                        detail=f"Insufficient role '{role.value}' for this action (requires '{min_role.value}').",
                    )
                return ActorIdentity(subject=user, role=role, groups=groups, auth_method="oidc_proxy")

        # 3. If auth is enforced (token configured, proxy trust enforced, or explicit require_auth), reject anonymous
        if self.api_token or self.trust_proxy_headers or self.require_auth:
            raise HTTPException(status_code=401, detail="Authentication required (Bearer token or SSO proxy headers)")

        # 4. Local/dev open mode (zero setup friction when no auth configured)
        return ActorIdentity(subject="local-operator", role=Role.ADMIN, auth_method="open")
