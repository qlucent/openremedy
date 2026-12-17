"""Enterprise authentication: pluggable SecretProviders (Env, Vault/K8s CSI files) & GitHub App short-lived tokens."""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Protocol, runtime_checkable

import httpx


@runtime_checkable
class SecretProvider(Protocol):
    def get_secret(self, name: str) -> str | None: ...


class EnvSecretProvider:
    """Reads secrets from environment variables."""

    def get_secret(self, name: str) -> str | None:
        val = os.getenv(name)
        return val.strip() if val else None


class FileSecretProvider:
    """Reads secrets from a mounted directory (Kubernetes CSI / HashiCorp Vault Agent)."""

    def __init__(self, secrets_dir: Path) -> None:
        self.secrets_dir = secrets_dir.resolve()

    def get_secret(self, name: str) -> str | None:
        if "/" in name or "\\" in name or ".." in name:
            raise ValueError(f"Invalid secret name: {name}")
        target = (self.secrets_dir / name).resolve()
        if not target.is_relative_to(self.secrets_dir):
            raise ValueError(f"Secret path escapes secrets directory: {name}")
        if not target.exists() or not target.is_file():
            return None
        return target.read_text(encoding="utf-8").strip() or None


class ChainedSecretProvider:
    """Queries multiple SecretProviders in priority order (e.g., Vault CSI file -> env)."""

    def __init__(self, providers: list[SecretProvider]) -> None:
        self.providers = providers

    def get_secret(self, name: str) -> str | None:
        for provider in self.providers:
            val = provider.get_secret(name)
            if val:
                return val
        return None


JwtSigner = Callable[[str, str], str]


class GitHubAppTokenProvider:
    """Exchanges a GitHub App JWT for cached short-lived installation access tokens."""

    def __init__(
        self,
        app_id: str,
        installation_id: str,
        private_key_pem: str,
        api_base_url: str = "https://api.github.com",
        jwt_signer: JwtSigner | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.app_id = app_id
        self.installation_id = installation_id
        self.private_key_pem = private_key_pem
        self.api_base_url = api_base_url.rstrip("/")
        self._jwt_signer = jwt_signer or _default_rs256_jwt
        self._transport = transport
        self._cached_token: str | None = None
        self._expires_at_epoch: float = 0.0

    def get_token(self) -> str:
        now = time.time()
        if self._cached_token and now < (self._expires_at_epoch - 60.0):
            return self._cached_token

        app_jwt = self._jwt_signer(self.app_id, self.private_key_pem)
        headers = {
            "Authorization": f"Bearer {app_jwt}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        with httpx.Client(timeout=30.0, transport=self._transport) as client:
            resp = client.post(
                f"{self.api_base_url}/app/installations/{self.installation_id}/access_tokens",
                headers=headers,
            )
            resp.raise_for_status()
            data = resp.json()

        token = str(data["token"])
        expires_raw = data.get("expires_at")
        if isinstance(expires_raw, str):
            self._expires_at_epoch = datetime.fromisoformat(expires_raw.replace("Z", "+00:00")).timestamp()
        else:
            self._expires_at_epoch = now + 3000.0
        self._cached_token = token
        return token


def _default_rs256_jwt(app_id: str, private_key_pem: str) -> str:
    try:
        import jwt  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "PyJWT[crypto] is required for GitHub App RS256 JWT signing (`pip install 'PyJWT[crypto]'`)."
        ) from exc
    now = int(time.time())
    payload = {"iat": now - 60, "exp": now + 540, "iss": app_id}
    return str(jwt.encode(payload, private_key_pem, algorithm="RS256"))
