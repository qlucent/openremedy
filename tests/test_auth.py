"""Tests for Vault/K8s CSI FileSecretProvider and GitHub App short-lived token auth."""

from pathlib import Path

import httpx
import pytest

from openremedy.core.auth import ChainedSecretProvider, EnvSecretProvider, FileSecretProvider, GitHubAppTokenProvider
from openremedy.plugins.scm.github import GitHubSCM


def test_file_secret_provider_reads_mounted_secrets_and_blocks_traversal(tmp_path: Path) -> None:
    (tmp_path / "GITHUB_TOKEN").write_text("  ghs_mounted_secret_123  \n", encoding="utf-8")
    provider = FileSecretProvider(tmp_path)

    assert provider.get_secret("GITHUB_TOKEN") == "ghs_mounted_secret_123"
    assert provider.get_secret("MISSING_KEY") is None

    with pytest.raises(ValueError, match="Invalid secret name"):
        provider.get_secret("../etc/passwd")

    chained = ChainedSecretProvider([provider, EnvSecretProvider()])
    assert chained.get_secret("GITHUB_TOKEN") == "ghs_mounted_secret_123"


def test_github_app_token_provider_exchanges_and_caches_short_lived_token() -> None:
    calls = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        assert request.headers["authorization"] == "Bearer mock.app.jwt"
        assert request.url.path == "/app/installations/999/access_tokens"
        return httpx.Response(
            201,
            json={"token": "ghs_short_lived_token_abc", "expires_at": "2099-01-01T00:00:00Z"},
        )

    provider = GitHubAppTokenProvider(
        app_id="12345",
        installation_id="999",
        private_key_pem="mock-pem",
        jwt_signer=lambda app_id, pem: "mock.app.jwt",
        transport=httpx.MockTransport(handler),
    )
    scm = GitHubSCM(repo="example/api", token_provider=provider.get_token)

    assert scm.token == "ghs_short_lived_token_abc"
    assert scm.token == "ghs_short_lived_token_abc"
    assert calls["count"] == 1  # Cached until expiry
