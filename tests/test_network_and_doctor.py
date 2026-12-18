"""Tests for Pillar #5: Corporate Proxy, Custom Root CA, Private Registries, and `openremedy doctor`."""

from __future__ import annotations

import sys
from pathlib import Path

import httpx
from typer.testing import CliRunner

from openremedy.cli.main import app
from openremedy.core.config import NetworkConfig, load_config
from openremedy.core.doctor import run_doctor_checks
from openremedy.core.models import Domain, FileEdit, Finding, FixStrategy, FixUnit, PatchProposal, Severity
from openremedy.plugins.sandboxes.local import LocalSandbox


def test_network_config_env_mapping_and_sandbox_propagation(tmp_path: Path) -> None:
    ca_file = tmp_path / "corp-root-ca.pem"
    ca_file.write_text("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n", encoding="utf-8")
    cfg_file = tmp_path / "openremedy.yaml"
    cfg_file.write_text(
        f"""
network:
  http_proxy: http://proxy.corp.local:8080
  https_proxy: http://proxy.corp.local:8443
  no_proxy: localhost,127.0.0.1,.corp.local
  ca_bundle_path: {ca_file.as_posix()}
  private_registries:
    pypi_index_url: https://artifactory.corp.local/api/pypi/simple
    npm_registry: https://artifactory.corp.local/api/npm/npm-virtual/
    goproxy: https://artifactory.corp.local/api/go/go-virtual
""",
        encoding="utf-8",
    )

    cfg = load_config(cfg_file)
    env = cfg.network.to_env_dict()
    assert env["HTTPS_PROXY"] == "http://proxy.corp.local:8443"
    assert env["SSL_CERT_FILE"] == ca_file.as_posix()
    assert env["NODE_EXTRA_CA_CERTS"] == ca_file.as_posix()
    assert env["PIP_INDEX_URL"] == "https://artifactory.corp.local/api/pypi/simple"
    assert env["NPM_CONFIG_REGISTRY"] == "https://artifactory.corp.local/api/npm/npm-virtual/"
    assert env["GOPROXY"] == "https://artifactory.corp.local/api/go/go-virtual"

    # Verify LocalSandbox injects extra_env into build/test subprocesses
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "hello.txt").write_text("v1\n", encoding="utf-8")
    fu = FixUnit(
        id="FIX-NET-1",
        repo_url="local/app",
        domain=Domain.PACKAGE,
        findings=[Finding(scanner="trivy", domain=Domain.PACKAGE, severity=Severity.HIGH, title="test")],
        recommended_strategy=FixStrategy.DETERMINISTIC_BUMP,
        target_files=["hello.txt"],
        summary="bump",
    )
    patch = PatchProposal(
        fix_unit_id="FIX-NET-1",
        fixer_name="deterministic_bump",
        strategy=FixStrategy.DETERMINISTIC_BUMP,
        summary="bump",
        edits=[FileEdit(file_path="hello.txt", original_content="v1\n", new_content="v2\n")],
        diff="--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1 @@\n-v1\n+v2\n",
    )
    sb = LocalSandbox(extra_env=NetworkConfig(http_proxy="http://corp-proxy:3128").to_env_dict())
    res = sb.verify(
        repo,
        fu,
        patch,
        ecosystem_profile={
            "build_cmd": f'"{sys.executable}" -c "import os, sys; sys.exit(0 if os.environ.get(\'HTTP_PROXY\') == \'http://corp-proxy:3128\' else 1)"',
            "test_cmd": None,
        },
    )
    assert res.passed is True


def test_doctor_checks_pass_and_detect_missing_ca_and_llm(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "demo"\n', encoding="utf-8")
    ca_file = tmp_path / "corp.pem"
    ca_file.write_text("CERT", encoding="utf-8")
    cfg_file = tmp_path / "openremedy.yaml"
    cfg_file.write_text(f"network:\n  ca_bundle_path: {ca_file.as_posix()}\n", encoding="utf-8")

    def _llm_ok(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "http://llm.internal:11434/v1/models"
        return httpx.Response(200, json={"data": [{"id": "qwen2.5-coder:7b"}]})

    report = run_doctor_checks(
        tmp_path,
        config_path=cfg_file,
        llm_base_url="http://llm.internal:11434/v1",
        transport=httpx.MockTransport(_llm_ok),
    )
    assert report.ready is True
    assert any(c.name == "custom_ca_bundle" and c.status == "ok" for c in report.checks)
    assert any(c.name == "llm_endpoint" and c.status == "ok" for c in report.checks)

    # Missing CA bundle must cause doctor to report NOT ready (fail)
    bad_cfg = tmp_path / "bad.yaml"
    bad_cfg.write_text("network:\n  ca_bundle_path: /nonexistent/corp-ca.pem\n", encoding="utf-8")
    bad_report = run_doctor_checks(tmp_path, config_path=bad_cfg)
    assert bad_report.ready is False
    assert any(c.name == "custom_ca_bundle" and c.status == "fail" for c in bad_report.checks)

    # CLI smoke test
    runner = CliRunner()
    out_json = tmp_path / "doctor.json"
    cli_res = runner.invoke(app, ["doctor", "--repo", str(tmp_path), "--config", str(cfg_file), "--json-out", str(out_json)])
    assert cli_res.exit_code == 0, cli_res.output
    assert out_json.exists()
