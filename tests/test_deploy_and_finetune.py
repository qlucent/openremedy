"""Validation tests for docker-compose.yml, Prometheus config, Helm chart, and local webhook sink."""

import ast
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_compose_prometheus_and_helm_manifests_are_valid() -> None:
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    assert "postgres" in compose["services"]
    assert "openremedy-api" in compose["services"]
    assert "openremedy-worker" in compose["services"]
    assert "prometheus" in compose["services"]
    assert "webhook-sink" in compose["services"]

    prom = yaml.safe_load((ROOT / "deploy" / "prometheus.yml").read_text(encoding="utf-8"))
    assert prom["scrape_configs"][0]["metrics_path"] == "/metrics"

    chart = yaml.safe_load((ROOT / "charts" / "openremedy" / "Chart.yaml").read_text(encoding="utf-8"))
    assert chart["name"] == "openremedy"
    values = yaml.safe_load((ROOT / "charts" / "openremedy" / "values.yaml").read_text(encoding="utf-8"))
    assert values["api"]["replicaCount"] >= 1
    assert values["worker"]["replicaCount"] >= 1

    # Verify hardened securityContext in both Helm deployment templates
    for tpl in ("deployment-api.yaml", "deployment-worker.yaml"):
        text = (ROOT / "charts" / "openremedy" / "templates" / tpl).read_text(encoding="utf-8")
        assert "runAsNonRoot: true" in text
        assert "allowPrivilegeEscalation: false" in text
        assert 'drop: ["ALL"]' in text
        assert "automountServiceAccountToken: false" in text

    # Verify local webhook sink parses cleanly
    sink_src = (ROOT / "deploy" / "webhook_sink.py").read_text(encoding="utf-8")
    ast.parse(sink_src)

    # Verify LoRA fine-tuning starter script and configuration docs exist and parse
    ft_src = (ROOT / "examples" / "finetune" / "train_lora.py").read_text(encoding="utf-8")
    ast.parse(ft_src)
    cfg_doc = (ROOT / "docs" / "configuration.md").read_text(encoding="utf-8")
    assert "min_severity" in cfg_doc
    assert "OPENREMEDY_DATABASE_URL" in cfg_doc
