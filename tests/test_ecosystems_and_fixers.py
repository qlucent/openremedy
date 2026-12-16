"""Tests for multi-language ecosystem detection and deterministic manifest bumping."""

from pathlib import Path

from openremedy.core.models import Domain, Finding, FixStrategy, FixUnit, Severity
from openremedy.ecosystems.detector import detect_ecosystem
from openremedy.plugins.fixers.deterministic import DeterministicBumpFixer


def test_ecosystem_detector_identifies_java_node_go_python_and_override(tmp_path: Path) -> None:
    java_dir = tmp_path / "java-svc"
    java_dir.mkdir()
    (java_dir / "pom.xml").write_text("<project></project>", encoding="utf-8")
    assert detect_ecosystem(java_dir)["name"] == "java"

    node_dir = tmp_path / "node-svc"
    node_dir.mkdir()
    (node_dir / "package.json").write_text('{"name": "demo"}', encoding="utf-8")
    assert detect_ecosystem(node_dir)["name"] == "node"

    go_dir = tmp_path / "go-svc"
    go_dir.mkdir()
    (go_dir / "go.mod").write_text("module example.com/demo\n", encoding="utf-8")
    assert detect_ecosystem(go_dir)["name"] == "go"

    custom_dir = tmp_path / "rust-svc"
    custom_dir.mkdir()
    (custom_dir / ".remediate.yaml").write_text("name: rust\ntest_cmd: cargo test\n", encoding="utf-8")
    detected = detect_ecosystem(custom_dir)
    assert detected["name"] == "rust"
    assert detected["test_cmd"] == "cargo test"


def test_deterministic_bumper_handles_python_node_java_go(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    (tmp_path / "package.json").write_text('{\n  "dependencies": {\n    "express": "^4.18.0"\n  }\n}\n', encoding="utf-8")
    (tmp_path / "pom.xml").write_text(
        "<dependency><groupId>org.apache.commons</groupId><artifactId>commons-io</artifactId><version>2.11.0</version></dependency>\n",
        encoding="utf-8",
    )
    (tmp_path / "go.mod").write_text("module demo\n\nrequire golang.org/x/net v0.17.0\n", encoding="utf-8")

    fixer = DeterministicBumpFixer()
    cases = [
        ("requests", "2.31.0", "2.32.0", "requirements.txt", "requests==2.32.0"),
        ("express", "4.18.0", "4.19.2", "package.json", '"express": "^4.19.2"'),
        ("org.apache.commons:commons-io", "2.11.0", "2.14.0", "pom.xml", "<version>2.14.0</version>"),
        ("golang.org/x/net", "v0.17.0", "0.23.0", "go.mod", "golang.org/x/net v0.23.0"),
    ]

    for pkg, old_v, new_v, manifest, expected in cases:
        unit = FixUnit(
            id=f"FIX-{pkg}",
            repo_url="local/test",
            domain=Domain.PACKAGE,
            findings=[
                Finding(
                    scanner="trivy",
                    domain=Domain.PACKAGE,
                    severity=Severity.HIGH,
                    package_name=pkg,
                    installed_version=old_v,
                    fixed_version=new_v,
                    manifest_path=manifest,
                    title=f"Upgrade {pkg}",
                )
            ],
            recommended_strategy=FixStrategy.DETERMINISTIC_BUMP,
        )
        patch = fixer.propose_fix(unit, tmp_path)
        assert patch is not None
        assert expected in patch.edits[0].new_content
        assert f"+++ b/{manifest}" in patch.diff
