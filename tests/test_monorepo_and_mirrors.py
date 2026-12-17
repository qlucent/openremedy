"""Tests for monorepo manifests (Maven parent POM, pyproject.toml, Node workspaces) and private mirror sandboxes."""

import json
from pathlib import Path

from openremedy.core.models import Domain, Finding, FixStrategy, FixUnit, Severity
from openremedy.plugins.fixers.deterministic import DeterministicBumpFixer
from openremedy.plugins.sandboxes.docker import DockerSandbox
from openremedy.plugins.sandboxes.kubernetes import KubernetesSandbox


def test_maven_parent_pom_property_resolution(tmp_path: Path) -> None:
    (tmp_path / "pom.xml").write_text(
        "<project>\n"
        "  <properties>\n"
        "    <jackson.version>2.13.0</jackson.version>\n"
        "  </properties>\n"
        "</project>\n",
        encoding="utf-8",
    )
    child_dir = tmp_path / "services" / "api"
    child_dir.mkdir(parents=True)
    (child_dir / "pom.xml").write_text(
        "<project>\n"
        "  <parent>\n"
        "    <relativePath>../../pom.xml</relativePath>\n"
        "  </parent>\n"
        "  <dependencies>\n"
        "    <dependency>\n"
        "      <groupId>com.fasterxml.jackson.core</groupId>\n"
        "      <artifactId>jackson-databind</artifactId>\n"
        "      <version>${jackson.version}</version>\n"
        "    </dependency>\n"
        "  </dependencies>\n"
        "</project>\n",
        encoding="utf-8",
    )

    unit = FixUnit(
        id="FU-POM-1",
        repo_url="example/monorepo",
        domain=Domain.PACKAGE,
        findings=[
            Finding(
                scanner="trivy",
                domain=Domain.PACKAGE,
                severity=Severity.HIGH,
                cve_id="CVE-2022-42003",
                title="jackson-databind vuln",
                package_name="com.fasterxml.jackson.core:jackson-databind",
                installed_version="2.13.0",
                fixed_version="2.17.1",
                ecosystem="maven",
                manifest_path="services/api/pom.xml",
            )
        ],
        recommended_strategy=FixStrategy.DETERMINISTIC_BUMP,
    )

    proposal = DeterministicBumpFixer().propose_fix(unit, tmp_path)
    assert proposal is not None
    assert len(proposal.edits) == 1
    assert proposal.edits[0].file_path == "pom.xml"
    assert "<jackson.version>2.17.1</jackson.version>" in proposal.edits[0].new_content


def test_pyproject_toml_and_node_pnpm_workspace_overrides(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "svc"\ndependencies = [\n  "urllib3>=1.26.5",\n]\n',
        encoding="utf-8",
    )
    py_unit = FixUnit(
        id="FU-PY-1",
        repo_url="example/py",
        domain=Domain.PACKAGE,
        findings=[
            Finding(
                scanner="trivy",
                domain=Domain.PACKAGE,
                severity=Severity.HIGH,
                cve_id="CVE-2024-37891",
                title="urllib3 vuln",
                package_name="urllib3",
                installed_version="1.26.5",
                fixed_version="2.2.2",
                ecosystem="pip",
                manifest_path="pyproject.toml",
            )
        ],
        recommended_strategy=FixStrategy.DETERMINISTIC_BUMP,
    )
    py_prop = DeterministicBumpFixer().propose_fix(py_unit, tmp_path)
    assert py_prop is not None
    assert '"urllib3>=2.2.2"' in py_prop.edits[0].new_content

    # Node pnpm workspace monorepo transitive override
    (tmp_path / "pnpm-workspace.yaml").write_text("packages:\n  - 'packages/*'\n", encoding="utf-8")
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "root", "private": True, "workspaces": ["packages/*"]}, indent=2) + "\n",
        encoding="utf-8",
    )
    pkg_dir = tmp_path / "packages" / "web"
    pkg_dir.mkdir(parents=True)
    (pkg_dir / "package.json").write_text(
        json.dumps({"name": "@app/web", "dependencies": {"express": "^4.18.0"}}, indent=2) + "\n",
        encoding="utf-8",
    )
    node_unit = FixUnit(
        id="FU-NODE-1",
        repo_url="example/web",
        domain=Domain.PACKAGE,
        findings=[
            Finding(
                scanner="trivy",
                domain=Domain.PACKAGE,
                severity=Severity.HIGH,
                cve_id="CVE-2024-4067",
                title="micromatch transitive vuln",
                package_name="micromatch",
                installed_version="4.0.5",
                fixed_version="4.0.8",
                ecosystem="npm",
                manifest_path="packages/web/package.json",
            )
        ],
        recommended_strategy=FixStrategy.DETERMINISTIC_BUMP,
    )
    node_prop = DeterministicBumpFixer().propose_fix(node_unit, tmp_path)
    assert node_prop is not None
    assert node_prop.edits[0].file_path == "package.json"
    parsed_root = json.loads(node_prop.edits[0].new_content)
    assert parsed_root["pnpm"]["overrides"]["micromatch"] == "4.0.8"


def test_docker_and_k8s_sandboxes_inject_private_mirrors_and_ca(tmp_path: Path) -> None:
    ca_file = tmp_path / "corp-ca.crt"
    ca_file.write_text("-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n", encoding="utf-8")
    mirrors = {
        "PIP_INDEX_URL": "https://artifactory.internal/pypi/simple",
        "NPM_CONFIG_REGISTRY": "https://artifactory.internal/npm/",
        "GOPROXY": "https://artifactory.internal/go",
    }

    docker_sb = DockerSandbox(ca_cert_path=ca_file, extra_env=mirrors)
    cmd = docker_sb.build_docker_cmd("python:3.12-slim", tmp_path, "pytest", "bridge")
    assert "PIP_INDEX_URL=https://artifactory.internal/pypi/simple" in cmd
    assert "NPM_CONFIG_REGISTRY=https://artifactory.internal/npm/" in cmd
    assert "GOPROXY=https://artifactory.internal/go" in cmd
    assert "SSL_CERT_FILE=/etc/ssl/certs/openremedy-custom-ca.crt" in cmd
    assert any(arg.endswith(":/etc/ssl/certs/openremedy-custom-ca.crt:ro") for arg in cmd)

    k8s_sb = KubernetesSandbox(ca_cert_configmap="internal-ca-bundle", extra_env=mirrors)
    unit = FixUnit(
        id="FU-K8S-1",
        repo_url="example/app",
        domain=Domain.PACKAGE,
        findings=[],
        recommended_strategy=FixStrategy.DETERMINISTIC_BUMP,
    )
    manifest = k8s_sb.build_job_manifest(unit, {"image": "python:3.12-slim", "test_cmd": "pytest"})
    container = manifest["spec"]["template"]["spec"]["containers"][0]
    env_map = {e["name"]: e["value"] for e in container["env"]}
    assert env_map["PIP_INDEX_URL"] == "https://artifactory.internal/pypi/simple"
    assert env_map["SSL_CERT_FILE"] == "/etc/ssl/openremedy-ca/ca.crt"
    assert container["volumeMounts"][0]["readOnly"] is True
    assert manifest["spec"]["template"]["spec"]["volumes"][0]["configMap"]["name"] == "internal-ca-bundle"


def test_deterministic_bumper_selects_highest_fixed_version_across_multiple_cves(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("Django==3.2.15\n", encoding="utf-8")
    unit = FixUnit(
        id="FU-DJANGO",
        repo_url="example/pygoat",
        domain=Domain.PACKAGE,
        findings=[
            Finding(
                scanner="trivy",
                domain=Domain.PACKAGE,
                severity=Severity.CRITICAL,
                cve_id="CVE-2024-9991",
                title="newer cve",
                package_name="Django",
                installed_version="3.2.15",
                fixed_version="4.2.17",
                ecosystem="pip",
                manifest_path="requirements.txt",
            ),
            Finding(
                scanner="trivy",
                domain=Domain.PACKAGE,
                severity=Severity.HIGH,
                cve_id="CVE-2023-1111",
                title="older cve listed second",
                package_name="Django",
                installed_version="3.2.15",
                fixed_version="3.2.25",
                ecosystem="pip",
                manifest_path="requirements.txt",
            ),
        ],
        recommended_strategy=FixStrategy.DETERMINISTIC_BUMP,
    )
    prop = DeterministicBumpFixer().propose_fix(unit, tmp_path)
    assert prop is not None
    assert "Django==4.2.17" in prop.edits[0].new_content


def test_npm_package_lock_json_updates_sibling_package_json_and_lockfile(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "demo", "dependencies": {"lodash": "^4.17.15"}}, indent=2) + "\n",
        encoding="utf-8",
    )
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "demo",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "demo", "dependencies": {"lodash": "^4.17.15"}},
                    "node_modules/lodash": {"version": "4.17.15"},
                },
                "dependencies": {"lodash": {"version": "4.17.15"}},
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    unit = FixUnit(
        id="FU-NPMLOCK",
        repo_url="example/nodegoat",
        domain=Domain.PACKAGE,
        findings=[
            Finding(
                scanner="trivy",
                domain=Domain.PACKAGE,
                severity=Severity.HIGH,
                cve_id="CVE-2021-23337",
                title="lodash command injection",
                package_name="lodash",
                installed_version="4.17.15",
                fixed_version="4.17.21",
                ecosystem="npm",
                manifest_path="package-lock.json",
            )
        ],
        recommended_strategy=FixStrategy.DETERMINISTIC_BUMP,
    )
    prop = DeterministicBumpFixer().propose_fix(unit, tmp_path)
    assert prop is not None
    by_path = {e.file_path: json.loads(e.new_content) for e in prop.edits}
    assert by_path["package.json"]["dependencies"]["lodash"] == "^4.17.21"
    assert by_path["package-lock.json"]["packages"]["node_modules/lodash"]["version"] == "4.17.21"
    assert by_path["package-lock.json"]["dependencies"]["lodash"]["version"] == "4.17.21"
