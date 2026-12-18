"""Tests for multi-language SCA support: Gradle, Rust, Ruby, PHP, and .NET."""

import json
from pathlib import Path

from openremedy.core.models import Domain, Finding, FixStrategy, FixUnit, Severity
from openremedy.ecosystems.detector import detect_ecosystem
from openremedy.plugins.fixers.deterministic import DeterministicBumpFixer


def _pkg_unit(uid: str, pkg: str, old: str, fixed: str, eco: str, manifest: str) -> FixUnit:
    return FixUnit(
        id=uid,
        repo_url=f"example/{eco}",
        domain=Domain.PACKAGE,
        findings=[
            Finding(
                scanner="trivy",
                domain=Domain.PACKAGE,
                severity=Severity.HIGH,
                cve_id=f"CVE-2024-{uid}",
                title=f"{pkg} vuln",
                package_name=pkg,
                installed_version=old,
                fixed_version=fixed,
                ecosystem=eco,
                manifest_path=manifest,
            )
        ],
        recommended_strategy=FixStrategy.DETERMINISTIC_BUMP,
    )


def test_gradle_rust_ruby_php_and_dotnet_ecosystem_detection_and_bumping(tmp_path: Path) -> None:
    fixer = DeterministicBumpFixer()

    # 1. Gradle (build.gradle.kts)
    g_dir = tmp_path / "gradle-app"
    g_dir.mkdir()
    (g_dir / "build.gradle.kts").write_text(
        'dependencies {\n    implementation("com.fasterxml.jackson.core:jackson-databind:2.13.0")\n}\n',
        encoding="utf-8",
    )
    assert detect_ecosystem(g_dir)["tool"] == "gradle"
    g_prop = fixer.propose_fix(
        _pkg_unit("GRD", "com.fasterxml.jackson.core:jackson-databind", "2.13.0", "2.17.1", "gradle", "build.gradle.kts"),
        g_dir,
    )
    assert g_prop is not None
    assert "com.fasterxml.jackson.core:jackson-databind:2.17.1" in g_prop.edits[0].new_content

    # 2. Rust (Cargo.toml via Cargo.lock target)
    r_dir = tmp_path / "rust-app"
    r_dir.mkdir()
    (r_dir / "Cargo.toml").write_text(
        '[dependencies]\nhyper = { version = "0.14.20", features = ["full"] }\n',
        encoding="utf-8",
    )
    (r_dir / "Cargo.lock").write_text("# lockfile\n", encoding="utf-8")
    assert detect_ecosystem(r_dir)["name"] == "rust"
    r_prop = fixer.propose_fix(_pkg_unit("RST", "hyper", "0.14.20", "0.14.30", "cargo", "Cargo.lock"), r_dir)
    assert r_prop is not None
    assert r_prop.edits[0].file_path == "Cargo.toml"
    assert 'version = "0.14.30"' in r_prop.edits[0].new_content

    # 3. Ruby (Gemfile via Gemfile.lock target)
    rb_dir = tmp_path / "ruby-app"
    rb_dir.mkdir()
    (rb_dir / "Gemfile").write_text("source 'https://rubygems.org'\ngem 'rack', '~> 2.2.3'\n", encoding="utf-8")
    (rb_dir / "Gemfile.lock").write_text("GEM\n  specs:\n    rack (2.2.3)\n", encoding="utf-8")
    assert detect_ecosystem(rb_dir)["name"] == "ruby"
    rb_prop = fixer.propose_fix(_pkg_unit("RBY", "rack", "2.2.3", "2.2.9", "bundler", "Gemfile.lock"), rb_dir)
    assert rb_prop is not None
    rb_edits = {e.file_path: e.new_content for e in rb_prop.edits}
    assert "gem 'rack', '~> 2.2.9'" in rb_edits["Gemfile"]
    assert "    rack (2.2.9)" in rb_edits["Gemfile.lock"]

    # 4. PHP (composer.json via composer.lock target)
    p_dir = tmp_path / "php-app"
    p_dir.mkdir()
    (p_dir / "composer.json").write_text(
        json.dumps({"require": {"symfony/http-kernel": "^5.4.10"}}, indent=2) + "\n",
        encoding="utf-8",
    )
    (p_dir / "composer.lock").write_text("{}\n", encoding="utf-8")
    assert detect_ecosystem(p_dir)["name"] == "php"
    p_prop = fixer.propose_fix(
        _pkg_unit("PHP", "symfony/http-kernel", "5.4.10", "5.4.40", "composer", "composer.lock"),
        p_dir,
    )
    assert p_prop is not None
    assert json.loads(p_prop.edits[0].new_content)["require"]["symfony/http-kernel"] == "^5.4.40"

    # 5. .NET (*.csproj)
    dn_dir = tmp_path / "dotnet-app"
    dn_dir.mkdir()
    (dn_dir / "WebApi.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk.Web">\n'
        '  <ItemGroup>\n'
        '    <PackageReference Include="Newtonsoft.Json" Version="12.0.1" />\n'
        '  </ItemGroup>\n'
        '</Project>\n',
        encoding="utf-8",
    )
    assert detect_ecosystem(dn_dir)["name"] == "dotnet"
    dn_prop = fixer.propose_fix(
        _pkg_unit("NET", "Newtonsoft.Json", "12.0.1", "13.0.3", "nuget", "WebApi.csproj"),
        dn_dir,
    )
    assert dn_prop is not None
    assert 'Version="13.0.3"' in dn_prop.edits[0].new_content
