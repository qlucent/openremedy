"""Unit tests for native lockfile regeneration and PatchPolicyGuard lockfile line-cap handling."""

import json
import subprocess
from pathlib import Path

import openremedy.plugins.fixers.deterministic as det_mod
from openremedy.core.models import Domain, Finding, FixStrategy, FixUnit, Severity
from openremedy.core.policy import PatchPolicyGuard, PolicyConfig
from openremedy.plugins.fixers.deterministic import DeterministicBumpFixer


def test_native_npm_lockfile_regeneration_replaces_lockfile_with_integrity_hashes(
    tmp_path: Path, monkeypatch
) -> None:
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
                    "": {"dependencies": {"lodash": "^4.17.15"}},
                    "node_modules/lodash": {
                        "version": "4.17.15",
                        "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz",
                        "integrity": "sha512-OLD",
                    },
                },
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(det_mod.shutil, "which", lambda name: "/usr/bin/npm" if name == "npm" else None)

    captured_cmds: list[list[str]] = []

    def fake_run(cmd, cwd, capture_output, text, timeout, check):
        captured_cmds.append(list(cmd))
        regenerated = {
            "name": "demo",
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"lodash": "^4.17.21"}},
                "node_modules/lodash": {
                    "version": "4.17.21",
                    "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                    "integrity": "sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg==",
                },
            },
        }
        (Path(cwd) / "package-lock.json").write_text(json.dumps(regenerated, indent=2) + "\n", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(det_mod.subprocess, "run", fake_run)

    unit = FixUnit(
        id="FIX-NPM-LOCK",
        repo_url="acme/demo",
        domain=Domain.PACKAGE,
        findings=[
            Finding(
                scanner="trivy",
                domain=Domain.PACKAGE,
                severity=Severity.HIGH,
                cve_id="CVE-2021-23337",
                title="lodash vuln",
                package_name="lodash",
                installed_version="4.17.15",
                fixed_version="4.17.21",
                manifest_path="package-lock.json",
            )
        ],
        recommended_strategy=FixStrategy.DETERMINISTIC_BUMP,
    )

    patch = DeterministicBumpFixer(sync_lockfiles=True).propose_fix(unit, tmp_path)
    assert patch is not None
    assert captured_cmds and "--package-lock-only" in captured_cmds[0]
    assert "--ignore-scripts" in captured_cmds[0]
    lock_edit = next(e for e in patch.edits if e.file_path == "package-lock.json")
    assert "lodash-4.17.21.tgz" in lock_edit.new_content
    assert "sha512-v2kDEe57lecTulaDIu" in lock_edit.new_content
    assert "Regenerated `package-lock.json` via native npm" in patch.rationale


def test_policy_guard_exempts_lockfiles_from_max_diff_lines_while_protecting_source() -> None:
    guard = PatchPolicyGuard(PolicyConfig(max_diff_lines=10))
    huge_lock_diff = "--- a/package-lock.json\n+++ b/package-lock.json\n" + "\n".join(
        f"+  \"line_{i}\": {i}" for i in range(40)
    )
    res_lock = guard.evaluate_diff(huge_lock_diff)
    assert res_lock.passed is True

    huge_src_diff = "--- a/app.py\n+++ b/app.py\n" + "\n".join(f"+x_{i} = {i}" for i in range(40))
    res_src = guard.evaluate_diff(huge_src_diff)
    assert res_src.passed is False
    assert any("max_diff_lines" in v for v in res_src.violations)
