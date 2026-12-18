"""Auto-detect repository language/build ecosystem and load verification profile."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

PROFILES_DIR = Path(__file__).parent / "profiles"
REPO_OVERRIDE_FILENAME = ".remediate.yaml"


def load_builtin_profiles() -> list[dict[str, Any]]:
    profiles: list[dict[str, Any]] = []
    for path in sorted(PROFILES_DIR.glob("*.yaml")):
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            profiles.append(raw)
    return profiles


def detect_ecosystem(workspace_dir: Path) -> dict[str, Any]:
    """Detect ecosystem via .remediate.yaml override or built-in YAML profiles."""
    override_path = workspace_dir / REPO_OVERRIDE_FILENAME
    if override_path.exists():
        override = yaml.safe_load(override_path.read_text(encoding="utf-8"))
        if isinstance(override, dict):
            override.setdefault("name", "custom")
            override.setdefault("source", REPO_OVERRIDE_FILENAME)
            return override

    for profile in load_builtin_profiles():
        for detector in profile.get("detectors", []):
            marker = detector.get("file")
            glob_pat = detector.get("glob")
            matched = bool(marker and (workspace_dir / marker).exists()) or bool(
                glob_pat and any(workspace_dir.glob(glob_pat))
            )
            if matched:
                return {
                    "name": profile["name"],
                    "tool": detector.get("tool", profile["name"]),
                    "image": detector.get("image"),
                    "lockfile_sync_cmd": detector.get("lockfile_sync_cmd"),
                    "build_cmd": detector.get("build_cmd"),
                    "test_cmd": detector.get("test_cmd"),
                    "rescan_commands": profile.get("rescan_commands", {}),
                    "source": f"builtin:{profile['name']}",
                }

    return {
        "name": "unknown",
        "tool": "none",
        "image": None,
        "build_cmd": None,
        "test_cmd": None,
        "rescan_commands": {},
        "source": "fallback",
    }
