"""Dynamic entry-point plugin discovery for OpenRemedy."""

from __future__ import annotations

from importlib.metadata import entry_points
from typing import Any


def discover_plugins(group: str) -> dict[str, type[Any]]:
    """Discover installed plugins registered under a Python entry-point group."""
    plugins: dict[str, type[Any]] = {}
    for ep in entry_points(group=group):
        plugins[ep.name] = ep.load()
    return plugins
