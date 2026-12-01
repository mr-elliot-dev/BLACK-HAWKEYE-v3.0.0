"""Minimal plugin registry using Python entry points."""

from __future__ import annotations

from importlib.metadata import entry_points
from typing import Callable

from black_hawkeye.config import ScanConfig
from black_hawkeye.models import ScanResult

Plugin = Callable[[str, ScanResult, ScanConfig], None]


def load_plugins() -> dict[str, Plugin]:
    """Load third-party plugins registered in the black_hawkeye.plugins group."""
    loaded: dict[str, Plugin] = {}
    for entry in entry_points(group="black_hawkeye.plugins"):
        plugin = entry.load()
        if callable(plugin):
            loaded[entry.name] = plugin
    return loaded
