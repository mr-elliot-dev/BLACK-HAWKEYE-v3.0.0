"""Conservative TCP connect checks against a fixed, configured port list."""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor

from black_hawkeye.config import ScanConfig
from black_hawkeye.models import Finding, ScanResult


def _check(host: str, port: int, timeout: float) -> int | None:
    """Return the port when a TCP connection succeeds."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return port
    except OSError:
        return None


def run(target: str, result: ScanResult, config: ScanConfig) -> None:
    """Check only the explicit small port allowlist from configuration."""
    with ThreadPoolExecutor(max_workers=config.workers) as pool:
        outcomes = pool.map(lambda p: _check(target, p, config.timeout), config.ports)
    opened = sorted(port for port in outcomes if port is not None)
    result.add(Finding("ports", "TCP connect scan", "info", f"Found {len(opened)} open configured ports.",
                       {"open_ports": opened, "checked_ports": list(config.ports)}))
