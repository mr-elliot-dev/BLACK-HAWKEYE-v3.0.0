"""Scan orchestration."""

from __future__ import annotations

import ipaddress
import socket

from black_hawkeye.assessment import run as assess
from black_hawkeye.config import ScanConfig
from black_hawkeye.models import ScanResult
from black_hawkeye.modules import dns, http, ports, tls
from black_hawkeye.plugins import load_plugins


def normalize_target(value: str) -> str:
    """Validate a hostname or IP literal and return a normalized hostname."""
    target = value.strip().rstrip(".")
    if not target or "/" in target or "@" in target or "://" in target:
        raise ValueError("Provide a hostname or IP address, not a URL or path")
    try:
        return str(ipaddress.ip_address(target))
    except ValueError:
        if len(target) > 253 or any(not label or len(label) > 63 for label in target.split(".")):
            raise ValueError("Invalid hostname")
        try:
            return target.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError("Invalid hostname") from exc


def run_scan(target: str, config: ScanConfig) -> ScanResult:
    """Run all built-in modules and installed plugins for one authorized target."""
    target = normalize_target(target)
    result = ScanResult(target=target)
    try:
        socket.getaddrinfo(target, None)
    except socket.gaierror as exc:
        raise ValueError(f"Target cannot be resolved: {exc}") from exc
    for module in (dns, http, ports, tls):
        try:
            module.run(target, result, config)
        except Exception as exc:  # isolate optional module failures
            result.errors.append(f"{module.__name__}: {type(exc).__name__}: {exc}")
    for name, plugin in load_plugins().items():
        try:
            plugin(target, result, config)
        except Exception as exc:
            result.errors.append(f"plugin {name}: {type(exc).__name__}: {exc}")
    assess(result)
    return result
