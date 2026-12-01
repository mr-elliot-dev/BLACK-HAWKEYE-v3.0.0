"""DNS and low-volume subdomain discovery."""

from __future__ import annotations

import socket

from black_hawkeye.config import ScanConfig
from black_hawkeye.models import Finding, ScanResult


def run(target: str, result: ScanResult, config: ScanConfig) -> None:
    """Resolve a target and a small configured set of common subdomains."""
    try:
        records = sorted({item[4][0] for item in socket.getaddrinfo(target, None)})
        result.add(Finding("dns", "DNS addresses", "info", "Resolved address records.", {"addresses": records}))
    except socket.gaierror as exc:
        result.errors.append(f"DNS resolution: {exc}")
        return
    discovered: dict[str, list[str]] = {}
    for label in config.subdomains:
        hostname = f"{label}.{target}"
        try:
            addresses = sorted({item[4][0] for item in socket.getaddrinfo(hostname, None)})
            discovered[hostname] = addresses
        except socket.gaierror:
            continue
    if discovered:
        result.add(Finding("dns", "Common subdomains resolved", "info",
                           f"Resolved {len(discovered)} configured names.", discovered))
