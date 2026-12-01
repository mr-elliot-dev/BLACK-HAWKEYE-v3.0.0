"""TLS certificate inspection."""

from __future__ import annotations

import socket
import ssl

from black_hawkeye.config import ScanConfig
from black_hawkeye.models import Finding, ScanResult


def run(target: str, result: ScanResult, config: ScanConfig) -> None:
    """Inspect the peer certificate on TCP/443 using system trust validation."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((target, 443), timeout=config.timeout) as raw:
            with context.wrap_socket(raw, server_hostname=target) as conn:
                cert = conn.getpeercert()
                result.add(Finding("tls", "TLS certificate", "info", "Validated TLS connection established.",
                                   {"version": conn.version(), "cipher": conn.cipher()[0] if conn.cipher() else None,
                                    "subject": cert.get("subject"), "issuer": cert.get("issuer"),
                                    "not_after": cert.get("notAfter")}))
    except (OSError, ssl.SSLError) as exc:
        result.add(Finding("tls", "TLS inspection unavailable", "info", str(exc)))
