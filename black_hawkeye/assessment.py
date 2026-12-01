"""Small, non-invasive security checks."""

from __future__ import annotations

from black_hawkeye.models import Finding, ScanResult


def run(result: ScanResult) -> None:
    """Add cautious interpretation of observations; no exploit attempts."""
    for finding in list(result.findings):
        if finding.module == "ports":
            ports = finding.evidence.get("open_ports", [])
            if 23 in ports:
                result.add(Finding("assessment", "Telnet exposed", "medium",
                                   "Telnet is unencrypted; verify whether this service is required."))
            if 21 in ports:
                result.add(Finding("assessment", "FTP exposed", "low",
                                   "FTP may transmit credentials without encryption; prefer SFTP/FTPS."))
