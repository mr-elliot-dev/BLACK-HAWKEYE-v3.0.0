"""HTML, text, and JSON report writers."""

from __future__ import annotations

import html
import json
from pathlib import Path

from black_hawkeye.models import ScanResult


def write_json(result: ScanResult, path: str | Path) -> Path:
    """Write machine-readable JSON output."""
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
    return destination


def write_txt(result: ScanResult, path: str | Path) -> Path:
    """Write a readable plain-text report."""
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    lines = ["BLACK HAWKEYE SECURITY ASSESSMENT", "=" * 36, f"Target: {result.target}",
             f"Started: {result.started_at}", f"Findings: {len(result.findings)}", ""]
    for item in result.findings:
        lines.extend([f"[{item.severity.upper()}] {item.title} ({item.module})", item.detail,
                      f"Evidence: {json.dumps(item.evidence, default=str)}", ""])
    if result.errors:
        lines.append("ERRORS")
        lines.extend(f"- {error}" for error in result.errors)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text("\n".join(lines), encoding="utf-8")
    return destination


def write_html(result: ScanResult, path: str | Path) -> Path:
    """Write a self-contained escaped HTML report."""
    rows = []
    for item in result.findings:
        rows.append("<tr>" + "".join(f"<td>{html.escape(value)}</td>" for value in
                    (item.severity.upper(), item.module, item.title, item.detail,
                     json.dumps(item.evidence, default=str))) + "</tr>")
    errors = "".join(f"<li>{html.escape(error)}</li>" for error in result.errors)
    document = ("<!doctype html><html lang='en'><meta charset='utf-8'><meta name='viewport' content='width=device-width'>"
                "<title>BLACK HAWKEYE Report</title><style>body{font:15px system-ui;max-width:1200px;margin:2rem auto;padding:0 1rem;color:#18212b}"
                "table{border-collapse:collapse;width:100%;}td,th{border:1px solid #ccd2d8;padding:.6rem;text-align:left;vertical-align:top}"
                "th{background:#eef2f5}code{overflow-wrap:anywhere}</style><h1>BLACK HAWKEYE Report</h1>"
                f"<p>Target: <strong>{html.escape(result.target)}</strong></p><p>Started: {html.escape(result.started_at)}</p>"
                "<table><thead><tr><th>Severity</th><th>Module</th><th>Finding</th><th>Details</th><th>Evidence</th></tr></thead>"
                f"<tbody>{''.join(rows)}</tbody></table><h2>Errors</h2><ul>{errors}</ul></html>")
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(document, encoding="utf-8")
    return destination
