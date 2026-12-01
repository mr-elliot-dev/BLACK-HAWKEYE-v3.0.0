"""BLACK HAWKEYE — modern command-line interface.

Usage:
    black-hawkeye                        # interactive shell
    black-hawkeye scan TARGET --authorized
    black-hawkeye scan TARGET --authorized --json --quiet
    black-hawkeye history --limit 20
    black-hawkeye config
    black-hawkeye --version
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from black_hawkeye import __version__
from black_hawkeye.config import ScanConfig
from black_hawkeye.engine import run_scan
from black_hawkeye.reporting import write_html, write_json, write_txt
from black_hawkeye.storage import ScanStore
from black_hawkeye.terminal import (
    banner,
    console,
    err_console,
    failure,
    info,
    menu,
    pause,
    progress,
    section,
    status_spinner,
    success,
    warning,
)

__all__ = ["main", "build_parser"]

DEFAULT_DB = Path("~/.local/share/black-hawkeye/scans.db").expanduser()
DEFAULT_OUT = Path("reports")

# Exit codes — stable contract for CI.
EXIT_OK = 0
EXIT_USAGE = 2
EXIT_AUTH = 3
EXIT_RUNTIME = 4


# --------------------------------------------------------------------------- #
# Argument parser
# --------------------------------------------------------------------------- #

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="black-hawkeye",
        description="BLACK HAWKEYE — Kali Linux reconnaissance framework.",
        epilog="Only scan systems you own or are explicitly authorized to test.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"BLACK HAWKEYE {__version__}",
    )

    # Global output controls.
    parser.add_argument(
        "-q", "--quiet",
        action="store_true",
        help="Suppress non-essential output (implies --no-banner).",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colors (also honored via NO_COLOR env).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit machine-readable JSON to stdout instead of a table.",
    )

    commands = parser.add_subparsers(dest="command", metavar="<command>")

    # --- scan ---------------------------------------------------------------
    scan = commands.add_parser(
        "scan",
        help="Scan an authorized target.",
        description="Run the configured reconnaissance modules against TARGET.",
    )
    scan.add_argument("target", help="Hostname or IP address.")
    scan.add_argument(
        "--authorized",
        action="store_true",
        help="Explicitly confirm you are authorized to scan TARGET.",
    )
    scan.add_argument(
        "--config", type=Path, metavar="FILE",
        help="Load ScanConfig from a JSON file.",
    )
    scan.add_argument(
        "--out", type=Path, default=DEFAULT_OUT, metavar="DIR",
        help=f"Report output directory (default: {DEFAULT_OUT}).",
    )
    scan.add_argument(
        "--db", type=Path, default=DEFAULT_DB, metavar="FILE",
        help="Scan history SQLite database.",
    )
    scan.add_argument(
        "--timeout", type=float, metavar="SEC",
        help="Per-request timeout (overrides config).",
    )
    scan.add_argument(
        "--workers", type=int, metavar="N",
        help="Concurrent worker count (overrides config).",
    )

    # --- history ------------------------------------------------------------
    history = commands.add_parser(
        "history",
        help="Show recent scans from the local database.",
    )
    history.add_argument(
        "--db", type=Path, default=DEFAULT_DB, metavar="FILE",
    )
    history.add_argument(
        "--limit", type=int, default=10, metavar="N",
        help="Number of rows to display (default: 10).",
    )

    # --- config -------------------------------------------------------------
    commands.add_parser("config", help="Print the effective configuration.")

    # --- about --------------------------------------------------------------
    commands.add_parser("about", help="Show version and safety notes.")

    # --- menu ---------------------------------------------------------------
    commands.add_parser("menu", help="Launch the interactive shell (default).")

    return parser


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def _apply_color_pref(no_color: bool) -> None:
    if no_color or __import__("os").environ.get("NO_COLOR"):
        console.no_color = True
        err_console.no_color = True


def _safe_name(target: str) -> str:
    return "".join(
        ch if ch.isalnum() or ch in "-._" else "_" for ch in target
    ) or "target"


def _load_config(args: argparse.Namespace) -> ScanConfig:
    if getattr(args, "config", None):
        config = ScanConfig.from_file(args.config)
    else:
        config = ScanConfig()

    if getattr(args, "timeout", None) is not None:
        config.timeout = args.timeout
    if getattr(args, "workers", None) is not None:
        config.workers = args.workers
    return config


def _result_table(result, scan_id: int, out: Path) -> Table:
    table = Table(
        title="BLACK HAWKEYE — ASSESSMENT",
        border_style="hk.cyan",
        header_style="hk.green",
        title_style="hk.magenta",
        expand=False,
    )
    table.add_column("FIELD", style="hk.cyan", no_wrap=True)
    table.add_column("VALUE", style="hk.white")
    table.add_row("Scan ID", str(scan_id))
    table.add_row("Target", result.target)
    table.add_row("Findings", str(len(result.findings)))
    table.add_row("Errors", str(len(result.errors)))
    table.add_row("Reports", str(out.resolve()))
    return table


def _print_findings(result) -> None:
    if not result.findings:
        success("No findings returned by configured checks")
        return

    section("FINDINGS")
    table = Table(
        border_style="hk.cyan",
        header_style="hk.green",
        show_lines=False,
    )
    table.add_column("SEV", no_wrap=True)
    table.add_column("TITLE")
    table.add_column("DETAIL", style="hk.dim")

    severity_style = {
        "critical": "hk.err",
        "high": "hk.err",
        "medium": "hk.warn",
        "low": "hk.cyan",
        "info": "hk.dim",
    }

    for finding in result.findings:
        sev = (finding.severity or "info").lower()
        table.add_row(
            Text(sev.upper(), style=severity_style.get(sev, "hk.dim")),
            finding.title,
            getattr(finding, "detail", "") or "",
        )
    console.print(table)


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #

def _run(
    target: str,
    config: ScanConfig,
    out: Path,
    db: Path,
    *,
    quiet: bool,
    json_output: bool,
) -> int:
    if not quiet and not json_output:
        section("INFORMATION GATHERING")
        progress(f"Target: {target}")
        progress("Initializing configured assessment modules")

    try:
        if quiet or json_output:
            result = run_scan(target, config)
        else:
            with status_spinner("Running assessment modules…"):
                result = run_scan(target, config)

        out.mkdir(parents=True, exist_ok=True)
        base = _safe_name(result.target)

        write_html(result, out / f"{base}.html")
        write_txt(result, out / f"{base}.txt")
        write_json(result, out / f"{base}.json")

        scan_id = ScanStore(db).save(result)

    except (ValueError, OSError, json.JSONDecodeError) as exc:
        failure(str(exc))
        return EXIT_RUNTIME

    if json_output:
        payload = {
            "scan_id": scan_id,
            "target": result.target,
            "findings": [
                {
                    "severity": f.severity,
                    "title": f.title,
                    "detail": getattr(f, "detail", ""),
                }
                for f in result.findings
            ],
            "errors": list(result.errors),
            "reports": str(out.resolve()),
        }
        console.print_json(json.dumps(payload))
        return EXIT_OK

    if not quiet:
        section("SCAN RESULTS")
        console.print(_result_table(result, scan_id, out))
        _print_findings(result)

        for error in result.errors:
            warning(error)

        success("Assessment completed")

    return EXIT_OK


def _interactive_scan() -> None:
    section("TARGET CONFIGURATION")

    try:
        target = console.input("[hk.cyan]Target hostname/IP: [/]").strip()
    except (EOFError, KeyboardInterrupt):
        return

    if not target:
        warning("Target cannot be empty")
        return

    console.print(
        "[hk.warn]Only test systems you own or have permission to assess.[/]"
    )

    try:
        confirmation = console.input(
            "[hk.yellow]Type AUTHORIZED to continue: [/]"
        ).strip()
    except (EOFError, KeyboardInterrupt):
        return

    if confirmation != "AUTHORIZED":
        warning("Authorization not confirmed — cancelled.")
        return

    try:
        config = _load_config(argparse.Namespace(config=None))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        failure(f"Configuration error: {exc}")
        return

    _run(target, config, DEFAULT_OUT, DEFAULT_DB, quiet=False, json_output=False)


def _show_history(db: Path, limit: int) -> None:
    section("SCAN HISTORY")
    try:
        rows = ScanStore(db).recent(limit)
    except (ValueError, OSError) as exc:
        failure(str(exc))
        return

    if not rows:
        warning("No saved scans found")
        return

    table = Table(
        title=f"LOCAL SCAN DATABASE — {db}",
        border_style="hk.cyan",
        header_style="hk.green",
    )
    table.add_column("ID", style="hk.green", justify="right")
    table.add_column("TARGET", style="hk.cyan")
    table.add_column("STARTED", style="hk.white")
    for row in rows:
        table.add_row(
            str(row["id"]),
            str(row["target"]),
            str(row["started_at"]),
        )
    console.print(table)


def _show_configuration(config: ScanConfig | None = None) -> None:
    section("CONFIGURATION")
    config = config or ScanConfig()

    table = Table(border_style="hk.cyan", header_style="hk.green")
    table.add_column("SETTING", style="hk.cyan")
    table.add_column("VALUE", style="hk.green")
    table.add_row("Timeout", f"{config.timeout}s")
    table.add_row("Workers", str(config.workers))
    table.add_row("TCP Ports", ", ".join(map(str, config.ports)))
    table.add_row("Subdomains", ", ".join(config.subdomains))
    console.print(table)


def _about() -> None:
    section("ABOUT BLACK HAWKEYE")
    body = Text.from_markup(
        f"[hk.green]BLACK HAWKEYE[/] [hk.cyan]v{__version__}[/]\n\n"
        "Kali Linux reconnaissance and security assessment toolkit.\n"
        "Use only with explicit authorization.\n"
        "[hk.warn]The authorization prompt is not proof of permission.[/]"
    )
    console.print(
        Panel(body, border_style="hk.cyan", title="◈", title_align="left")
    )


# --------------------------------------------------------------------------- #
# Interactive shell
# --------------------------------------------------------------------------- #

def interactive() -> int:
    try:
        while True:
            banner()
            choice = menu()

            if choice == "01":
                _interactive_scan()
                pause()
            elif choice in ("02", "07"):
                _show_history(DEFAULT_DB, 10)
                pause()
            elif choice in ("03", "08"):
                _show_configuration()
                pause()
            elif choice in ("04", "05", "06", "09"):
                _about()
                pause()
            elif choice in ("00", "0", "q", "quit", "exit"):
                success("BLACK HAWKEYE session terminated")
                return EXIT_OK
            else:
                warning(f"Invalid menu option: {choice!r}")
                pause()
    except (KeyboardInterrupt, EOFError):
        console.print()
        success("Session interrupted")
        return EXIT_OK


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #

def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    _apply_color_pref(getattr(args, "no_color", False))
    quiet = getattr(args, "quiet", False)
    json_output = getattr(args, "json_output", False)

    if args.command in (None, "menu"):
        return interactive()

    if args.command == "history":
        _show_history(args.db, args.limit)
        return EXIT_OK

    if args.command == "config":
        _show_configuration()
        return EXIT_OK

    if args.command == "about":
        _about()
        return EXIT_OK

    if args.command == "scan":
        if not args.authorized:
            if json_output:
                console.print_json(
                    json.dumps({"error": "missing --authorized"})
                )
            else:
                err_console.print(
                    "[hk.err]Refusing to scan without --authorized.[/]"
                )
            return EXIT_AUTH

        try:
            config = _load_config(args)
        except (ValueError, OSError, json.JSONDecodeError) as exc:
            err_console.print(f"[hk.err]Configuration error:[/] {exc}")
            return EXIT_USAGE

        return _run(
            args.target,
            config,
            args.out,
            args.db,
            quiet=quiet,
            json_output=json_output,
        )

    # argparse shouldn't reach here.
    build_parser().print_help()
    return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())