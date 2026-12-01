"""BLACK HAWKEYE — modern terminal interface.

Renders the banner, menu, and status helpers used by both the
interactive shell and the CLI. Degrades gracefully when stdout
is not a TTY (CI, pipes, redirects).
"""

from __future__ import annotations

import os
import shutil
import sys
from contextlib import contextmanager
from typing import Iterator

from rich.align import Align
from rich.console import Console, Group
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text
from rich.theme import Theme

__all__ = [
    "console",
    "err_console",
    "Style",
    "clear",
    "banner",
    "menu",
    "section",
    "progress",
    "success",
    "warning",
    "failure",
    "info",
    "pause",
    "status_spinner",
]

# --------------------------------------------------------------------------- #
# Theme
# --------------------------------------------------------------------------- #

_THEME = Theme(
    {
        "hk.green": "bold bright_green",
        "hk.cyan": "bold bright_cyan",
        "hk.red": "bold bright_red",
        "hk.yellow": "bold yellow",
        "hk.magenta": "bold bright_magenta",
        "hk.white": "bright_white",
        "hk.dim": "dim",
        "hk.ok": "bold green",
        "hk.warn": "bold yellow",
        "hk.err": "bold red",
    }
)

console = Console(theme=_THEME, highlight=False, soft_wrap=False)
err_console = Console(theme=_THEME, stderr=True)


class Style:
    """Central palette so callers don't hard-code Rich markup."""

    GREEN = "hk.green"
    CYAN = "hk.cyan"
    RED = "hk.red"
    YELLOW = "hk.yellow"
    MAGENTA = "hk.magenta"
    WHITE = "hk.white"
    DIM = "hk.dim"

    OK = "hk.ok"
    WARN = "hk.warn"
    ERR = "hk.err"


# --------------------------------------------------------------------------- #
# Banner
# --------------------------------------------------------------------------- #

# Proper Unicode block logo — replaces the mojibake in the original file.
_LOGO = r"""
 ██████╗ ██╗      █████╗  ██████╗██╗  ██╗
 ██╔══██╗██║     ██╔══██╗██╔════╝██║ ██╔╝
 ██████╔╝██║     ███████║██║     █████╔╝
 ██╔══██╗██║     ██╔══██║██║     ██╔═██╗
 ██████╔╝███████╗██║  ██║╚██████╗██║  ██╗
 ╚═════╝ ╚══════╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝

 ██╗  ██╗ █████╗ ██╗    ██╗██╗  ██╗███████╗██╗   ██╗███████╗
 ██║  ██║██╔══██╗██║    ██║██║ ██╔╝██╔════╝╚██╗ ██╔╝██╔════╝
 ███████║███████║██║ █╗ ██║█████╔╝ █████╗   ╚████╔╝ █████╗
 ██╔══██║██╔══██║██║███╗██║██╔═██╗ ██╔══╝    ╚██╔╝  ██╔══╝
 ██║  ██║██║  ██║╚███╔███╔╝██║  ██╗███████╗   ██║   ███████╗
 ╚═╝  ╚═╝╚═╝  ╚═╝ ╚══╝╚══╝ ╚═╝  ╚═╝╚══════╝   ╚═╝   ╚══════╝
""".strip("\n")

_EYE = r"""
        ▄▄▄▄▄▄▄▄▄
     ▄███████████▄
   ▄████▀     ▀████▄
  ████▀   ▄▄▄   ▀████
 ████    █████    ████
 ████    █████    ████
  ████▄   ▀▀▀   ▄████
   ▀████▄     ▄████▀
     ▀███████████▀
        ▀▀▀▀▀▀▀▀▀
""".strip("\n")


def _term_width(fallback: int = 100) -> int:
    try:
        return shutil.get_terminal_size((fallback, 30)).columns
    except OSError:
        return fallback


def clear() -> None:
    """Clear the screen only when attached to an interactive TTY."""
    if console.is_terminal and os.environ.get("NO_COLOR") is None:
        console.clear()


def banner() -> None:
    """Render the BLACK HAWKEYE startup banner."""
    clear()

    width = _term_width()
    compact = width < 90

    logo = Text(_LOGO, style="hk.green")
    eye = Text(_EYE, style="hk.cyan")

    if compact:
        header = Align.center(Group(logo, Text("")), width=width)
    else:
        side_by_side = Table.grid(padding=(0, 4))
        side_by_side.add_column(no_wrap=True)
        side_by_side.add_column(no_wrap=True)
        side_by_side.add_row(logo, eye)
        header = Align.center(side_by_side, width=width)

    subtitle = Text(
        "All-in-One Information Gathering & Vulnerability Scanner",
        style="hk.white",
    )
    meta = Text(
        "Kali Linux Edition  •  v3.0.0  •  Developer: Nur",
        style="hk.dim",
    )
    legal = Text(
        "Authorized Security Assessment Only",
        style="hk.yellow",
    )

    console.print(
        Panel(
            Group(header, Text(""), Align.center(subtitle),
                  Align.center(meta), Align.center(legal)),
            border_style="hk.cyan",
            padding=(1, 2),
            title="[hk.magenta]◈ BLACK HAWKEYE ◈[/]",
            title_align="center",
            subtitle="[hk.dim]hawkeye@kali[/]",
            subtitle_align="center",
        )
    )


# --------------------------------------------------------------------------- #
# Menu
# --------------------------------------------------------------------------- #

_MENU = [
    ("01", "Full Reconnaissance Scan"),
    ("02", "DNS Information Gathering"),
    ("03", "Subdomain Discovery"),
    ("04", "TCP Port Assessment"),
    ("05", "HTTP Security Analysis"),
    ("06", "SSL / TLS Inspection"),
    ("07", "View Scan History"),
    ("08", "Configuration"),
    ("09", "About / Safety Information"),
    ("00", "Exit"),
]


def menu() -> str:
    """Render the main menu and return the chosen key."""
    table = Table.grid(padding=(0, 2))
    table.add_column(justify="right", no_wrap=True)
    table.add_column(no_wrap=True)
    table.add_column(no_wrap=True)

    for number, label in _MENU:
        is_exit = number == "00"
        key_style = "hk.red" if is_exit else "hk.green"
        label_style = "hk.dim" if is_exit else "hk.white"
        table.add_row(
            Text(f"[{number}]", style=key_style),
            Text("›", style="hk.dim"),
            Text(label, style=label_style),
        )

    console.print(
        Panel(
            table,
            title="[hk.cyan]MAIN MENU[/]",
            border_style="hk.cyan",
            padding=(0, 2),
            title_align="left",
        )
    )
    console.print(
        Text(
            "  ↑↓ navigate • Enter select • 00 exit",
            style="hk.dim",
        )
    )

    try:
        return console.input(
            "\n[hk.green]hawkeye@kali[/][hk.dim]:~$[/] "
        ).strip()
    except (EOFError, KeyboardInterrupt):
        return "00"


# --------------------------------------------------------------------------- #
# Status helpers
# --------------------------------------------------------------------------- #

def section(label: str) -> None:
    """Draw a section header rule."""
    console.print()
    console.print(
        Rule(
            Text(f" {label} ", style="hk.magenta"),
            style="hk.cyan",
            align="left",
        )
    )


def progress(label: str) -> None:
    console.print(f"[hk.cyan]◐[/] {label}")


def success(label: str) -> None:
    console.print(f"[hk.ok]✔[/] [hk.green]{label}[/]")


def warning(label: str) -> None:
    console.print(f"[hk.warn]▲[/] [hk.yellow]{label}[/]")


def failure(label: str) -> None:
    console.print(f"[hk.err]✘[/] [hk.red]{label}[/]")


def info(label: str) -> None:
    console.print(f"[hk.cyan]ℹ[/] {label}")


@contextmanager
def status_spinner(label: str) -> Iterator[None]:
    """Wrap a block in a Rich spinner with a status label."""
    with console.status(f"[hk.cyan]{label}[/]", spinner="dots12"):
        yield


def pause() -> None:
    """Wait for the user before returning to the menu."""
    if not console.is_terminal:
        return
    try:
        console.input(
            "\n[hk.dim]Press Enter to return to BLACK HAWKEYE…[/]"
        )
    except (EOFError, KeyboardInterrupt):
        pass