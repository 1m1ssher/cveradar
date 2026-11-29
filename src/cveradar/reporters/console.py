"""Terminal report.

The terminal is where triage actually happens, so this renderer keeps the
exploitation-first columns (priority, KEV) next to the CVE instead of burying
them behind raw CVSS. ``rich`` is optional and nothing here may raise: an empty
findings list is a clean scan, and a missing optional dependency is not an
error.
"""

from __future__ import annotations

import importlib.util
import io
import os
import shutil
import sys
from typing import Final

from ..models import Finding
from ..util import truncate

__all__ = ["render"]

_DEFAULT_TITLE: Final[str] = "cveradar scan"
_HEADERS: Final[tuple[str, ...]] = (
    "CVE",
    "Severity",
    "Priority",
    "KEV",
    "Status",
    "Confidence",
    "Target",
    "Finding",
)
_LIMITS: Final[tuple[int, ...]] = (17, 8, 8, 3, 14, 13, 32, 58)
_COLOUR: Final[dict[str, str]] = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "cyan",
    "none": "dim",
    "unknown": "dim",
}


def render(findings: list[Finding], *, title: str | None = None, indent: int = 2) -> str:
    """Render ``findings`` as a coloured table when the terminal supports it.

    ``indent`` is accepted for interface parity with the other reporters; a
    table owns its own column alignment, so the value has no effect here.
    """
    heading = title or _DEFAULT_TITLE
    if _rich_available():
        return _render_rich(findings, heading)
    return _render_plain(findings, heading)


def _rich_available() -> bool:
    """Probe for ``rich`` without importing it.

    ``importlib.util.find_spec`` costs microseconds where importing rich costs
    tens of milliseconds, and the plain path must stay usable on a minimal host.
    """
    try:
        return importlib.util.find_spec("rich") is not None
    except (ImportError, ValueError):  # pragma: no cover - broken installation
        return False


def _render_rich(findings: list[Finding], heading: str) -> str:
    """Render via ``rich`` into a buffer, never to stdout: reporters are pure."""
    from rich import box
    from rich.console import Console
    from rich.table import Table
    from rich.text import Text

    buffer = io.StringIO()
    colour = _colour_allowed()
    console = Console(
        file=buffer,
        width=_display_width(),
        force_terminal=colour,
        color_system="standard" if colour else None,
        highlight=False,
        soft_wrap=False,
    )
    console.print(Text(heading, style="bold"))
    console.print(Text(_summary_line(findings), style="dim"))
    console.print()
    if not findings:
        console.print(Text("No findings.", style="dim"))
        return buffer.getvalue()

    table = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False, header_style="bold")
    for index, header in enumerate(_HEADERS):
        table.add_column(header, no_wrap=index < 6, overflow="fold")
    for finding in findings:
        table.add_row(
            Text(finding.cve_id, style="bold"),
            Text(finding.severity.value, style=_COLOUR.get(finding.severity.value, "dim")),
            Text(str(finding.priority), justify="right"),
            Text("yes" if finding.kev else "no", style="bold red" if finding.kev else "dim"),
            Text(finding.status.value),
            Text(finding.confidence.value),
            Text(truncate(finding.target or "unknown", _LIMITS[6])),
            Text(truncate(finding.title or finding.summary, _LIMITS[7])),
        )
    console.print(table)
    return buffer.getvalue()


def _display_width() -> int:
    """Pick a table width that neither shreds columns nor overflows a terminal.

    The output is a string, so ``rich`` cannot measure the destination file;
    140 columns keeps piped reports readable, while an interactive terminal
    gets its real width (with a floor, because eight columns need room).
    """
    width = 140
    try:
        if sys.stdout.isatty():
            width = shutil.get_terminal_size().columns
    except (AttributeError, OSError, ValueError):  # pragma: no cover - detached stdout
        width = 140
    return max(width, 60)


def _render_plain(findings: list[Finding], heading: str) -> str:
    """Aligned plain text for hosts without ``rich`` and for NO_COLOR exports."""
    lines = [heading, _summary_line(findings), ""]
    if not findings:
        lines.append("No findings.")
        return "\n".join(lines) + "\n"

    rows = [_plain_row(finding) for finding in findings]
    widths: list[int] = []
    for index, header in enumerate(_HEADERS):
        width = max(len(header), *(len(row[index]) for row in rows))
        widths.append(min(width, _LIMITS[index]))
    lines.append(_pad(_HEADERS, widths))
    lines.append("  ".join("-" * width for width in widths))
    lines.extend(_pad(row, widths) for row in rows)
    return "\n".join(line.rstrip() for line in lines) + "\n"


def _plain_row(finding: Finding) -> tuple[str, ...]:
    values = (
        finding.cve_id,
        finding.severity.value,
        str(finding.priority),
        "yes" if finding.kev else "no",
        finding.status.value,
        finding.confidence.value,
        finding.target or "unknown",
        finding.title or finding.summary,
    )
    return tuple(truncate(value, _LIMITS[index]) for index, value in enumerate(values))


def _pad(cells: tuple[str, ...], widths: list[int]) -> str:
    return "  ".join(cell.ljust(widths[index]) for index, cell in enumerate(cells))


def _summary_line(findings: list[Finding]) -> str:
    """One line that answers "should I keep reading?" before the table."""
    total = len(findings)
    actionable = sum(1 for finding in findings if finding.is_actionable)
    kev = sum(1 for finding in findings if finding.kev)
    targets = len({finding.target for finding in findings if finding.target})
    return (
        f"{total} finding{'s' if total != 1 else ''} | "
        f"{actionable} actionable | {kev} KEV-listed | "
        f"{targets} target{'s' if targets != 1 else ''}"
    )


def _colour_allowed() -> bool:
    """Colour only when it is wanted and a human is watching.

    ``NO_COLOR`` (https://no-color.org) and ``TERM=dumb`` win over everything,
    and a piped report stays byte-clean because those files are archived,
    diffed and attached to tickets.
    """
    if "NO_COLOR" in os.environ or os.environ.get("CVERADAR_NO_COLOR"):
        return False
    if os.environ.get("TERM") == "dumb":
        return False
    try:
        return bool(sys.stdout.isatty())
    except (AttributeError, ValueError):  # pragma: no cover - detached stdout
        return False
