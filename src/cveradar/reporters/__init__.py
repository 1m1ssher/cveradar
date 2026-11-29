"""Report dispatcher.

Every reporter is a pure function over a list of
:class:`~cveradar.models.Finding`. Keeping the dispatch table here means the
CLI never grows a format-specific branch and a new output format is a one-line
registration instead of a scattered edit.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Final

from ..models import Finding
from . import console, json_report, markdown, sarif

__all__ = ["FORMATS", "available", "render"]

#: Accepted format names in help-text order (cheapest to richest).
FORMATS: Final[tuple[str, ...]] = ("console", "json", "sarif", "markdown")

_RENDERERS: Final[dict[str, Callable[..., str]]] = {
    "console": console.render,
    "json": json_report.render,
    "sarif": sarif.render,
    "markdown": markdown.render,
}


def available() -> list[str]:
    """Return the format names :func:`render` accepts.

    The CLI feeds this into ``argparse`` choices, so a typo is a usage error
    instead of a stack trace deep inside a reporter.
    """
    return list(FORMATS)


def render(
    findings: list[Finding],
    fmt: str,
    *,
    title: str | None = None,
    indent: int = 2,
) -> str:
    """Render ``findings`` in ``fmt`` and return the document as text.

    Dispatch is case-insensitive and whitespace-tolerant because format names
    arrive from shell scripts and CI variables. An unknown name raises
    :class:`ValueError` with the valid choices rather than silently falling
    back, since a typo should never publish an empty report.
    """
    key = fmt.strip().lower()
    renderer = _RENDERERS.get(key)
    if renderer is None:
        choices = ", ".join(FORMATS)
        raise ValueError(f"unknown report format {fmt!r}; choose one of: {choices}")
    return renderer(findings, title=title, indent=indent)
