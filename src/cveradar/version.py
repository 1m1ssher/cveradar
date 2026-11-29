"""Vendor version parsing and range matching.

Real-world CVE ranges are messy: ``3.7.18``, ``v2.11.62``, ``1.03.B01``,
``15.03.06.48_multi_TDE01``, ``3.21.94-beta``. CPE ranges are half-open
intervals. This module normalises all of that into comparable integer tuples
and answers one question: *is this version inside that range?*

The comparison is deliberately lenient. It is a fingerprinting aid, not a
package manager: when a vendor version cannot be parsed with certainty we
prefer to report a possible match rather than silently missing a vulnerable
host.
"""

from __future__ import annotations

import re

__all__ = [
    "compare_versions",
    "is_at_least",
    "is_older_than",
    "parse_version",
    "strip_epoch",
    "version_in_range",
]

_SPLIT = re.compile(r"[.\-_+~]")
_LEADING_V = re.compile(r"^[vV](?=\d)")
_NUM = re.compile(r"\d+")


def strip_epoch(version: str) -> str:
    """Drop a Debian-style epoch prefix (``1:2.4.1`` -> ``2.4.1``)."""
    if ":" in version:
        head, _, tail = version.partition(":")
        if head.isdigit():
            return tail
    return version


def parse_version(version: str) -> tuple[int, ...]:
    """Convert an arbitrary vendor version into a comparable tuple.

    ``'v3.7.18'`` -> ``(3, 7, 18)``
    ``'1.03.B01'`` -> ``(1, 3, 1)``
    ``'15.03.06.48_multi_TDE01'`` -> ``(15, 3, 6, 48, 1)``

    Numeric runs are extracted from every component; non-numeric components
    contribute their first number if they have one. Unparseable input yields
    ``()``, which sorts below everything.
    """
    if not version:
        return ()
    text = strip_epoch(version.strip())
    text = _LEADING_V.sub("", text)
    # A trailing release-channel word is not part of the numeric ordering,
    # but keep any digits it carries ("beta2" -> 2).
    parts: list[int] = []
    for chunk in _SPLIT.split(text):
        if not chunk:
            continue
        numbers = _NUM.findall(chunk)
        if numbers:
            parts.append(int(numbers[0]))
    return tuple(parts)


def _pad(a: tuple[int, ...], b: tuple[int, ...]) -> tuple[tuple[int, ...], tuple[int, ...]]:
    width = max(len(a), len(b))
    return a + (0,) * (width - len(a)), b + (0,) * (width - len(b))


def compare_versions(left: str, right: str) -> int:
    """Return -1, 0 or 1 for ``left`` vs ``right``.

    Missing components are treated as zero, so ``3.7`` == ``3.7.0``.
    """
    a, b = _pad(parse_version(left), parse_version(right))
    if a < b:
        return -1
    if a > b:
        return 1
    return 0


def is_older_than(version: str, boundary: str) -> bool:
    """True when ``version`` is strictly older than ``boundary``."""
    return compare_versions(version, boundary) < 0


def is_at_least(version: str, boundary: str) -> bool:
    """True when ``version`` is equal to or newer than ``boundary``."""
    return compare_versions(version, boundary) >= 0


def version_in_range(
    version: str,
    *,
    start_including: str | None = None,
    start_excluding: str | None = None,
    end_including: str | None = None,
    end_excluding: str | None = None,
) -> bool:
    """Evaluate a CPE-style half-open interval.

    Any bound set to ``None`` is unbounded. An unparseable ``version`` returns
    ``False`` for bounded ranges and ``True`` when every bound is absent, which
    matches how CPE ``*`` wildcards behave.
    """
    if not version or not parse_version(version):
        return all(
            bound is None
            for bound in (start_including, start_excluding, end_including, end_excluding)
        )
    if start_including is not None and compare_versions(version, start_including) < 0:
        return False
    if start_excluding is not None and compare_versions(version, start_excluding) <= 0:
        return False
    if end_including is not None and compare_versions(version, end_including) > 0:
        return False
    return not (
        end_excluding is not None and compare_versions(version, end_excluding) >= 0
    )
