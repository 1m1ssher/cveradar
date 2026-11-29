"""FIRST.org EPSS feed.

EPSS supplies the probability that a CVE will be exploited in the next thirty
days. It is a *probability*, not a verdict: 0.9 on an obscure plugin nobody runs
still outranks 0.05 on an internet-facing gateway. The score enters
``Cve.priority`` with a 25-point weight, between raw CVSS impact and the 35-point
KEV fact.

Two properties of the public API shape this module:

* it accepts a comma-separated ``cve`` parameter, so requests are batched;
* it omits unknown CVEs from ``data`` instead of erroring, so "no score" is a
  normal, silent outcome.

Numeric fields arrive as JSON strings (``"0.0100"``), which is why every value
is cast explicitly rather than trusted.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any, ClassVar

from ..models import Cve
from ..util import HttpClient, HttpError, HttpxClient

__all__ = ["EpssClient", "EpssScore"]

_EPSS_URL = "https://api.first.org/data/v1/epss"

#: The API caps a single response; asking for exactly what we requested keeps
#: the first page from silently dropping the tail of a large chunk.
_MAX_BATCH = 1000


@dataclass(frozen=True)
class EpssScore:
    """One EPSS observation."""

    cve: str
    epss: float
    percentile: float
    date: str | None = None


def _as_str(value: Any) -> str | None:
    if isinstance(value, str):
        stripped = value.strip()
        return stripped or None
    return None


def _as_float(value: Any) -> float | None:
    """Cast EPSS's string numbers, including ints and ``"0.0"``."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


def _normalise_ids(cve_ids: list[str]) -> list[str]:
    """Uppercase, strip and deduplicate while preserving caller order."""
    ordered: list[str] = []
    seen: set[str] = set()
    for raw in cve_ids:
        normalized = _as_str(raw)
        if normalized is None:
            continue
        upper = normalized.upper()
        if upper in seen:
            continue
        seen.add(upper)
        ordered.append(upper)
    return ordered


def _chunks(values: list[str], size: int) -> Iterator[list[str]]:
    for offset in range(0, len(values), size):
        yield values[offset : offset + size]


class EpssClient:
    """Batch client for the FIRST EPSS API."""

    URL: ClassVar[str] = _EPSS_URL

    def __init__(self, *, http: HttpClient | None = None, batch: int = 100) -> None:
        if batch < 1:
            raise ValueError("batch must be at least 1")
        if batch > _MAX_BATCH:
            raise ValueError(f"batch must be at most {_MAX_BATCH}")
        self.http: HttpClient = http or HttpxClient()
        self.batch = batch

    def score(self, cve_ids: list[str]) -> dict[str, EpssScore]:
        """Return scores for the CVEs the API knows about.

        Unknown ids are simply absent from the result: callers look up by id and
        treat a miss as "no estimate", which is exactly what EPSS means for an
        unscored CVE. A 404 from the API is treated the same way because some
        query forms report unknown-only input that way.
        """
        result: dict[str, EpssScore] = {}
        ids = _normalise_ids(cve_ids)
        for chunk in _chunks(ids, self.batch):
            params = {"cve": ",".join(chunk), "limit": str(len(chunk))}
            response = self.http.request(
                "GET",
                self.URL,
                headers={"Accept": "application/json"},
                params=params,
                timeout=30.0,
                follow_redirects=True,
            )
            if response.status_code == 404:
                continue
            if response.status_code != 200:
                raise HttpError(f"FIRST EPSS returned HTTP {response.status_code}")
            try:
                payload: Any = json.loads(response.text)
            except ValueError as exc:
                raise HttpError("FIRST EPSS returned a non-JSON body") from exc
            data = payload.get("data") if isinstance(payload, dict) else None
            if not isinstance(data, list):
                continue
            for record in data:
                if not isinstance(record, dict):
                    continue
                cve_id = _as_str(record.get("cve"))
                epss = _as_float(record.get("epss"))
                if cve_id is None or epss is None:
                    continue
                percentile = _as_float(record.get("percentile"))
                result[cve_id.upper()] = EpssScore(
                    cve=cve_id.upper(),
                    epss=epss,
                    percentile=percentile if percentile is not None else 0.0,
                    date=_as_str(record.get("date")),
                )
        return result

    def enrich(self, cves: list[Cve]) -> list[Cve]:
        """Set ``epss`` and ``epss_percentile`` on every scored CVE, in place.

        CVEs without an estimate are left untouched rather than zeroed: EPSS
        does not publish a score for every CVE, and ``None`` honestly means
        "unknown" while ``0.0`` would claim "almost certainly not exploited".
        """
        if not cves:
            return cves
        scores = self.score([cve.id for cve in cves if cve.id])
        for cve in cves:
            found = scores.get(cve.id.strip().upper()) if cve.id else None
            if found is None:
                continue
            cve.epss = found.epss
            cve.epss_percentile = found.percentile
        return cves
