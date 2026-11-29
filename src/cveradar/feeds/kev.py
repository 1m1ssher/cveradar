"""CISA Known Exploited Vulnerabilities feed.

KEV is the strongest signal in the whole toolkit: it is the difference between
"this could hurt" and "this is hurting someone right now". The feed itself is a
single monolithic JSON document, which drives two design choices here:

* the download is cached on disk and reused for 24 hours, so normal operation
  costs one request per day rather than one per CVE;
* a stale cache is preferred over an exception when the download fails, because
  a day-old KEV list still correctly flags almost every exploited CVE, while an
  empty list would silently demote all of them.

CISA publishes ``knownRansomwareCampaignUse`` as the strings ``"Known"`` and
``"Unknown"`` rather than booleans, so the mapping happens at parse time and
callers only ever see a real ``bool``.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any, ClassVar

from ..models import Cve
from ..util import DEFAULT_MAX_BODY, HttpClient, HttpError, HttpxClient

__all__ = ["KevCatalog", "KevEntry"]

_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)

#: ``cveradar.util.HttpxClient`` clips response bodies at 64 KiB. The KEV
#: catalog is currently a few megabytes, so a truncated body is expected when
#: the shared transport is used and must be recovered from.
_TRANSPORT_TEXT_LIMIT = DEFAULT_MAX_BODY


@dataclass(frozen=True)
class KevEntry:
    """One row of the CISA catalog, normalised to Python types."""

    cve_id: str
    vendor: str
    product: str
    name: str
    date_added: str | None = None
    due_date: date | None = None
    ransomware: bool = False
    required_action: str | None = None
    notes: str | None = None


def _as_str(value: Any) -> str | None:
    """Return a stripped non-empty string, else ``None``."""
    if isinstance(value, str):
        stripped = value.strip()
        return stripped or None
    return None


def _as_date(value: Any) -> date | None:
    """Parse CISA's ``YYYY-MM-DD`` dates, tolerating blanks and junk."""
    text = _as_str(value)
    if text is None:
        return None
    try:
        return date.fromisoformat(text)
    except ValueError:
        return None


def _default_path() -> Path:
    """``$CVERADAR_CACHE/kev.json`` or ``~/.cache/cveradar/kev.json``."""
    configured = _as_str(os.environ.get("CVERADAR_CACHE"))
    root = Path(configured).expanduser() if configured else Path.home() / ".cache" / "cveradar"
    return root / "kev.json"


def _entry_from_record(record: dict[str, Any]) -> KevEntry | None:
    """Map one ``vulnerabilities[]`` record, or ``None`` if it has no CVE id."""
    cve_id = _as_str(record.get("cveID"))
    if cve_id is None:
        return None
    ransomware = (_as_str(record.get("knownRansomwareCampaignUse")) or "").lower() == "known"
    return KevEntry(
        cve_id=cve_id.upper(),
        vendor=_as_str(record.get("vendorProject")) or "",
        product=_as_str(record.get("product")) or "",
        name=_as_str(record.get("vulnerabilityName")) or "",
        date_added=_as_str(record.get("dateAdded")),
        due_date=_as_date(record.get("dueDate")),
        ransomware=ransomware,
        required_action=_as_str(record.get("requiredAction")),
        notes=_as_str(record.get("notes")),
    )


def _catalog_from_payload(payload: Any) -> dict[str, KevEntry]:
    """Build the id -> entry index from a decoded catalog document."""
    if not isinstance(payload, dict):
        raise HttpError("CISA KEV payload is not a JSON object")
    records = payload.get("vulnerabilities")
    if not isinstance(records, list):
        raise HttpError("CISA KEV payload has no 'vulnerabilities' list")
    catalog: dict[str, KevEntry] = {}
    for record in records:
        if not isinstance(record, dict):
            continue
        entry = _entry_from_record(record)
        if entry is not None:
            catalog[entry.cve_id] = entry
    return catalog


class KevCatalog:
    """Lazy, cached view of the CISA KEV catalog.

    ``load`` is the only method that may touch the network; ``get`` and
    ``enrich`` reuse the in-memory index. The cache file is deliberately written
    atomically so two concurrent refreshes cannot leave a half-written catalog
    behind for the next process to parse.
    """

    URL: ClassVar[str] = _KEV_URL

    def __init__(
        self,
        *,
        path: Path | None = None,
        http: HttpClient | None = None,
        max_age_hours: float = 24.0,
    ) -> None:
        self.path = Path(path).expanduser() if path is not None else _default_path()
        # Streaming is only safe when the transport is the real httpx wrapper:
        # a test double that returns a clipped body must fail loudly instead of
        # reaching the network from inside an offline test.
        self._real_transport = http is None or isinstance(http, HttpxClient)
        self.http: HttpClient = http or HttpxClient()
        self.max_age_hours = max_age_hours
        self._catalog: dict[str, KevEntry] | None = None

    # -- public API -----------------------------------------------------
    def load(self, *, refresh: bool = False) -> dict[str, KevEntry]:
        """Return the id-indexed catalog, downloading only when necessary.

        ``refresh=True`` ignores both the in-memory index and the age check, but
        still falls back to a cached copy if the download fails: a stale
        exploited-in-the-wild flag is far less dangerous than dropping it.
        """
        if self._catalog is not None and not refresh:
            return dict(self._catalog)
        if not refresh and self._is_fresh():
            cached = self._read_cache()
            if cached is not None:
                self._catalog = cached
                return dict(cached)
        try:
            catalog, text = self._download()
        except HttpError:
            fallback = self._read_cache()
            if fallback is None and self._catalog is not None:
                fallback = self._catalog
            if fallback is None:
                raise
            self._catalog = fallback
            return dict(fallback)
        self._write_cache(text)
        self._catalog = catalog
        return dict(catalog)

    def get(self, cve_id: str) -> KevEntry | None:
        """Look up one CVE, loading the catalog on first use."""
        normalized = _as_str(cve_id)
        if normalized is None:
            return None
        return self.load().get(normalized.upper())

    def enrich(self, cves: list[Cve]) -> list[Cve]:
        """Set ``kev`` and ``kev_due_date`` on every CVE, in place.

        Absence from the catalog is authoritative, so a CVE that is no longer
        listed is reset to ``kev=False``. That keeps repeated enrichments
        idempotent instead of leaving a stale flag on a record.
        """
        catalog = self.load()
        for cve in cves:
            entry = catalog.get(cve.id.strip().upper()) if cve.id else None
            if entry is None:
                cve.kev = False
                cve.kev_due_date = None
                continue
            cve.kev = True
            cve.kev_due_date = entry.due_date
        return cves

    # -- cache ----------------------------------------------------------
    def _is_fresh(self) -> bool:
        if self.max_age_hours <= 0:
            return False
        try:
            age_seconds = time.time() - self.path.stat().st_mtime
        except OSError:
            return False
        return age_seconds <= self.max_age_hours * 3600.0

    def _read_cache(self) -> dict[str, KevEntry] | None:
        """Read the cached catalog; any filesystem or format problem is a miss."""
        try:
            text = self.path.read_text(encoding="utf-8")
        except OSError:
            return None
        try:
            payload: Any = json.loads(text)
        except ValueError:
            return None
        try:
            return _catalog_from_payload(payload)
        except HttpError:
            return None

    def _write_cache(self, text: str) -> None:
        """Persist the raw catalog; caching is an optimisation, never fatal."""
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self.path.with_name(f"{self.path.name}.{os.getpid()}.tmp")
            temporary.write_text(text, encoding="utf-8")
            temporary.replace(self.path)
        except OSError:
            return

    # -- download -------------------------------------------------------
    def _download(self) -> tuple[dict[str, KevEntry], str]:
        """Fetch and decode the live catalog, returning it with its raw text."""
        response = self.http.request(
            "GET",
            self.URL,
            headers={"Accept": "application/json"},
            timeout=60.0,
            follow_redirects=True,
        )
        if response.status_code != 200:
            raise HttpError(f"CISA KEV download failed with HTTP {response.status_code}")

        text = response.text
        try:
            payload: Any = json.loads(text)
        except ValueError as exc:
            if len(text) < _TRANSPORT_TEXT_LIMIT:
                raise HttpError("CISA KEV returned a non-JSON body") from exc
            if not self._real_transport:
                raise HttpError(
                    "the injected HttpClient truncated the KEV catalog at 64 KiB; "
                    "return the complete body from your stub"
                ) from exc
            # The default transport cannot represent this document, so read it
            # with a streaming client instead of failing every refresh.
            text = self._download_untruncated()
            try:
                payload = json.loads(text)
            except ValueError as retry_exc:
                raise HttpError("CISA KEV returned a non-JSON body") from retry_exc
        return _catalog_from_payload(payload), text

    def _download_untruncated(self) -> str:
        """Download the full catalog with ``httpx``, bypassing the 64 KiB clip.

        This is the one place in the feeds package that talks to ``httpx``
        directly. It exists only because the shared ``HttpClient`` wrapper caps
        response bodies, and the KEV feed has no pagination or partial-read
        alternative.
        """
        try:
            import httpx
        except ImportError as exc:  # pragma: no cover - declared dependency
            raise HttpError("httpx is required to download the KEV catalog") from exc
        try:
            with httpx.Client(follow_redirects=True, timeout=60.0) as client:
                response = client.get(self.URL, headers={"Accept": "application/json"})
                response.raise_for_status()
                return response.text
        except Exception as exc:  # normalise every httpx failure to HttpError
            raise HttpError(f"CISA KEV download failed: {exc}") from exc
