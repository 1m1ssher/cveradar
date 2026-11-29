"""NVD 2.0 client and record parser.

NVD is the canonical source of CVSS scores and CPE ranges, and it is also the
most fragile feed in the pipeline: it rate-limits anonymous callers to five
requests per thirty seconds, answers 403/429/503 under load, and refuses date
ranges wider than 120 days. Everything in this module exists to turn those
constraints into slow-but-reliable behaviour instead of surprise failures:

* one request at a time with a monotonic-clock minimum interval;
* bounded retries that honour ``Retry-After``;
* a best-effort on-disk cache so a repeated ``cveradar cve`` costs nothing;
* date windows split into 120-day slices, newest first;
* adaptive page sizes, because the shared ``HttpClient`` truncates response
  text at 64 KiB and a 2000-record page is far larger than that.

``parse_cve`` is deliberately total: missing or malformed optional sections
produce empty lists rather than exceptions. A single odd record must never
abort a refresh that would otherwise have produced hundreds of usable CVEs.
Only a payload without an ``id`` is rejected, because an unnamed CVE cannot be
stored or matched against a detector.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import urlencode

from ..models import CpeMatch, Cve, CvssScore
from ..util import DEFAULT_MAX_BODY, HttpClient, HttpError, HttpResponse, HttpxClient

__all__ = ["NvdClient", "parse_cve"]

#: NVD 2.0 CVE endpoint.
_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

#: Canonical CVE identifier shape (year plus at least four sequence digits).
_CVE_ID_RE = re.compile(r"CVE-\d{4}-\d{4,}")

#: The transport wrapper keeps only the first ``DEFAULT_MAX_BODY`` bytes of a
#: response. Feeds need the whole body, so a document that hits the ceiling is
#: treated as truncated and re-requested in smaller pages instead of being
#: half-parsed.
_TRANSPORT_TEXT_LIMIT = DEFAULT_MAX_BODY

#: NVD refuses publication-date ranges longer than 120 consecutive days.
_MAX_WINDOW_DAYS = 120

#: NVD's documented maximum page size.
_MAX_PAGE_SIZE = 2000

#: Small enough that a page of records fits inside the transport cap.
_MIN_PAGE_SIZE = 25

#: Statuses that indicate a transient NVD-side problem worth retrying.
_RETRY_STATUSES = frozenset({403, 429, 503})

#: Retries *after* the initial attempt.
_MAX_RETRIES = 3

#: Ceiling for a single backoff sleep. A server may ask for minutes; blocking a
#: CLI that long is worse than failing with a clear error.
_MAX_RETRY_SLEEP = 60.0

_CACHE_TTL_SECONDS = 24 * 60 * 60

_METRIC_VERSIONS: dict[str, str] = {
    "cvssMetricV40": "4.0",
    "cvssMetricV31": "3.1",
    "cvssMetricV30": "3.0",
    "cvssMetricV2": "2.0",
}

_ALLOWED_SEVERITIES = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW"})

# Long fractions of a second are valid ISO-8601 but ``datetime.fromisoformat``
# on Python 3.10 accepts at most six digits. NVD emits three, but be defensive.
_LONG_FRACTION = re.compile(r"(\.\d{6})\d+")
_COMPACT_OFFSET = re.compile(r"([+-]\d{2})(\d{2})$")
_CWE = re.compile(r"CWE-\d+", re.IGNORECASE)


class _ResponseTruncated(RuntimeError):
    """Internal signal that the transport cut a body short."""


def _as_str(value: Any) -> str | None:
    """Return ``value`` when it is a non-empty string, else ``None``."""
    if isinstance(value, str):
        stripped = value.strip()
        return stripped or None
    return None


def _as_float(value: Any) -> float | None:
    """Coerce NVD's numeric-or-string scores without raising on junk."""
    if isinstance(value, bool):  # bool is an int, but never a score
        return None
    if isinstance(value, int | float):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


def _parse_timestamp(value: Any) -> datetime | None:
    """Parse an NVD timestamp into an aware UTC datetime.

    NVD normally emits naive timestamps (``2026-11-26T14:15:00.000``) but the
    API documentation and fixtures sometimes use a trailing ``Z``. Python 3.11
    accepts ``Z`` directly; 3.10 does not, so the suffix is normalised here and
    naive values are interpreted as UTC. Unparseable values become ``None``:
    losing a timestamp is cheaper than losing the CVE.
    """
    text = _as_str(value)
    if text is None:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    text = _LONG_FRACTION.sub(r"\1", text)
    text = _COMPACT_OFFSET.sub(r"\1:\2", text)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    # Normalise every offset to UTC so the stored ``published`` text sorts
    # chronologically even if a future NVD response carries a local offset.
    return parsed.astimezone(timezone.utc)


def _english_description(payload: dict[str, Any]) -> str:
    """Pick the English description, falling back to the first usable entry."""
    descriptions = payload.get("descriptions")
    if not isinstance(descriptions, list):
        return ""
    fallback = ""
    for item in descriptions:
        if not isinstance(item, dict):
            continue
        value = _as_str(item.get("value"))
        if value is None:
            continue
        if item.get("lang") == "en":
            return value
        if not fallback:
            fallback = value
    return fallback


def _parse_metrics(payload: dict[str, Any]) -> list[CvssScore]:
    """Collect one score per CVSS version, preferring the NVD-primary entry.

    A CVE often carries both a CNA score and an NVD score for the same version.
    Keeping both would be noise, and keeping the CNA one would disagree with the
    number most analysts see on nvd.nist.gov, so the primary (NVD) entry wins
    when present. The model itself reduces the list to the highest score.
    """
    metrics = payload.get("metrics")
    if not isinstance(metrics, dict):
        return []
    scores: list[CvssScore] = []
    for metric_key, fallback_version in _METRIC_VERSIONS.items():
        entries = metrics.get(metric_key)
        if not isinstance(entries, list):
            continue
        primary: CvssScore | None = None
        secondary: CvssScore | None = None
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            data = entry.get("cvssData")
            if not isinstance(data, dict):
                continue
            base_score = _as_float(data.get("baseScore"))
            if base_score is None:
                continue
            version = _as_str(data.get("version")) or fallback_version
            candidate = CvssScore(
                version=version,
                base_score=base_score,
                vector=_as_str(data.get("vectorString")),
                source=_as_str(entry.get("source")),
            )
            if str(entry.get("type", "")).lower() == "primary":
                primary = candidate
            elif secondary is None:
                secondary = candidate
        chosen = primary or secondary
        if chosen is not None:
            scores.append(chosen)
    return scores


def _parse_cwes(payload: dict[str, Any]) -> list[str]:
    """Extract CWE identifiers from ``weaknesses`` in first-seen order.

    NVD also uses non-CWE placeholders such as ``NVD-CWE-Other``; those carry no
    actionable classification and are dropped by the numeric pattern.
    """
    weaknesses = payload.get("weaknesses")
    if not isinstance(weaknesses, list):
        return []
    found: list[str] = []
    seen: set[str] = set()
    for weakness in weaknesses:
        if not isinstance(weakness, dict):
            continue
        descriptions = weakness.get("description")
        if not isinstance(descriptions, list):
            continue
        for description in descriptions:
            if not isinstance(description, dict):
                continue
            value = description.get("value")
            if not isinstance(value, str):
                continue
            for match in _CWE.findall(value):
                cwe = match.upper()
                if cwe not in seen:
                    seen.add(cwe)
                    found.append(cwe)
    return found


def _iter_nodes(nodes: list[Any], depth: int = 0) -> list[dict[str, Any]]:
    """Flatten a configuration node tree, including nested ``children``.

    NVD expresses AND-trees by nesting nodes under ``children``. Ignoring those
    would silently drop the version ranges of every compound configuration, so
    the tree is walked iteratively and bounded to avoid a pathological payload.
    """
    if depth > 16:
        return []
    flattened: list[dict[str, Any]] = []
    for node in nodes:
        if not isinstance(node, dict):
            continue
        flattened.append(node)
        children = node.get("children")
        if isinstance(children, list):
            flattened.extend(_iter_nodes(children, depth + 1))
    return flattened


def _parse_cpes(payload: dict[str, Any]) -> list[CpeMatch]:
    """Collect every CPE range from ``configurations`` without duplicates."""
    configurations = payload.get("configurations")
    if not isinstance(configurations, list):
        return []
    matches: list[CpeMatch] = []
    seen: set[tuple[Any, ...]] = set()
    for configuration in configurations:
        if not isinstance(configuration, dict):
            continue
        nodes = configuration.get("nodes")
        if not isinstance(nodes, list):
            continue
        for node in _iter_nodes(nodes):
            raw_matches = node.get("cpeMatch")
            if not isinstance(raw_matches, list):
                continue
            for raw in raw_matches:
                if not isinstance(raw, dict):
                    continue
                criteria = _as_str(raw.get("criteria"))
                if criteria is None:
                    continue
                cpe = CpeMatch(
                    criteria=criteria,
                    vulnerable=bool(raw.get("vulnerable", True)),
                    version_start_including=_as_str(raw.get("versionStartIncluding")),
                    version_start_excluding=_as_str(raw.get("versionStartExcluding")),
                    version_end_including=_as_str(raw.get("versionEndIncluding")),
                    version_end_excluding=_as_str(raw.get("versionEndExcluding")),
                )
                key = (
                    cpe.criteria,
                    cpe.vulnerable,
                    cpe.version_start_including,
                    cpe.version_start_excluding,
                    cpe.version_end_including,
                    cpe.version_end_excluding,
                )
                if key in seen:
                    continue
                seen.add(key)
                matches.append(cpe)
    return matches


def _parse_references(payload: dict[str, Any]) -> list[str]:
    """Collect reference URLs in first-seen order, skipping blanks."""
    references = payload.get("references")
    if not isinstance(references, list):
        return []
    urls: list[str] = []
    seen: set[str] = set()
    for reference in references:
        if not isinstance(reference, dict):
            continue
        url = _as_str(reference.get("url"))
        if url is None or url in seen:
            continue
        seen.add(url)
        urls.append(url)
    return urls


def parse_cve(payload: dict[str, Any]) -> Cve:
    """Convert one ``vulnerabilities[i].cve`` object into a :class:`Cve`.

    The wrapper object is accepted as a convenience because callers frequently
    have the full vulnerability envelope at hand. Only ``id`` is mandatory; every
    other section is treated as optional so that a partially populated NVD
    record still yields a usable, storable CVE.
    """
    if not isinstance(payload, dict):
        raise TypeError("NVD payload must be a JSON object")
    if not _as_str(payload.get("id")) and isinstance(payload.get("cve"), dict):
        payload = payload["cve"]
    cve_id = _as_str(payload.get("id"))
    if cve_id is None:
        raise ValueError("NVD payload is missing a non-empty 'id'")
    return Cve(
        id=cve_id.upper(),
        description=_english_description(payload),
        published=_parse_timestamp(payload.get("published")),
        last_modified=_parse_timestamp(payload.get("lastModified")),
        status=_as_str(payload.get("vulnStatus")),
        scores=_parse_metrics(payload),
        cwes=_parse_cwes(payload),
        cpes=_parse_cpes(payload),
        references=_parse_references(payload),
    )


def _default_cache_dir() -> Path:
    """``$CVERADAR_CACHE/nvd`` or ``~/.cache/cveradar/nvd``."""
    configured = _as_str(os.environ.get("CVERADAR_CACHE"))
    root = Path(configured).expanduser() if configured else Path.home() / ".cache" / "cveradar"
    return root / "nvd"


def _normalise_severity(severity: str | None) -> str | None:
    """Validate an NVD severity filter, returning the API's expected casing."""
    if severity is None:
        return None
    value = severity.strip().upper()
    if not value:
        return None
    if value not in _ALLOWED_SEVERITIES:
        allowed = ", ".join(sorted(_ALLOWED_SEVERITIES))
        raise ValueError(f"unsupported severity {severity!r}; expected one of {allowed}")
    return value


def _nvd_time(moment: datetime) -> str:
    """Format a timestamp exactly as NVD's ``pubStartDate`` expects."""
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000")


def _date_windows(start: datetime, end: datetime) -> list[tuple[datetime, datetime]]:
    """Split a publication window into NVD-legal slices, newest first.

    Newest-first matters: the common query is "what was published in the last
    month", and when a limit is set the freshest *window* should be the one that
    consumes the budget. Adjacent slices share their boundary instant; duplicate
    ids are removed by the caller, so a record published exactly on a boundary
    is never lost.
    """
    if end <= start:
        return [(start, end)]
    windows: list[tuple[datetime, datetime]] = []
    cursor = start
    while cursor < end:
        following = min(cursor + timedelta(days=_MAX_WINDOW_DAYS), end)
        windows.append((cursor, following))
        cursor = following
    windows.reverse()
    return windows


class NvdClient:
    """Throttled, cached, retrying reader for the NVD 2.0 API.

    An anonymous caller is allowed five requests per thirty seconds, i.e. one
    every six seconds. ``min_interval`` is public so an operator (or a test) can
    relax it deliberately; it is otherwise derived from whether an API key is
    configured.
    """

    BASE: ClassVar[str] = _BASE_URL
    MIN_INTERVAL_ANONYMOUS: ClassVar[float] = 6.0
    MIN_INTERVAL_KEYED: ClassVar[float] = 0.6
    CACHE_TTL_SECONDS: ClassVar[float] = float(_CACHE_TTL_SECONDS)

    def __init__(
        self,
        *,
        api_key: str | None = None,
        timeout: float = 30.0,
        http: HttpClient | None = None,
        cache_dir: Path | None = None,
    ) -> None:
        raw_key = api_key if api_key is not None else os.environ.get("NVD_API_KEY")
        cleaned = raw_key.strip() if raw_key else ""
        self.api_key: str | None = cleaned or None
        self.timeout = timeout
        self.http: HttpClient = http or HttpxClient()
        self.cache_dir = Path(cache_dir).expanduser() if cache_dir is not None else _default_cache_dir()
        self.min_interval = (
            self.MIN_INTERVAL_KEYED if self.api_key is not None else self.MIN_INTERVAL_ANONYMOUS
        )
        self._last_request: float | None = None

    # -- public API -----------------------------------------------------
    def fetch(self, cve_id: str) -> Cve:
        """Fetch one CVE, or raise ``KeyError`` when NVD does not know it.

        ``KeyError`` is the contract's way of saying "not found": a missing CVE
        is a normal answer for a scanner, not a transport fault, and callers
        should be able to distinguish it from an outage.
        """
        normalized = self._normalise_id(cve_id)
        try:
            payload = self._get_json(self.BASE, {"cveId": normalized}, missing_ok=True)
        except _ResponseTruncated as exc:
            raise HttpError(
                f"NVD record {normalized} exceeds the HTTP transport's 64 KiB text limit"
            ) from exc
        if payload is None:
            raise KeyError(f"{normalized} not found in NVD")
        vulnerabilities = payload.get("vulnerabilities")
        entries = vulnerabilities if isinstance(vulnerabilities, list) else []
        if not entries:
            raise KeyError(f"{normalized} not found in NVD (no vulnerabilities returned)")
        first = entries[0]
        cve_payload = first.get("cve") if isinstance(first, dict) else None
        if not isinstance(cve_payload, dict):
            raise KeyError(f"{normalized} not found in NVD (malformed response envelope)")
        return parse_cve(cve_payload)

    def search(
        self,
        *,
        severity: str | None = "CRITICAL",
        days: int = 30,
        keyword: str | None = None,
        limit: int | None = None,
    ) -> list[Cve]:
        """Search CVEs published in the last ``days`` days.

        Publication windows are queried newest first, so a ``limit`` spends its
        budget on the most recent window rather than walking history from the
        beginning. Results are deduplicated by id because adjacent windows share
        their boundary instant. A non-positive ``limit`` returns nothing without
        touching the network, which keeps callers free of special cases.
        """
        if days <= 0:
            raise ValueError("days must be a positive number of days")
        if limit is not None and limit <= 0:
            return []
        severity_filter = _normalise_severity(severity)
        keyword_filter = _as_str(keyword)

        end = datetime.now(timezone.utc)
        start = end - timedelta(days=days)

        results: list[Cve] = []
        seen: set[str] = set()
        page_size = _MAX_PAGE_SIZE
        for window_start, window_end in _date_windows(start, end):
            if limit is not None and len(results) >= limit:
                break
            params = {
                "pubStartDate": _nvd_time(window_start),
                "pubEndDate": _nvd_time(window_end),
            }
            if severity_filter is not None:
                params["cvssV3Severity"] = severity_filter
            if keyword_filter is not None:
                params["keywordSearch"] = keyword_filter
            page_size = self._collect_window(
                params,
                results=results,
                seen=seen,
                limit=limit,
                page_size=page_size,
            )
        return results

    # -- pagination -----------------------------------------------------
    def _collect_window(
        self,
        base_params: dict[str, str],
        *,
        results: list[Cve],
        seen: set[str],
        limit: int | None,
        page_size: int,
    ) -> int:
        """Append one publication window's CVEs to ``results``.

        ``results`` and ``seen`` are shared with the caller across windows so a
        record published exactly on a window boundary is counted once and does
        not consume a slot under ``limit`` that a new record could have used.
        Returns the page size that worked, letting one truncation adaptation pay
        off for the rest of the search.

        If the transport truncates a page, halving it and retrying the same
        ``startIndex`` is the only way to make progress without changing any
        parameter the caller controls.
        """
        start_index = 0
        total: int | None = None
        last_page_ids: set[str] | None = None

        while True:
            if limit is not None and len(results) >= limit:
                break
            params = dict(base_params)
            params["startIndex"] = str(start_index)
            params["resultsPerPage"] = str(page_size)
            try:
                payload = self._get_json(self.BASE, params)
            except _ResponseTruncated:
                if page_size <= _MIN_PAGE_SIZE:
                    raise HttpError(
                        "NVD response exceeds the HTTP transport's 64 KiB text limit "
                        f"even at {page_size} results per page"
                    ) from None
                page_size = max(_MIN_PAGE_SIZE, page_size // 2)
                continue
            if payload is None:
                raise HttpError(
                    "NVD rejected the search with HTTP 404; check the date range and filters"
                )

            raw_total = payload.get("totalResults")
            if isinstance(raw_total, int):
                total = raw_total
            vulnerabilities = payload.get("vulnerabilities")
            entries = vulnerabilities if isinstance(vulnerabilities, list) else []
            if not entries:
                break

            page_ids: set[str] = set()
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                cve_payload = entry.get("cve")
                if not isinstance(cve_payload, dict):
                    continue
                try:
                    cve = parse_cve(cve_payload)
                except (KeyError, TypeError, ValueError):
                    # One broken record must not lose the whole page.
                    continue
                if cve.id in seen:
                    continue
                if limit is not None and len(results) >= limit:
                    break
                seen.add(cve.id)
                page_ids.add(cve.id)
                results.append(cve)

            if page_ids and page_ids == last_page_ids:
                # The server is ignoring startIndex; fetch the same page forever
                # otherwise.
                break
            if not page_ids and last_page_ids is not None:
                break
            last_page_ids = page_ids
            start_index += len(entries)
            if total is not None and start_index >= total:
                break
        return page_size

    # -- transport ------------------------------------------------------
    def _throttle(self) -> None:
        """Sleep until the minimum interval since the previous request has passed."""
        if self.min_interval <= 0:
            self._last_request = time.monotonic()
            return
        now = time.monotonic()
        if self._last_request is not None:
            wait = self.min_interval - (now - self._last_request)
            if wait > 0:
                time.sleep(wait)
        self._last_request = time.monotonic()

    @staticmethod
    def _backoff(attempt: int) -> float:
        """Exponential backoff (1s, 2s, 4s, ...) capped for CLI sanity."""
        return min(2.0**attempt, 30.0)

    def _retry_delay(self, response: HttpResponse, attempt: int) -> float:
        """Honour ``Retry-After`` in either seconds or HTTP-date form."""
        raw = response.header("Retry-After")
        seconds: float | None = None
        if raw:
            text = raw.strip()
            try:
                seconds = float(text)
            except ValueError:
                try:
                    when = parsedate_to_datetime(text)
                except (TypeError, ValueError):
                    when = None
                if when is not None:
                    if when.tzinfo is None:
                        when = when.replace(tzinfo=timezone.utc)
                    seconds = (when - datetime.now(timezone.utc)).total_seconds()
        if seconds is None or seconds < 0:
            return self._backoff(attempt)
        return min(seconds, _MAX_RETRY_SLEEP)

    def _send(self, url: str, params: dict[str, str]) -> HttpResponse:
        """Perform one logical request, retrying transient NVD failures."""
        headers = {"Accept": "application/json"}
        if self.api_key is not None:
            headers["apiKey"] = self.api_key
        last_message = ""
        for attempt in range(_MAX_RETRIES + 1):
            self._throttle()
            try:
                response = self.http.request(
                    "GET",
                    url,
                    headers=headers,
                    params=params,
                    timeout=self.timeout,
                    follow_redirects=True,
                )
            except HttpError as exc:
                last_message = str(exc)
                if attempt >= _MAX_RETRIES:
                    break
                time.sleep(self._backoff(attempt))
                continue
            if response.status_code in (200, 404):
                return response
            if response.status_code in _RETRY_STATUSES and attempt < _MAX_RETRIES:
                last_message = f"HTTP {response.status_code}"
                time.sleep(self._retry_delay(response, attempt))
                continue
            raise HttpError(f"NVD request to {url} failed with HTTP {response.status_code}")
        raise HttpError(
            f"NVD request to {url} failed after {_MAX_RETRIES + 1} attempts: "
            f"{last_message or 'no response'}"
        )

    # -- cache ----------------------------------------------------------
    @staticmethod
    def _request_key(url: str, params: dict[str, str]) -> str:
        """Canonical cache key: stable ordering so equal queries share entries."""
        return f"{url}?{urlencode(sorted(params.items()))}"

    def _cache_file(self, key: str) -> Path:
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return self.cache_dir / f"{digest}.json"

    def _read_cache(self, key: str) -> dict[str, Any] | None:
        """Return a fresh cached body, or ``None`` on miss/corruption.

        Every filesystem problem is swallowed on purpose: the cache is an
        optimisation, and a read-only home directory must not stop a scan.
        """
        try:
            path = self._cache_file(key)
            if not path.is_file():
                return None
            if time.time() - path.stat().st_mtime > self.CACHE_TTL_SECONDS:
                return None
            envelope: Any = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(envelope, dict):
                return None
            if envelope.get("key") != key:  # hash collision or foreign file
                return None
            data = envelope.get("data")
            if isinstance(data, dict):
                return data
            return None
        except (OSError, ValueError):
            return None

    def _write_cache(self, key: str, data: dict[str, Any]) -> None:
        """Persist a parsed response, never raising if the disk says no."""
        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            path = self._cache_file(key)
            temporary = path.with_name(f"{path.name}.{os.getpid()}.tmp")
            envelope = {"key": key, "saved_at": time.time(), "data": data}
            temporary.write_text(json.dumps(envelope, ensure_ascii=False), encoding="utf-8")
            temporary.replace(path)
        except OSError:
            return

    def _get_json(
        self,
        url: str,
        params: dict[str, str],
        *,
        missing_ok: bool = False,
    ) -> dict[str, Any] | None:
        """Fetch and decode a JSON object, using the cache when possible."""
        key = self._request_key(url, params)
        cached = self._read_cache(key)
        if cached is not None:
            return cached

        response = self._send(url, params)
        if response.status_code == 404:
            if missing_ok:
                return None
            raise HttpError(
                f"NVD returned HTTP 404 for {url} with {self._request_key(url, params)}"
            )

        text = response.text
        try:
            data: Any = json.loads(text)
        except ValueError as exc:
            if len(text) >= _TRANSPORT_TEXT_LIMIT:
                raise _ResponseTruncated(
                    f"NVD response of {len(text)} characters could not be parsed"
                ) from exc
            raise HttpError(f"NVD returned a non-JSON body for {url}") from exc
        if not isinstance(data, dict):
            raise HttpError(f"NVD returned {type(data).__name__}, expected a JSON object")
        self._write_cache(key, data)
        return data

    @staticmethod
    def _normalise_id(cve_id: str) -> str:
        normalized = cve_id.strip().upper() if isinstance(cve_id, str) else ""
        # A cheap shape check before spending a rate-limited request. The year
        # and sequence are validated so a typo fails here, not at NVD.
        if not _CVE_ID_RE.fullmatch(normalized):
            raise ValueError(f"not a CVE id: {cve_id!r}")
        return normalized
