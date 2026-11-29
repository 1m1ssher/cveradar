"""HTTP transport, small helpers, and the ``HttpClient`` protocol.

Detectors never import ``httpx`` directly. They depend on ``HttpClient``, which
means every detector can be exercised offline against a recorded fixture and
no test ever touches a real network.
"""

from __future__ import annotations

import random
import secrets
import string
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

__all__ = [
    "HttpClient",
    "HttpError",
    "HttpResponse",
    "HttpxClient",
    "NullClient",
    "random_token",
    "redact_url",
    "truncate",
]


#: Default ceiling on a response body kept in memory. Large enough for a
#: 2000-record NVD page and the ~2 MB KEV catalog, both of which arrive as
#: one document; a smaller cap would corrupt them rather than trim them.
DEFAULT_MAX_BODY = 8 * 1024 * 1024


class HttpError(RuntimeError):
    """Raised when a request cannot be completed at the transport layer."""


@dataclass
class HttpResponse:
    status_code: int
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    text: str = ""
    elapsed_ms: float = 0.0

    def header(self, name: str, default: str | None = None) -> str | None:
        lowered = name.lower()
        for key, value in self.headers.items():
            if key.lower() == lowered:
                return value
        return default


@runtime_checkable
class HttpClient(Protocol):
    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, str] | None = None,
        timeout: float = 8.0,
        follow_redirects: bool = False,
    ) -> HttpResponse: ...

    def get(self, url: str, **kwargs: Any) -> HttpResponse: ...


class HttpxClient:
    """Thin ``httpx`` wrapper used by the CLI.

    Cookies are never persisted and redirects are off by default: a detector
    should observe the first response, not silently wander into an
    authenticated area.
    """

    def __init__(
        self,
        *,
        verify_tls: bool = True,
        user_agent: str | None = None,
        max_body: int = DEFAULT_MAX_BODY,
    ) -> None:
        self._verify_tls = verify_tls
        self._user_agent = user_agent or "cveradar/0.1 (+https://github.com/1m1ssher/cveradar)"
        # NVD pages and the KEV catalog legitimately run to megabytes. A small
        # cap here does not truncate a page so much as silently corrupt it, so
        # the default is generous and the field stays configurable for callers
        # that only ever read headers.
        self._max_body = max_body
        self._client: Any = None

    def _ensure(self) -> Any:
        if self._client is None:
            try:
                import httpx
            except ImportError as exc:  # pragma: no cover - dependency is declared
                raise HttpError("httpx is required for live scanning") from exc
            self._client = httpx.Client(
                verify=self._verify_tls,
                headers={"User-Agent": self._user_agent},
                follow_redirects=False,
                timeout=8.0,
            )
        return self._client

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, str] | None = None,
        timeout: float = 8.0,
        follow_redirects: bool = False,
    ) -> HttpResponse:
        import time

        client = self._ensure()
        started = time.perf_counter()
        try:
            response = client.request(
                method,
                url,
                headers=headers,
                params=params,
                timeout=timeout,
                follow_redirects=follow_redirects,
            )
        except Exception as exc:
            raise HttpError(f"{method} {redact_url(url)} failed: {exc}") from exc
        elapsed = (time.perf_counter() - started) * 1000.0
        return HttpResponse(
            status_code=response.status_code,
            url=str(response.url),
            headers=dict(response.headers),
            text=response.text[: self._max_body],
            elapsed_ms=elapsed,
        )

    def get(self, url: str, **kwargs: Any) -> HttpResponse:
        return self.request("GET", url, **kwargs)

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def __enter__(self) -> HttpxClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


class NullClient:
    """A client that refuses to make requests; used for offline detectors."""

    def request(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        raise HttpError("network access is disabled for this scan")

    def get(self, url: str, **kwargs: Any) -> HttpResponse:
        return self.request("GET", url, **kwargs)


def random_token(length: int = 12) -> str:
    """A harmless, unique path component used to avoid cache collisions."""
    alphabet = string.ascii_lowercase + string.digits
    return "cr" + "".join(secrets.choice(alphabet) for _ in range(length))


def truncate(text: str, limit: int = 200) -> str:
    text = " ".join(text.split())
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "\u2026"


def redact_url(url: str) -> str:
    """Strip credentials and query strings before logging a URL."""
    if "://" in url:
        scheme, rest = url.split("://", 1)
    else:
        scheme, rest = "", url
    if "@" in rest.split("/", 1)[0]:
        rest = rest.split("@", 1)[1]
    rest = rest.split("?", 1)[0]
    return f"{scheme}://{rest}" if scheme else rest


def choice(seq: list[Any]) -> Any:  # pragma: no cover - convenience for labs
    return random.choice(seq)
