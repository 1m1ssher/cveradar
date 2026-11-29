"""Shared fixtures and the offline ``HttpClient`` double.

Every test in this suite is deterministic and network-free. The autouse guard
below turns that promise into a hard failure: a stray ``socket.connect`` aborts
the test instead of quietly reaching the internet from CI.

Detector and feed tests inject :class:`ScriptedClient`, which implements the
``cveradar.util.HttpClient`` protocol, records every call and answers from a
script. ``HttpxClient`` is never constructed by a test; where a test needs a
transport it gets a scripted object, and where it needs *no* transport it gets
one that fails loudly if touched.
"""

from __future__ import annotations

import json
import socket
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from cveradar.feeds.nvd import parse_cve
from cveradar.models import (
    Confidence,
    CpeMatch,
    Cve,
    CvssScore,
    Evidence,
    Finding,
    Severity,
    Status,
)
from cveradar.util import HttpResponse

FIXTURES = Path(__file__).parent / "fixtures"


# -- fixture loaders -------------------------------------------------------


def fixture_path(name: str) -> Path:
    """Absolute path to a recorded fixture, failing early when it is missing."""
    path = FIXTURES / name
    assert path.is_file(), f"missing fixture: {path}"
    return path


def fixture_text(name: str) -> str:
    return fixture_path(name).read_text(encoding="utf-8")


def fixture_json(name: str) -> Any:
    return json.loads(fixture_text(name))


# -- scripted transport ----------------------------------------------------


@dataclass(frozen=True)
class Call:
    """One recorded request, including the protocol's keyword arguments."""

    method: str
    url: str
    headers: dict[str, str] | None = None
    params: dict[str, str] | None = None
    timeout: float = 8.0
    follow_redirects: bool = False


#: A route value: either a response to return or an exception to raise.
ResponseSpec = HttpResponse | BaseException
Responder = Callable[[Call], HttpResponse]


def _resolve(spec: ResponseSpec) -> HttpResponse:
    if isinstance(spec, BaseException):
        raise spec
    return spec


def response(
    status: int = 200,
    *,
    text: str = "",
    url: str = "https://example.test/",
    headers: dict[str, str] | None = None,
) -> HttpResponse:
    """Build an :class:`HttpResponse` with sane defaults."""
    return HttpResponse(status_code=status, url=url, headers=dict(headers or {}), text=text)


def json_response(
    payload: Any,
    *,
    status: int = 200,
    url: str = "https://example.test/",
) -> HttpResponse:
    return response(status, text=json.dumps(payload), url=url, headers={"Content-Type": "application/json"})


class ScriptedClient:
    """A deterministic stand-in for ``HttpClient``.

    The object both *is* the fake transport and *is* the assertion surface: tests
    inspect ``calls``/``count``/``urls`` after a detector ran, which is how a
    test proves that ``--active`` stayed off or that only a random-token path
    was requested.
    """

    def __init__(self, responder: Responder) -> None:
        self._responder = responder
        self.calls: list[Call] = []

    @classmethod
    def mapping(
        cls,
        routes: dict[str, ResponseSpec],
        *,
        default: ResponseSpec | None = None,
    ) -> ScriptedClient:
        """Answer by URL; a key matches exactly or as a suffix, longest first."""
        ordered = sorted(routes.items(), key=lambda item: len(item[0]), reverse=True)

        def respond(call: Call) -> HttpResponse:
            for suffix, spec in ordered:
                if call.url == suffix or call.url.endswith(suffix):
                    return _resolve(spec)
            if default is not None:
                return _resolve(default)
            raise AssertionError(f"unscripted request: {call.method} {call.url}")

        return cls(respond)

    @classmethod
    def always(cls, spec: ResponseSpec) -> ScriptedClient:
        """Answer every request with the same response (or exception)."""

        def respond(call: Call) -> HttpResponse:
            return _resolve(spec)

        return cls(respond)

    @classmethod
    def raising(cls, exc: BaseException | None = None) -> ScriptedClient:
        """Fail any request; used where a test asserts *zero* network traffic."""
        error = exc or AssertionError("this code path must not make a request")

        def respond(call: Call) -> HttpResponse:
            raise error

        return cls(respond)

    @property
    def count(self) -> int:
        return len(self.calls)

    @property
    def urls(self) -> list[str]:
        return [call.url for call in self.calls]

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
        call = Call(
            method=method,
            url=url,
            headers=headers,
            params=params,
            timeout=timeout,
            follow_redirects=follow_redirects,
        )
        self.calls.append(call)
        return self._responder(call)

    def get(self, url: str, **kwargs: Any) -> HttpResponse:
        return self.request("GET", url, **kwargs)


# -- offline guard ---------------------------------------------------------


@pytest.fixture(autouse=True)
def _block_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail any test that tries to open a socket, rather than flaking in CI."""

    def refuse(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("network access is forbidden in the cveradar test suite")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


# -- record factories ------------------------------------------------------


def drupal_cve() -> Cve:
    """The enriched CVE-2026-132165 record: 9.8, KEV-listed, EPSS 0.13979."""
    payload = fixture_json("nvd_cve.json")
    cve = parse_cve(payload["vulnerabilities"][0]["cve"])
    cve.kev = True
    cve.kev_due_date = date(2026, 11, 27)
    cve.epss = 0.13979
    cve.epss_percentile = 0.97216
    return cve


def traefik_cve() -> Cve:
    """The CVE-2026-137481 record: CVSS 9.3, not in KEV, EPSS 0.0104."""
    return Cve(
        id="CVE-2026-137481",
        description="Traefik path normalisation authorization bypass.",
        scores=[
            CvssScore(
                version="3.1",
                base_score=9.3,
                vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N",
                source="nvd@nist.gov",
            ),
            CvssScore(version="4.0", base_score=7.8, source="security@traefik.io"),
        ],
        cwes=["CWE-22"],
        cpes=[
            CpeMatch(
                criteria="cpe:2.3:a:traefik:traefik:*:*:*:*:*:*:*:*",
                version_end_excluding="2.11.62",
            )
        ],
        references=["https://github.com/traefik/traefik/security/advisories/GHSA-cp28-5662-543f"],
        epss=0.0104,
        epss_percentile=0.72,
    )


def sample_findings() -> list[Finding]:
    """Three findings: two actionable criticals (one KEV) and one clean record."""
    return [
        Finding(
            cve_id="CVE-2026-132165",
            status=Status.VULNERABLE,
            confidence=Confidence.CONFIRMED,
            title="Drupal 10.6.21 is affected per NVD",
            summary="Drupal 10.6.21 is inside the CVE-2026-132165 affected range.",
            severity=Severity.CRITICAL,
            detector="drupal-cve-2026-132165",
            target="https://drupal.example",
            evidence=[
                Evidence(
                    kind="version",
                    detail="version 10.6.21 observed via GET /CHANGELOG.txt",
                    data={"version": "10.6.21"},
                )
            ],
            remediation="Upgrade to 10.6.22 or later.",
            references=["https://www.drupal.org/security"],
            kev=True,
            priority=78,
        ),
        Finding(
            cve_id="CVE-2026-137481",
            status=Status.VULNERABLE,
            confidence=Confidence.HIGH,
            title="Traefik 3.7.17 is an affected build",
            summary="Traefik 3.7.17 is inside the CVE-2026-137481 affected range.",
            severity=Severity.CRITICAL,
            detector="traefik-cve-2026-137481",
            target="https://traefik.example",
            evidence=[
                Evidence(
                    kind="version",
                    detail="version 3.7.17 observed via the Server response header",
                    data={"version": "3.7.17"},
                )
            ],
            remediation="Upgrade to 3.7.18 or later.",
            references=[
                "https://github.com/traefik/traefik/security/advisories/GHSA-cp28-5662-543f"
            ],
            priority=37,
        ),
        Finding(
            cve_id="CVE-2026-999001",
            status=Status.NOT_VULNERABLE,
            confidence=Confidence.CONFIRMED,
            title="Build is outside the affected range",
            summary="The observed build is clean.",
            severity=Severity.LOW,
            detector="generic-cpe",
            target="https://clean.example",
            priority=0,
        ),
    ]
