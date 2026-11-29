"""Detector for CVE-2026-132165: Drupal core missing authentication.

NVD scores this 9.8 (CWE-306) and CISA lists it in KEV, so the finding must
carry the exploitation signal even before EPSS is joined. The detector only
establishes which core build is installed: it reads the changelog or the
``Drupal.php`` version constant and maps that string onto the ranges NVD
published. It never touches an administrative route and never attempts the
missing-authentication behaviour itself.

The advisory does not publish one clean "fixed in" version per branch, so the
remediation deliberately says "next patch release above the listed bound" and
tells the operator to confirm the fixed release against the Drupal advisory.
Inventing a version number here would be worse than saying less.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..engines.base import Detector
from ..engines.registry import register
from ..models import Confidence, Cve, Evidence, Finding, Severity, Status, Target
from ..util import HttpResponse
from ..version import parse_version, version_in_range

__all__ = ["DrupalMissingAuthentication"]

_RANGE_TEXT = "< 10.6.22; 11.0.0 <= v < 11.3.22; 11.4.0 <= v < 11.4.13"
_ADVISORY_REFERENCES = (
    "https://www.drupal.org/security",
    "https://nvd.nist.gov/vuln/detail/CVE-2026-132165",
)
_CHANGELOG_RE = re.compile(r"Drupal\s+(\d+\.\d+\.\d+)", re.IGNORECASE)
_GENERATOR_RE = re.compile(r"Drupal\s+(\d+\.\d+\.\d+)", re.IGNORECASE)
_PHP_RE = re.compile(r"const\s+VERSION\s*=\s*'([^']+)'")


@dataclass(frozen=True)
class _DrupalVersion:
    """An observed core version and how trustworthy its source is.

    ``strong`` marks the ``Drupal.php`` constant, which ships inside the code
    being fingerprinted. A changelog can lag behind a security patch, so it is
    good evidence but not a confirmed build identity.
    """

    version: str
    label: str
    url: str | None
    live: bool
    strong: bool = False


@register
class DrupalMissingAuthentication(Detector):
    """CVE-2026-132165: Drupal core exposes a critical function without auth."""

    name = "drupal-cve-2026-132165"
    cve_ids = ("CVE-2026-132165",)
    summary = (
        "Drupal core builds below 10.6.22, and 11.x builds below 11.3.22 or 11.4.13, are "
        "affected per NVD by a missing-authentication flaw (CWE-306) "
        "that CISA lists in KEV. Detection reads the core version from the changelog, "
        "Drupal.php, or the X-Generator header; no administrative route is touched."
    )
    products = ("drupal",)
    requires_network = True
    supports_active = False
    remediation = (
        "Upgrade to 10.6.22, 11.3.22 or 11.4.13 (or later), as applicable to the branch, and "
        "confirm that fixed release in the Drupal security advisory before treating the site "
        "as clean. CVE-2026-132165 is in CISA KEV, so assume exploitation attempts are already "
        "ongoing."
    )

    # -- public contract -------------------------------------------------
    def detect(self, target: Target, cve: Cve | None = None) -> Finding:
        """Map the observed core version onto the ranges published by NVD."""
        try:
            return self._detect(target, cve)
        except Exception as exc:
            return self.error(target, exc, cve)

    def _detect(self, target: Target, cve: Cve | None) -> Finding:
        cve_id = self.cve_ids[0]
        severity = Severity.CRITICAL  # NVD 9.8; KEV makes a downgrade indefensible.

        source, evidence = self._discover_version(target)
        if source is None or not parse_version(source.version):
            return self.unknown(target, self._unknown_reason(target), cve)

        if _is_affected(source.version):
            confidence = Confidence.CONFIRMED if source.strong else Confidence.HIGH
            finding = self.finding(
                cve_id,
                status=Status.VULNERABLE,
                confidence=confidence,
                title=f"Drupal {source.version} is affected per NVD",
                summary=(
                    self._kev_lead(cve)
                    + f"Drupal {source.version} ({source.label}) is affected per NVD "
                    f"({_RANGE_TEXT}). CVE-2026-132165 is a missing-authentication flaw "
                    "(CWE-306) in Drupal core; treat the site as exposed until the build is "
                    "upgraded and the fix is confirmed against the Drupal security advisory. "
                    "No administrative route was requested by this scan."
                ),
                target=target,
                evidence=evidence,
                severity=severity,
                cve=cve,
            )
        else:
            finding = self.finding(
                cve_id,
                status=Status.NOT_VULNERABLE,
                confidence=Confidence.CONFIRMED if source.strong else Confidence.HIGH,
                title=f"Drupal {source.version} is outside the NVD affected ranges",
                summary=(
                    f"Drupal {source.version} ({source.label}) is outside every "
                    f"affected range published by NVD ({_RANGE_TEXT}). The ranges are taken as "
                    "published, so confirm the clean verdict against the Drupal security "
                    "advisory, especially for builds at or newer than the fixed release."
                ),
                target=target,
                evidence=evidence,
                severity=severity,
                cve=cve,
            )

        return _attach_references(finding, _ADVISORY_REFERENCES)

    # -- version discovery ----------------------------------------------
    def _discover_version(self, target: Target) -> tuple[_DrupalVersion | None, list[Evidence]]:
        """Read the core version from the first source that exposes one.

        A hardened site usually blocks ``CHANGELOG.txt``; the ``Drupal.php``
        constant is then the next best source because it travels with the code.
        Every request is independent so a 403 or a redirect to a login page only
        skips that source.
        """
        supplied = (target.version or self.options.version or "").strip()
        if supplied:
            version = supplied.lstrip("vV")
            source = _DrupalVersion(
                version=version,
                label="caller-supplied version",
                url=None,
                live=False,
            )
            return source, [
                Evidence(
                    kind="version",
                    detail=f"version {version} supplied by the caller",
                    data={"version": version, "source": "target"},
                )
            ]

        if not target.url:
            return None, []

        evidence: list[Evidence] = []
        url = target.url

        for path, label in (
            ("/CHANGELOG.txt", "GET /CHANGELOG.txt"),
            ("/core/CHANGELOG.txt", "GET /core/CHANGELOG.txt"),
        ):
            response = self._try_get(f"{url}{path}", evidence, label)
            if response is None or response.status_code >= 400:
                continue
            match = _CHANGELOG_RE.search(response.text)
            if match is not None:
                source = _DrupalVersion(match.group(1), label, response.url, live=True)
                evidence.append(_version_evidence(source))
                return source, evidence

        response = self._try_get(f"{url}/core/lib/Drupal.php", evidence, "GET /core/lib/Drupal.php")
        if response is not None and response.status_code < 400:
            match = _PHP_RE.search(response.text)
            if match is not None:
                version = match.group(1).strip()
                source = _DrupalVersion(
                    version=version,
                    label="the VERSION constant in /core/lib/Drupal.php",
                    url=response.url,
                    live=True,
                    strong=True,
                )
                evidence.append(_version_evidence(source))
                return source, evidence

        response = self._try_get(f"{url}/", evidence, "GET /")
        if response is not None:
            generator = response.header("X-Generator") or ""
            match = _GENERATOR_RE.search(generator)
            if match is not None:
                source = _DrupalVersion(match.group(1), "the X-Generator header", url, live=True)
                evidence.append(_version_evidence(source))
                return source, evidence

        evidence.append(
            Evidence(
                kind="version",
                detail=(
                    "no Drupal core version exposed by /CHANGELOG.txt, /core/CHANGELOG.txt, "
                    "/core/lib/Drupal.php, or the X-Generator header"
                ),
                data={"url": url},
            )
        )
        return None, evidence

    def _try_get(
        self, url: str, evidence: list[Evidence], label: str
    ) -> HttpResponse | None:
        """Fetch one fingerprint URL, recording why it was unusable."""
        try:
            self._requests.spend()
            return self.http.get(url, timeout=self.options.timeout, follow_redirects=False)
        except Exception as exc:
            evidence.append(
                Evidence(
                    kind="http",
                    detail=f"{label} failed: {type(exc).__name__}: {exc}",
                    data={"url": url},
                )
            )
            return None

    # -- helpers ---------------------------------------------------------
    @staticmethod
    def _kev_lead(cve: Cve | None) -> str:
        """Put the exploitation signal first when the record carries KEV."""
        if cve is not None and cve.kev:
            return "known exploited (CISA KEV): "
        return ""

    def _unknown_reason(self, target: Target) -> str:
        if not target.url:
            attempted = "no URL or version was supplied"
        else:
            attempted = (
                "tried /CHANGELOG.txt, /core/CHANGELOG.txt, /core/lib/Drupal.php and the "
                f"X-Generator header on {target.url}"
            )
        return (
            f"Could not determine the Drupal core build: {attempted}. "
            "Pass --version <drupal core version> or point --url at a site that exposes its "
            "changelog or X-Generator header."
        )


def _version_evidence(source: _DrupalVersion) -> Evidence:
    return Evidence(
        kind="version",
        detail=f"version {source.version} observed via {source.label}",
        data={"version": source.version, "source": source.label, "url": source.url},
    )


def _is_affected(version: str) -> bool:
    """Apply the three NVD CPE intervals exactly as published.

    NVD models these as ``versionEndExcluding``: 10.6.22, 11.3.22 and 11.4.13
    are the *fixed* releases, so the boundaries are exclusive. The prose
    description ("from 0.0.0 to 10.6.22") reads inclusive, which is why the
    boundaries are asserted explicitly in the test suite. The first interval
    starts at 0.0.0, so older majors fall inside it; the module reports that
    verbatim rather than silently narrowing to versions the maintainer still
    supports.
    """
    if not parse_version(version):
        return False
    return (
        version_in_range(version, end_excluding="10.6.22")
        or version_in_range(version, start_including="11.0.0", end_excluding="11.3.22")
        or version_in_range(version, start_including="11.4.0", end_excluding="11.4.13")
    )


def _attach_references(finding: Finding, references: tuple[str, ...]) -> Finding:
    """Ensure the advisory links survive an offline run with no CVE record.

    ``Detector.finding`` derives references from the supplied ``Cve``; when the
    record is absent (``--version`` scans) the advisory would otherwise vanish
    from the report.
    """
    for reference in references:
        if reference not in finding.references:
            finding.references.append(reference)
    return finding
