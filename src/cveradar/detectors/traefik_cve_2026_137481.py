"""Detector for CVE-2026-137481: Traefik path-normalisation auth bypass.

The vulnerability is a *build state*, not a payload. When the ``sanitizePath``
entry-point option leaves path-parameter dot-segments such as ``/..;x/``
unresolved while routers are matched, a request can be routed to a protected
router whose authentication middleware was never selected. This module answers
two narrow questions:

1. Which Traefik build is running, and is it inside a published affected range?
   Version discovery reads only Traefik's own public fingerprint surfaces
   (``/api/version``, ``/dashboard/`` and the ``Server`` header); those requests
   locate the build, not a protected resource.
2. With ``--active`` only: does the front proxy treat a **caller-chosen random
   token path** differently when the dot segment carries a path parameter?

The active probe is confined to ``{url}/<random token>...``. It never requests a
privileged or discovered path (``/admin``, ``/dashboard``, ``/api``) in order to
demonstrate access, and it sends no credentials. A status-code difference is
reported as a *path-normalisation anomaly* -- a lead for an operator, never a
claim that a bypass succeeded.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

import yaml

from ..engines.base import Detector
from ..engines.registry import register
from ..models import Confidence, Cve, Evidence, Finding, Severity, Status, Target
from ..util import HttpResponse, random_token
from ..version import parse_version, version_in_range

__all__ = ["TraefikPathNormalisation"]

_FIXED_2 = "2.11.62"
_FIXED_3 = "3.7.18"
_AFFECTED_RC = (3, 8, 0, 1)
_RANGE_TEXT = "before 2.11.62, 3.0.0 through 3.7.17, or exactly 3.8.0-rc.1"

# ``[A-Za-z0-9.]`` would swallow a trailing sentence dot, so the pre-release
# suffix is spelled as dot-separated alphanumeric runs.
_VERSION = r"\d+\.\d+\.\d+(?:-[A-Za-z0-9]+(?:\.[A-Za-z0-9]+)*)?"
_DASHBOARD_RE = re.compile(rf"Traefik\s+v?({_VERSION})", re.IGNORECASE)
_SERVER_RE = re.compile(rf"traefik/({_VERSION})", re.IGNORECASE)
_RC1_RE = re.compile(r"rc[.\-_]?1", re.IGNORECASE)


class _ProbeOutcome(str, Enum):
    """How the optional dot-segment comparison ended."""

    SKIPPED = "skipped"
    ANOMALY = "anomaly"
    NEGATIVE = "negative"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class _VersionSource:
    """A version string plus where it came from.

    ``live`` distinguishes a build the target itself reported from one an
    operator typed in by hand. ``strong`` distinguishes a direct assertion
    (``/api/version``, an operator-supplied version) from a passive artifact
    such as a ``Server`` banner, which a CDN or reverse proxy can rewrite.
    """

    version: str
    label: str
    url: str | None
    live: bool
    strong: bool = True


@dataclass(frozen=True)
class _ConfigAudit:
    """Result of the optional static ``sanitizePath`` audit."""

    enabled: bool = False
    path: str | None = None
    location: str | None = None
    error: str | None = None


@dataclass(frozen=True)
class _ProbeResult:
    """Status codes observed for the three random-token requests."""

    outcome: _ProbeOutcome
    statuses: dict[str, int]
    note: str = ""


@register
class TraefikPathNormalisation(Detector):
    """CVE-2026-137481: path-parameter dot-segments survive router matching."""

    name = "traefik-cve-2026-137481"
    cve_ids = ("CVE-2026-137481",)
    summary = (
        "Traefik builds before 2.11.62, 3.0.0 through 3.7.17, and 3.8.0-rc.1 can route "
        "path-parameter dot-segments past the authentication middleware. Detection reads "
        "the build version and, only with --active, compares dot-segment handling on a "
        "caller-chosen random token path."
    )
    products = ("traefik",)
    requires_network = True
    supports_active = True
    remediation = (
        "Upgrade to Traefik 2.11.62, 3.7.18, or 3.8.0-rc.2+ (final 3.8.0 or later). If an "
        "upgrade cannot land immediately, review routers that depend on forward-auth or "
        "BasicAuth middlewares for reachability through path-parameter dot-segments and "
        "restrict the dashboard/API entry point to trusted networks."
    )

    # -- public contract -------------------------------------------------
    def detect(self, target: Target, cve: Cve | None = None) -> Finding:
        """Classify the build, then optionally characterise its path handling.

        Every failure mode is converted into a :class:`Finding`: a transport
        error must never abort a multi-target scan, and an unreachable version
        endpoint must fall through to the next fingerprint source rather than
        turning into a verdict.
        """
        try:
            return self._detect(target, cve)
        except Exception as exc:
            return self.error(target, exc, cve)

    # -- orchestration ---------------------------------------------------
    def _detect(self, target: Target, cve: Cve | None) -> Finding:
        cve_id = self.cve_ids[0]
        severity = _severity(cve)

        source, version_evidence = self._discover_version(target)
        audit, config_evidence = self._audit_config()
        probe_evidence: list[Evidence] = []
        probe = self._probe(target, probe_evidence)
        evidence = [*version_evidence, *config_evidence, *probe_evidence]

        parsed = parse_version(source.version) if source is not None else ()
        if source is not None and parsed:
            return self._version_verdict(
                cve_id, cve, severity, target, source, audit, probe, evidence
            )

        return self._no_version_verdict(
            cve_id,
            cve,
            severity,
            target,
            audit,
            probe,
            evidence,
            source.version if source is not None else None,
        )

    def _version_verdict(
        self,
        cve_id: str,
        cve: Cve | None,
        severity: Severity,
        target: Target,
        source: _VersionSource,
        audit: _ConfigAudit,
        probe: _ProbeResult,
        evidence: list[Evidence],
    ) -> Finding:
        affected = _is_affected(source.version)
        base_confidence = Confidence.CONFIRMED if (source.live and source.strong) else Confidence.HIGH

        if affected:
            status = Status.VULNERABLE
            title = f"Traefik {source.version} is an affected build"
            summary = (
                f"Traefik {source.version} ({source.label}) is inside the "
                f"CVE-2026-137481 affected range ({_RANGE_TEXT}). Exposure is a build state: "
                "routers that rely on authentication middleware may be reachable through "
                "path-parameter dot-segments; no bypass was attempted by this scan."
            )
            confidence = (
                Confidence.CONFIRMED
                if ((source.live and source.strong) or audit.enabled)
                else Confidence.HIGH
            )
            if probe.outcome is _ProbeOutcome.ANOMALY:
                confidence = Confidence.CONFIRMED
            elif probe.outcome is _ProbeOutcome.NEGATIVE and confidence is Confidence.CONFIRMED:
                # Contrasting behaviour is a reason to soften the claim, never to
                # declare the host safe: one sample cannot prove the code path is gone.
                confidence = Confidence.HIGH
        else:
            status = Status.NOT_VULNERABLE
            title = f"Traefik {source.version} is outside the affected range"
            summary = (
                f"Traefik {source.version} ({source.label}) is outside every "
                f"published CVE-2026-137481 range ({_RANGE_TEXT}). Fixed builds are 2.11.62, "
                "3.7.18 and 3.8.0-rc.2+ (final 3.8.0)."
            )
            confidence = base_confidence
            if probe.outcome is _ProbeOutcome.ANOMALY:
                # The fingerprint and the observed behaviour disagree; the version
                # may be backported or fronted by another proxy, so do not overclaim.
                confidence = Confidence.LOW
                summary += (
                    " The active probe nevertheless observed a path-normalisation anomaly; "
                    "treat the fingerprint as unverified and review the front proxy manually."
                )

        summary += " " + self._config_sentence(audit)
        summary += " " + _probe_sentence(probe)

        return self.finding(
            cve_id,
            status=status,
            confidence=confidence,
            title=title,
            summary=summary.strip(),
            target=target,
            evidence=evidence,
            severity=severity,
            cve=cve,
        )

    def _no_version_verdict(
        self,
        cve_id: str,
        cve: Cve | None,
        severity: Severity,
        target: Target,
        audit: _ConfigAudit,
        probe: _ProbeResult,
        evidence: list[Evidence],
        raw_version: str | None = None,
    ) -> Finding:
        if probe.outcome is _ProbeOutcome.ANOMALY:
            return self.finding(
                cve_id,
                status=Status.VULNERABLE,
                confidence=Confidence.MEDIUM,
                title="Path-normalisation anomaly (Traefik build unknown)",
                summary=(
                    "path-normalisation anomaly observed; no bypass was attempted. The "
                    "path-parameter dot-dot form was served while the plain dot-dot form was "
                    "rejected on a caller-chosen random token path, which matches the "
                    "CVE-2026-137481 behaviour, but the build version could not be read, so "
                    "the affected-range condition is unconfirmed. Re-run with --version <build> "
                    "to tie the behaviour to a release."
                ),
                target=target,
                evidence=evidence,
                severity=severity,
                cve=cve,
            )

        if audit.enabled:
            return self.finding(
                cve_id,
                status=Status.UNKNOWN,
                confidence=Confidence.MEDIUM,
                title="sanitizePath enabled but Traefik build unknown",
                summary=(
                    f"{self._config_sentence(audit)} The option is the precondition for the "
                    "bypass, not proof of an affected build: pass --version <build> (or expose "
                    "a read-only /api/version) to complete the verdict. "
                    + _probe_sentence(probe)
                ).strip(),
                target=target,
                evidence=evidence,
                severity=severity,
                cve=cve,
            )

        reason = self._unknown_reason(target, probe, raw_version)
        return self.unknown(target, reason, cve)

    # -- version discovery ----------------------------------------------
    def _discover_version(self, target: Target) -> tuple[_VersionSource | None, list[Evidence]]:
        """Try each fingerprint source in order and stop at the first hit.

        Sources are ordered cheapest and most authoritative first. Each network
        step is isolated, so a 404, a proxy error page or a spent request budget
        only moves on to the next source.
        """
        evidence: list[Evidence] = []

        supplied = (target.version or self.options.version or "").strip()
        if supplied:
            source = _VersionSource(
                version=supplied.lstrip("vV"),
                label="caller-supplied version",
                url=None,
                live=False,
            )
            evidence.append(
                Evidence(
                    kind="version",
                    detail=f"version {source.version} supplied by the caller",
                    data={"version": source.version, "source": "target"},
                )
            )
            return source, evidence

        if not target.url:
            return None, evidence

        url = target.url

        response = self._try_get(f"{url}/api/version", evidence, "GET /api/version")
        if response is not None and response.status_code < 400:
            found = _version_from_api(response)
            if found is not None:
                source = _VersionSource(found, "GET /api/version", response.url, live=True)
                evidence.append(_version_evidence(source))
                return source, evidence

        response = self._try_get(f"{url}/dashboard/", evidence, "GET /dashboard/")
        if response is not None and response.status_code < 400:
            match = _DASHBOARD_RE.search(response.text)
            if match is not None:
                source = _VersionSource(match.group(1), "GET /dashboard/", response.url, live=True)
                evidence.append(_version_evidence(source))
                return source, evidence

        response = self._try_get(f"{url}/", evidence, "GET /")
        if response is not None:
            server = response.header("Server") or ""
            match = _SERVER_RE.search(server)
            if match is not None:
                source = _VersionSource(
                    match.group(1), "the Server response header", url, live=True, strong=False
                )
                evidence.append(_version_evidence(source))
                return source, evidence

        evidence.append(
            Evidence(
                kind="version",
                detail="no Traefik version exposed by /api/version, /dashboard/, or the Server header",
                data={"url": url},
            )
        )
        return None, evidence

    def _try_get(
        self, url: str, evidence: list[Evidence], label: str
    ) -> HttpResponse | None:
        """Fetch one fingerprint URL, recording why it was unusable."""
        try:
            return self._get(url)
        except Exception as exc:
            evidence.append(
                Evidence(
                    kind="http",
                    detail=f"{label} failed: {type(exc).__name__}: {exc}",
                    data={"url": url},
                )
            )
            return None

    # -- static configuration audit --------------------------------------
    def _audit_config(self) -> tuple[_ConfigAudit, list[Evidence]]:
        """Look for an explicitly enabled ``sanitizePath`` in the supplied file.

        The option is the precondition named by the advisory; the file is
        operator-supplied, so it is never fetched over the network. A missing or
        unreadable file yields an informational audit result rather than an
        error, because the version verdict stands on its own.
        """
        raw_path = self.options.path
        if not raw_path:
            return _ConfigAudit(), []

        path = Path(raw_path).expanduser()
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            audit = _ConfigAudit(path=str(path), error=f"{type(exc).__name__}: {exc}")
            return audit, [
                Evidence(
                    kind="config",
                    detail=f"could not read static configuration {path}: {exc}",
                    data={"path": str(path)},
                )
            ]

        try:
            data: Any = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            audit = _ConfigAudit(path=str(path), error=f"invalid YAML: {exc}")
            return audit, [
                Evidence(
                    kind="config",
                    detail=f"could not parse static configuration {path}",
                    data={"path": str(path), "error": str(exc)},
                )
            ]

        location = _find_sanitize_path(data)
        if location is None:
            return _ConfigAudit(path=str(path)), [
                Evidence(
                    kind="config",
                    detail=f"no explicitly enabled sanitizePath found in {path}",
                    data={"path": str(path), "sanitizePath": False},
                )
            ]

        audit = _ConfigAudit(enabled=True, path=str(path), location=location)
        return audit, [
            Evidence(
                kind="config",
                detail=f"sanitizePath is enabled at {location} in {path}",
                data={"path": str(path), "location": location, "sanitizePath": True},
            )
        ]

    # -- optional active probe -------------------------------------------
    def _probe(self, target: Target, evidence: list[Evidence]) -> _ProbeResult:
        """Compare dot-segment handling on a caller-chosen random token path.

        Only ``{url}/<random token>`` and two suffixes of it are ever requested.
        The comparison is deliberately shallow: a differing status code is an
        anomaly, not an access proof, and a rejected probe is recorded as
        evidence against the behaviour rather than as a clean bill of health.
        """
        if not self.options.active:
            return _ProbeResult(_ProbeOutcome.SKIPPED, {}, "active probing is disabled")

        if not target.url:
            return _ProbeResult(_ProbeOutcome.SKIPPED, {}, "no URL to probe")

        token = random_token()
        base = f"{target.url}/{token}"
        requests: tuple[tuple[str, str], ...] = (
            ("baseline", base),
            ("plain_dotdot", f"{base}/../"),
            ("path_param_dotdot", f"{base}/..;/"),
        )

        statuses: dict[str, int] = {}
        for label, url in requests:
            try:
                response = self._get(url)
            except Exception as exc:
                evidence.append(
                    Evidence(
                        kind="probe",
                        detail=f"{label} request failed: {type(exc).__name__}: {exc}",
                        data={"url": url},
                    )
                )
                return _ProbeResult(_ProbeOutcome.INCONCLUSIVE, statuses, f"{label} request failed")

            statuses[label] = response.status_code
            evidence.append(
                Evidence(
                    kind="probe",
                    detail=f"{label} GET returned {response.status_code}",
                    data={"url": url, "status": response.status_code},
                )
            )

        baseline = statuses["baseline"]
        plain = statuses["plain_dotdot"]
        probe = statuses["path_param_dotdot"]

        if not _is_rejected(plain):
            return _ProbeResult(
                _ProbeOutcome.INCONCLUSIVE,
                statuses,
                "the plain dot-dot form was not rejected, so status codes cannot distinguish "
                "normalisation behaviour",
            )
        if _is_rejected(probe):
            return _ProbeResult(
                _ProbeOutcome.NEGATIVE,
                statuses,
                "the path-parameter dot-dot form was rejected as well",
            )
        if probe >= 500:
            return _ProbeResult(
                _ProbeOutcome.INCONCLUSIVE,
                statuses,
                "the path-parameter dot-dot form produced a server error",
            )
        if probe == baseline:
            return _ProbeResult(
                _ProbeOutcome.INCONCLUSIVE,
                statuses,
                "the path-parameter dot-dot form matched the baseline status",
            )
        return _ProbeResult(
            _ProbeOutcome.ANOMALY,
            statuses,
            "the path-parameter dot-dot form was accepted where the plain form was rejected",
        )

    # -- helpers ---------------------------------------------------------
    def _get(self, url: str) -> HttpResponse:
        """Spend one unit of the request budget, then fetch read-only.

        Redirects stay off so a detector observes the first response instead of
        being walked into an authenticated area by a 302.
        """
        self._requests.spend()
        return self.http.get(url, timeout=self.options.timeout, follow_redirects=False)

    def _config_sentence(self, audit: _ConfigAudit) -> str:
        if audit.path is None:
            return "No static configuration file was supplied, so the sanitizePath setting was not audited."
        if audit.error is not None:
            return f"Static configuration {audit.path} could not be audited ({audit.error})."
        if audit.enabled:
            return (
                f"Static configuration {audit.path} enables sanitizePath at {audit.location}, "
                "the precondition for the bypass."
            )
        return (
            f"Static configuration {audit.path} does not explicitly enable sanitizePath; "
            "absence is not exculpatory because the release default still applies."
        )

    def _unknown_reason(
        self, target: Target, probe: _ProbeResult, raw_version: str | None = None
    ) -> str:
        if raw_version:
            attempted = f"the supplied version {raw_version!r} could not be parsed"
        elif not target.url:
            attempted = "no URL was supplied, so there was nothing to fingerprint"
        else:
            attempted = (
                f"tried the caller version, /api/version, /dashboard/ and the Server header on "
                f"{target.url}"
            )
        return (
            f"Could not determine the Traefik build: {attempted}. "
            f"{_probe_sentence(probe)} "
            "Re-run with --version <traefik build> or expose a read-only /api/version."
        )


def _version_from_api(response: HttpResponse) -> str | None:
    """Read the ``Version`` key from Traefik's API payload."""
    try:
        payload: Any = json.loads(response.text)
    except ValueError:
        return None
    if not isinstance(payload, dict):
        return None
    raw = payload.get("Version") or payload.get("version")
    if not isinstance(raw, str):
        return None
    match = re.search(_VERSION, raw)
    return match.group(0) if match is not None else None


def _version_evidence(source: _VersionSource) -> Evidence:
    return Evidence(
        kind="version",
        detail=f"version {source.version} observed via {source.label}",
        data={"version": source.version, "source": source.label, "url": source.url},
    )


def _severity(cve: Cve | None) -> Severity:
    """Use the record's CVSS-derived severity, else the published 9.3 bucket."""
    if cve is not None and cve.cvss_score is not None:
        return cve.severity
    return Severity.CRITICAL


def _is_affected(version: str) -> bool:
    """Evaluate the published ranges, including the single affected pre-release.

    ``parse_version`` maps ``3.8.0-rc.1`` to ``(3, 8, 0, 1)``, which compares
    *above* ``3.7.18``, so the release candidate cannot be expressed with an
    interval and needs its own branch.
    """
    if not parse_version(version):
        return False
    if version_in_range(version, end_excluding=_FIXED_2):
        return True
    if version_in_range(version, start_including="3.0.0", end_excluding=_FIXED_3):
        return True
    return parse_version(version) == _AFFECTED_RC and bool(_RC1_RE.search(version))


def _find_sanitize_path(node: Any, prefix: str = "") -> str | None:
    """Return the dotted location of the first truthy ``sanitizePath``.

    The option lives under ``entryPoints.<name>.address`` siblings in a real
    Traefik file, but the walk is structural rather than positional: labels,
    includes and provider files all end up as nested mappings, and the security
    question is only "is the option on anywhere?".
    """
    if isinstance(node, dict):
        for key, value in node.items():
            name = f"{prefix}.{key}" if prefix else str(key)
            if key == "sanitizePath" and _truthy(value):
                return name
            found = _find_sanitize_path(value, name)
            if found is not None:
                return found
    elif isinstance(node, list):
        for index, value in enumerate(node):
            found = _find_sanitize_path(value, f"{prefix}[{index}]")
            if found is not None:
                return found
    return None


def _truthy(value: Any) -> bool:
    """YAML booleans arrive as ``bool``, but a stringly-typed config is common."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"true", "yes", "on", "1"}
    return False


def _is_rejected(status: int) -> bool:
    """A 4xx rejection is the baseline behaviour the probe compares against."""
    return 400 <= status < 500


def _status_line(statuses: dict[str, int]) -> str:
    labels = {
        "baseline": "baseline",
        "plain_dotdot": "plain dot-dot",
        "path_param_dotdot": "path-parameter dot-dot",
    }
    if not statuses:
        return "no responses recorded"
    return ", ".join(f"{labels.get(key, key)} {value}" for key, value in statuses.items())


def _probe_sentence(probe: _ProbeResult) -> str:
    if probe.outcome is _ProbeOutcome.SKIPPED:
        return (
            "Active probe skipped (enable --active to compare dot-segment handling on a "
            "caller-chosen random token path)."
        )
    if probe.outcome is _ProbeOutcome.ANOMALY:
        return (
            "Active probe: path-normalisation anomaly observed on a caller-chosen random "
            f"token path ({_status_line(probe.statuses)}); no bypass was attempted."
        )
    if probe.outcome is _ProbeOutcome.NEGATIVE:
        return (
            "Active probe: the path-parameter dot-dot form was rejected as well "
            f"({_status_line(probe.statuses)}), so no anomaly was observed; one sample does "
            "not prove safety."
        )
    return (
        f"Active probe inconclusive ({probe.note}; {_status_line(probe.statuses)})."
    )
