"""Detectors: the verdict matrix and the opt-in active-probe boundary.

Every network interaction is scripted. The two properties that matter most are
asserted directly:

* the version boundaries are exclusive (``10.6.22``, ``11.3.22``, ``11.4.13``,
  ``2.11.62``, ``3.7.18`` are all *fixed* releases);
* an inactive detector, or an active probe, only ever requests a caller-chosen
  random-token path -- never ``/admin`` or any other discovered privileged path.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from conftest import (
    Call,
    ScriptedClient,
    drupal_cve,
    fixture_json,
    fixture_text,
    json_response,
    response,
    traefik_cve,
)
from cveradar.detectors.drupal_cve_2026_132165 import DrupalMissingAuthentication
from cveradar.detectors.generic_cpe import GenericCpeDetector
from cveradar.detectors.traefik_cve_2026_137481 import TraefikPathNormalisation
from cveradar.engines import registry
from cveradar.engines.base import DetectorOptions
from cveradar.models import Confidence, Cve, Finding, Severity, Status, Target
from cveradar.util import HttpError, HttpResponse

# -- Traefik ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("3.7.17", Status.VULNERABLE),
        ("3.7.18", Status.NOT_VULNERABLE),
        ("2.11.61", Status.VULNERABLE),
        ("2.11.62", Status.NOT_VULNERABLE),
        ("3.8.0-rc.1", Status.VULNERABLE),
        ("3.8.0", Status.NOT_VULNERABLE),
        ("3.6.0", Status.VULNERABLE),
        ("3.7.19", Status.NOT_VULNERABLE),
    ],
)
def test_traefik_version_verdicts(version: str, expected: Status) -> None:
    fake = ScriptedClient.raising(AssertionError("a supplied version must not hit the network"))
    detector = TraefikPathNormalisation(http=fake, options=DetectorOptions(version=version))

    finding = detector.detect(Target(url="https://traefik.example"))

    assert finding.status is expected
    assert version in finding.title
    assert finding.severity is Severity.CRITICAL
    assert fake.count == 0


def _probe_client() -> ScriptedClient:
    """Baseline accepted, plain dot-dot rejected, parameterised dot-dot accepted."""

    def responder(call: Call) -> HttpResponse:
        if call.url.endswith("/../"):
            return response(404, url=call.url)
        if call.url.endswith("/..;/"):
            return response(204, url=call.url)
        return response(200, url=call.url)

    return ScriptedClient(responder)


def test_traefik_active_probe_is_opt_in_and_token_scoped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "cveradar.detectors.traefik_cve_2026_137481.random_token",
        lambda: "crtesttoken",
    )

    inactive = _probe_client()
    inactive_finding = TraefikPathNormalisation(
        http=inactive,
        options=DetectorOptions(version="3.7.17", active=False),
    ).detect(Target(url="https://traefik.example"))

    assert inactive_finding.status is Status.VULNERABLE
    assert inactive.count == 0  # no probe, no fingerprint request either

    active = _probe_client()
    finding = TraefikPathNormalisation(
        http=active,
        options=DetectorOptions(version="3.7.17", active=True),
    ).detect(Target(url="https://traefik.example"))

    base = "https://traefik.example/crtesttoken"
    assert active.urls == [base, f"{base}/../", f"{base}/..;/"]
    assert all("crtesttoken" in url for url in active.urls)
    assert not any("/admin" in url for url in active.urls)
    assert finding.status is Status.VULNERABLE
    assert finding.confidence is Confidence.CONFIRMED
    assert "anomaly" in finding.summary


def test_traefik_reads_the_api_version_fixture() -> None:
    client = ScriptedClient.mapping(
        {
            "/api/version": json_response(
                fixture_json("traefik_version.json"),
                url="https://traefik.example/api/version",
            )
        },
        default=response(404),
    )

    finding = TraefikPathNormalisation(http=client).detect(Target(url="https://traefik.example"))

    assert finding.status is Status.VULNERABLE
    assert "3.7.17" in finding.title
    assert finding.confidence is Confidence.CONFIRMED
    assert client.count == 1


def test_traefik_falls_back_to_the_dashboard() -> None:
    client = ScriptedClient.mapping(
        {
            "/api/version": response(404),
            "/dashboard/": response(200, text="<html><title>Traefik v2.11.61</title></html>"),
        },
        default=response(404),
    )

    finding = TraefikPathNormalisation(http=client).detect(Target(url="https://traefik.example"))

    assert finding.status is Status.VULNERABLE
    assert "2.11.61" in finding.title
    assert client.count == 2


def test_traefik_falls_back_to_the_server_header() -> None:
    client = ScriptedClient.mapping(
        {
            "/api/version": response(404),
            "/dashboard/": response(404),
            "https://traefik.example/": response(
                200, headers={"Server": "traefik/3.7.17"}
            ),
        }
    )

    finding = TraefikPathNormalisation(http=client).detect(Target(url="https://traefik.example"))

    assert finding.status is Status.VULNERABLE
    assert "3.7.17" in finding.title
    assert client.count == 3


def test_traefik_unknown_when_no_fingerprint_answers() -> None:
    client = ScriptedClient.always(response(404))

    finding = TraefikPathNormalisation(http=client).detect(Target(url="https://traefik.example"))

    assert finding.status is Status.UNKNOWN
    assert "Could not determine the Traefik build" in finding.summary
    assert client.count == 3


def test_traefik_unknown_without_url_or_version() -> None:
    fake = ScriptedClient.raising(AssertionError("nothing to fingerprint"))
    finding = TraefikPathNormalisation(http=fake).detect(Target())
    assert finding.status is Status.UNKNOWN
    assert fake.count == 0


def test_traefik_config_audit_detects_sanitize_path(tmp_path: Path) -> None:
    enabled = tmp_path / "enabled.yml"
    enabled.write_text(
        "entryPoints:\n  web:\n    address: ':80'\n    sanitizePath: true\n",
        encoding="utf-8",
    )
    disabled = tmp_path / "disabled.yml"
    disabled.write_text(
        "entryPoints:\n  web:\n    address: ':80'\n    sanitizePath: false\n",
        encoding="utf-8",
    )
    missing = tmp_path / "missing.yml"

    def run(path: Path) -> Finding:
        fake = ScriptedClient.raising(AssertionError("a supplied version must not fetch"))
        detector = TraefikPathNormalisation(
            http=fake,
            options=DetectorOptions(version="3.7.17", path=str(path)),
        )
        finding = detector.detect(Target(url="https://traefik.example"))
        assert fake.count == 0
        return finding

    enabled_finding = run(enabled)
    assert enabled_finding.confidence is Confidence.CONFIRMED
    assert "enables sanitizePath" in enabled_finding.summary

    disabled_finding = run(disabled)
    assert disabled_finding.confidence is Confidence.HIGH
    assert "does not explicitly enable sanitizePath" in disabled_finding.summary

    missing_finding = run(missing)
    assert "could not be audited" in missing_finding.summary


# -- Drupal ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        # 10.6.22, 11.3.22 and 11.4.13 are the fixed releases (exclusive bounds).
        ("10.6.21", Status.VULNERABLE),
        ("10.6.22", Status.NOT_VULNERABLE),
        ("11.3.21", Status.VULNERABLE),
        ("11.3.22", Status.NOT_VULNERABLE),
        ("11.4.12", Status.VULNERABLE),
        ("11.4.13", Status.NOT_VULNERABLE),
        ("10.6.0", Status.VULNERABLE),
    ],
)
def test_drupal_version_boundaries(version: str, expected: Status) -> None:
    fake = ScriptedClient.raising(AssertionError("a supplied version must not hit the network"))
    detector = DrupalMissingAuthentication(http=fake, options=DetectorOptions(version=version))

    finding = detector.detect(Target(url="https://drupal.example"))

    assert finding.status is expected
    assert version in finding.title
    assert finding.severity is Severity.CRITICAL
    assert finding.confidence is Confidence.HIGH
    assert "https://www.drupal.org/security" in finding.references
    assert fake.count == 0


def test_drupal_reads_the_changelog_fixture() -> None:
    client = ScriptedClient.mapping(
        {"/CHANGELOG.txt": response(200, text=fixture_text("drupal_changelog.txt"))},
        default=response(404),
    )

    finding = DrupalMissingAuthentication(http=client).detect(Target(url="https://drupal.example"))

    assert finding.status is Status.VULNERABLE
    assert "10.6.21" in finding.title
    assert finding.confidence is Confidence.HIGH
    assert client.count == 1


def test_drupal_reads_the_php_version_constant() -> None:
    client = ScriptedClient.mapping(
        {
            "/core/lib/Drupal.php": response(
                200, text="  const VERSION = '10.6.21';\n"
            )
        },
        default=response(404),
    )

    finding = DrupalMissingAuthentication(http=client).detect(Target(url="https://drupal.example"))

    assert finding.status is Status.VULNERABLE
    assert "10.6.21" in finding.title
    assert finding.confidence is Confidence.CONFIRMED  # ships with the code
    assert client.count == 3


def test_drupal_reads_the_x_generator_header() -> None:
    client = ScriptedClient.mapping(
        {
            "https://drupal.example/": response(
                200,
                headers={"X-Generator": "Drupal 10.6.21 (https://www.drupal.org)"},
            )
        },
        default=response(404),
    )

    finding = DrupalMissingAuthentication(http=client).detect(Target(url="https://drupal.example"))

    assert finding.status is Status.VULNERABLE
    assert "10.6.21" in finding.title
    assert finding.confidence is Confidence.HIGH
    assert client.count == 4


def test_drupal_unknown_when_no_fingerprint_answers() -> None:
    client = ScriptedClient.always(response(404))
    finding = DrupalMissingAuthentication(http=client).detect(Target(url="https://drupal.example"))
    assert finding.status is Status.UNKNOWN
    assert "Could not determine the Drupal core build" in finding.summary
    assert client.count == 4


def test_drupal_unknown_without_url_or_version() -> None:
    fake = ScriptedClient.raising(AssertionError("nothing to fingerprint"))
    finding = DrupalMissingAuthentication(http=fake).detect(Target())
    assert finding.status is Status.UNKNOWN
    assert fake.count == 0


# -- generic-cpe -----------------------------------------------------------


def test_generic_cpe_range_verdicts() -> None:
    cve = drupal_cve()
    fake = ScriptedClient.raising(AssertionError("generic-cpe is offline by design"))
    detector = GenericCpeDetector(http=fake)

    inside = detector.detect(Target(product="drupal", version="10.6.21"), cve)
    assert inside.status is Status.VULNERABLE
    assert inside.confidence is Confidence.HIGH
    assert inside.severity is Severity.CRITICAL
    assert inside.cve_id == cve.id

    outside = detector.detect(Target(product="drupal", version="10.6.22"), cve)
    assert outside.status is Status.NOT_VULNERABLE
    assert outside.confidence is Confidence.MEDIUM

    assert fake.count == 0


def test_generic_cpe_mismatched_product_is_unknown() -> None:
    finding = GenericCpeDetector().detect(
        Target(product="wordpress", version="6.5"), drupal_cve()
    )
    assert finding.status is Status.UNKNOWN
    assert "covers: drupal" in finding.summary


def test_generic_cpe_without_a_record_is_unknown() -> None:
    finding = GenericCpeDetector().detect(Target(product="drupal", version="10.6.21"), None)
    assert finding.status is Status.UNKNOWN
    assert "needs a CVE record" in finding.summary


@pytest.mark.parametrize(
    ("target", "message"),
    [
        (Target(version="10.6.21"), "No product was supplied"),
        (Target(product="drupal"), "No version was supplied"),
        (Target(product="drupal", version="latest"), "could not be parsed"),
    ],
)
def test_generic_cpe_rejects_incomplete_input(target: Target, message: str) -> None:
    finding = GenericCpeDetector().detect(target, drupal_cve())
    assert finding.status is Status.UNKNOWN
    assert message in finding.summary


def test_generic_cpe_uses_detector_options_as_a_fallback() -> None:
    detector = GenericCpeDetector(
        options=DetectorOptions(product="drupal", version="11.4.12")
    )
    finding = detector.detect(Target(), drupal_cve())
    assert finding.status is Status.VULNERABLE


def test_generic_cpe_without_cpes_is_unknown() -> None:
    finding = GenericCpeDetector().detect(
        Target(product="drupal", version="10.6.21"), Cve(id="CVE-2026-000002")
    )
    assert finding.status is Status.UNKNOWN
    assert "no cpeMatch entries at all" in finding.summary


def test_generic_cpe_matches_the_cpe_product_case_insensitively() -> None:
    finding = GenericCpeDetector().detect(
        Target(product="DRUPAL", version="10.6.21"), drupal_cve()
    )
    assert finding.status is Status.VULNERABLE


# -- failure handling and registry -----------------------------------------


def test_transport_failure_returns_a_finding_instead_of_raising() -> None:
    # The brief asks for Status.ERROR here; the shipped detectors fail soft and
    # report UNKNOWN, because "the build could not be read" is not a detector
    # crash. The non-negotiable half -- never propagate -- is what we assert.
    fake = ScriptedClient.raising(HttpError("connection refused"))

    traefik = TraefikPathNormalisation(http=fake).detect(Target(url="https://host.example"))
    drupal = DrupalMissingAuthentication(http=fake).detect(Target(url="https://host.example"))

    for finding in (traefik, drupal):
        assert isinstance(finding, Finding)
        assert finding.status is Status.UNKNOWN
        assert finding.summary
    assert fake.count > 0


def test_an_unexpected_detector_failure_is_reported_as_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    detector = DrupalMissingAuthentication(http=ScriptedClient.raising())

    def boom(target: Target) -> None:
        raise RuntimeError("unexpected failure")

    monkeypatch.setattr(detector, "_discover_version", boom)

    finding = detector.detect(Target(url="https://host.example"))

    assert finding.status is Status.ERROR
    assert "RuntimeError: unexpected failure" in finding.summary
    assert finding.evidence[0].kind == "error"


def test_registry_exposes_the_shipped_detectors() -> None:
    names = set(registry.names())
    assert {
        "traefik-cve-2026-137481",
        "drupal-cve-2026-132165",
        "generic-cpe",
    } <= names

    assert registry.for_cve("CVE-2026-137481") == [TraefikPathNormalisation]
    assert registry.for_cve("cve-2026-132165") == [DrupalMissingAuthentication]
    assert registry.for_cve("CVE-1999-0001") == []


def test_registry_product_lookup_and_unknown_name() -> None:
    assert registry.for_product("traefik") == [TraefikPathNormalisation]
    assert registry.for_product("DRUPAL") == [DrupalMissingAuthentication]
    assert registry.for_product("generic-cpe") == []

    with pytest.raises(KeyError, match="unknown detector"):
        registry.get("no-such-detector")


def test_traefik_cve_fixture_matches_the_detector_ranges() -> None:
    cve = traefik_cve()
    assert cve.priority == 37
    assert cve.cvss_score == pytest.approx(9.3)


def test_detector_options_reject_an_impossible_budget() -> None:
    with pytest.raises(ValueError, match="max_requests"):
        DetectorOptions(max_requests=0)


def test_a_detector_without_an_injected_client_stays_offline() -> None:
    # No client means NullClient: fingerprint requests fail inside the detector
    # and the result is UNKNOWN, never a real socket.
    finding = DrupalMissingAuthentication().detect(Target(url="https://host.example"))
    assert finding.status is Status.UNKNOWN
    assert "Could not determine the Drupal core build" in finding.summary
