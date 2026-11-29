"""Feed clients and the NVD record parser.

All transports here are scripted; neither NVD's six-second anonymous throttle
nor any real socket is allowed to run. ``NvdClient.min_interval`` is pinned to
zero (it is documented as public for exactly this reason) and retry sleeps are
monkeypatched where a test exercises backoff.
"""

from __future__ import annotations

import json
from datetime import date, datetime, timezone
from pathlib import Path

import pytest

from conftest import (
    Call,
    ScriptedClient,
    drupal_cve,
    fixture_json,
    json_response,
    response,
)
from cveradar.feeds.epss import EpssClient
from cveradar.feeds.kev import KevCatalog
from cveradar.feeds.nvd import NvdClient, parse_cve
from cveradar.models import Cve, Severity
from cveradar.util import HttpError, HttpResponse

# -- NVD parsing -----------------------------------------------------------


def test_parse_cve_drupal_record() -> None:
    payload = fixture_json("nvd_cve.json")
    cve = parse_cve(payload["vulnerabilities"][0]["cve"])

    assert cve.id == "CVE-2026-132165"
    assert cve.cvss_score == pytest.approx(9.8)
    assert [score.version for score in cve.scores] == ["3.1"]
    assert cve.cwes == ["CWE-306"]
    assert cve.severity is Severity.CRITICAL
    assert cve.published == datetime(2026, 11, 26, 14, 15, tzinfo=timezone.utc)
    assert cve.status == "Analyzed"
    assert "https://www.drupal.org/sa-core-2026-011" in cve.references


def test_parse_cve_keeps_the_three_exclusive_cpe_intervals() -> None:
    payload = fixture_json("nvd_cve.json")
    cve = parse_cve(payload["vulnerabilities"][0]["cve"])

    intervals = [
        (
            cpe.version_start_including,
            cpe.version_start_excluding,
            cpe.version_end_including,
            cpe.version_end_excluding,
        )
        for cpe in cve.cpes
    ]
    assert intervals == [
        (None, None, None, "10.6.22"),
        ("11.0.0", None, None, "11.3.22"),
        ("11.4.0", None, None, "11.4.13"),
    ]
    assert all(cpe.vulnerable for cpe in cve.cpes)
    assert all(cpe.vendor == "drupal" and cpe.product == "drupal" for cpe in cve.cpes)

    # The boundary correction: the named version is the fixed release.
    assert cve.cpes[0].matches_version("10.6.21") is True
    assert cve.cpes[0].matches_version("10.6.22") is False
    assert cve.cpes[1].matches_version("11.3.21") is True
    assert cve.cpes[1].matches_version("11.3.22") is False
    assert cve.cpes[2].matches_version("11.4.12") is True
    assert cve.cpes[2].matches_version("11.4.13") is False


def test_parse_cve_accepts_the_vulnerability_wrapper() -> None:
    payload = fixture_json("nvd_cve.json")
    wrapped = parse_cve(payload["vulnerabilities"][0])
    assert wrapped.id == "CVE-2026-132165"
    assert wrapped.cvss_score == pytest.approx(9.8)


def test_parse_cve_tolerates_missing_optional_sections() -> None:
    cve = parse_cve({"id": "cve-2026-0001"})
    assert cve.id == "CVE-2026-0001"
    assert cve.description == ""
    assert cve.scores == []
    assert cve.cpes == []
    assert cve.cvss_score is None
    assert cve.severity is Severity.UNKNOWN


def test_parse_cve_requires_an_id() -> None:
    with pytest.raises(ValueError, match="missing a non-empty 'id'"):
        parse_cve({"descriptions": [{"lang": "en", "value": "no id"}]})
    with pytest.raises(TypeError, match="must be a JSON object"):
        parse_cve(["not", "an", "object"])  # type: ignore[arg-type]


def test_parse_cve_normalises_timestamp_variants() -> None:
    cve = parse_cve(
        {
            "id": "CVE-2026-000001",
            # Nine fractional digits (fromisoformat on 3.10 accepts six) plus Z.
            "published": "2026-11-26T14:15:00.123456789Z",
            # The compact +0000 offset NVD occasionally emits.
            "lastModified": "2026-11-26T14:15:00.000+0000",
        }
    )
    assert cve.published == datetime(
        2026, 11, 26, 14, 15, 0, 123456, tzinfo=timezone.utc
    )
    assert cve.last_modified == datetime(2026, 11, 26, 14, 15, tzinfo=timezone.utc)

    junk = parse_cve({"id": "CVE-2026-000002", "published": "not-a-timestamp"})
    assert junk.published is None


# -- NVD client ------------------------------------------------------------


def nvd_client(fake: ScriptedClient, tmp_path: Path) -> NvdClient:
    """An NVD client with the rate limiter disabled and a private cache."""
    client = NvdClient(api_key="", http=fake, cache_dir=tmp_path / "nvd")
    client.min_interval = 0.0
    return client


def test_nvd_fetch_returns_the_parsed_record(tmp_path: Path) -> None:
    payload = fixture_json("nvd_cve.json")
    fake = ScriptedClient.always(json_response(payload))
    client = nvd_client(fake, tmp_path)

    cve = client.fetch("cve-2026-132165")

    assert cve.id == "CVE-2026-132165"
    assert cve.cvss_score == pytest.approx(9.8)
    assert fake.count == 1
    assert fake.calls[0].params == {"cveId": "CVE-2026-132165"}
    assert fake.calls[0].headers is not None
    assert "apiKey" not in fake.calls[0].headers


def test_nvd_fetch_raises_key_error_for_an_empty_payload(tmp_path: Path) -> None:
    fake = ScriptedClient.always(json_response({"totalResults": 0, "vulnerabilities": []}))
    client = nvd_client(fake, tmp_path)

    with pytest.raises(KeyError, match="not found in NVD"):
        client.fetch("CVE-2026-132165")


def test_nvd_fetch_treats_404_as_not_found(tmp_path: Path) -> None:
    client = nvd_client(ScriptedClient.always(response(404)), tmp_path)
    with pytest.raises(KeyError, match="not found in NVD"):
        client.fetch("CVE-2026-132165")


def test_nvd_fetch_rejects_a_malformed_envelope(tmp_path: Path) -> None:
    fake = ScriptedClient.always(json_response({"vulnerabilities": [{"cve": "nope"}]}))
    client = nvd_client(fake, tmp_path)
    with pytest.raises(KeyError, match="malformed response envelope"):
        client.fetch("CVE-2026-132165")


def test_nvd_fetch_validates_the_identifier_before_any_request(tmp_path: Path) -> None:
    fake = ScriptedClient.raising(AssertionError("an invalid id must not reach the network"))
    client = nvd_client(fake, tmp_path)
    with pytest.raises(ValueError, match="not a CVE id"):
        client.fetch("not-a-cve-id")
    assert fake.count == 0


def test_nvd_fetch_reads_a_fresh_cache_without_network(tmp_path: Path) -> None:
    payload = fixture_json("nvd_cve.json")
    first_fake = ScriptedClient.always(json_response(payload))
    nvd_client(first_fake, tmp_path).fetch("CVE-2026-132165")
    assert first_fake.count == 1

    offline_fake = ScriptedClient.raising(AssertionError("the cache should have answered"))
    cve = nvd_client(offline_fake, tmp_path).fetch("CVE-2026-132165")

    assert cve.id == "CVE-2026-132165"
    assert offline_fake.count == 0


def test_nvd_rejects_a_non_json_body(tmp_path: Path) -> None:
    client = nvd_client(ScriptedClient.always(response(200, text="<html>nope</html>")), tmp_path)
    with pytest.raises(HttpError, match="non-JSON"):
        client.fetch("CVE-2026-132165")


def test_nvd_retries_a_transient_429_without_sleeping(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = fixture_json("nvd_cve.json")
    replies = [response(429, headers={"Retry-After": "0"}), json_response(payload)]
    monkeypatch.setattr("cveradar.feeds.nvd.time.sleep", lambda _seconds: None)

    def responder(call: Call) -> HttpResponse:
        return replies.pop(0)

    fake = ScriptedClient(responder)
    cve = nvd_client(fake, tmp_path).fetch("CVE-2026-132165")

    assert cve.id == "CVE-2026-132165"
    assert fake.count == 2


def test_nvd_search_passes_filters_and_paginates(tmp_path: Path) -> None:
    payload = fixture_json("nvd_cve.json")
    fake = ScriptedClient.always(json_response(payload))
    client = nvd_client(fake, tmp_path)

    results = client.search(severity="CRITICAL", days=1, limit=5)

    assert [cve.id for cve in results] == ["CVE-2026-132165"]
    assert fake.count == 1
    params = fake.calls[0].params
    assert params is not None
    assert params["cvssV3Severity"] == "CRITICAL"
    assert params["resultsPerPage"] == "2000"
    assert params["startIndex"] == "0"
    assert "pubStartDate" in params
    assert "pubEndDate" in params


def test_nvd_search_walks_every_page(tmp_path: Path) -> None:
    def entry(cve_id: str) -> dict[str, object]:
        return {"cve": {"id": cve_id}}

    def responder(call: Call) -> HttpResponse:
        params = call.params or {}
        start = int(params["startIndex"])
        if start == 0:
            vulns = [entry("CVE-2026-0001"), entry("CVE-2026-0002")]
        else:
            vulns = [entry("CVE-2026-0003")]
        return json_response({"totalResults": 3, "vulnerabilities": vulns})

    fake = ScriptedClient(responder)
    results = nvd_client(fake, tmp_path).search(days=1)

    assert [cve.id for cve in results] == [
        "CVE-2026-0001",
        "CVE-2026-0002",
        "CVE-2026-0003",
    ]
    assert fake.count == 2
    assert [call.params["startIndex"] for call in fake.calls if call.params] == ["0", "2"]


def test_nvd_search_with_a_zero_limit_never_touches_the_network(tmp_path: Path) -> None:
    fake = ScriptedClient.raising(AssertionError("limit=0 must short-circuit"))
    assert nvd_client(fake, tmp_path).search(limit=0) == []
    assert fake.count == 0


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"days": 0}, "days must be a positive"),
        ({"severity": "BOGUS"}, "unsupported severity"),
    ],
)
def test_nvd_search_rejects_invalid_arguments_before_requesting(
    tmp_path: Path, kwargs: dict[str, object], message: str
) -> None:
    fake = ScriptedClient.raising(AssertionError("validation must happen first"))
    client = nvd_client(fake, tmp_path)
    with pytest.raises(ValueError, match=message):
        client.search(**kwargs)  # type: ignore[arg-type]
    assert fake.count == 0


def test_nvd_search_turns_a_404_into_a_clear_error(tmp_path: Path) -> None:
    client = nvd_client(ScriptedClient.always(response(404)), tmp_path)
    with pytest.raises(HttpError, match="HTTP 404"):
        client.search(days=1)


# -- KEV -------------------------------------------------------------------


def test_kev_enrich_sets_flags_and_resets_unknown_ids(tmp_path: Path) -> None:
    fake = ScriptedClient.always(json_response(fixture_json("kev.json")))
    catalog = KevCatalog(path=tmp_path / "kev.json", http=fake)
    exploited = drupal_cve()
    unknown = Cve(id="CVE-1999-0001", kev=True)

    enriched = catalog.enrich([exploited, unknown])

    assert enriched[0] is exploited
    assert exploited.kev is True
    assert exploited.kev_due_date == date(2026, 11, 27)
    assert unknown.kev is False
    assert unknown.kev_due_date is None
    assert fake.count == 1

    entry = catalog.get("cve-2026-132165")
    assert entry is not None
    assert entry.vendor == "Drupal"
    assert entry.product == "Drupal Core"
    assert entry.ransomware is False
    assert catalog.get("CVE-1999-0001") is None
    # The catalog is indexed in memory after the first load.
    assert fake.count == 1


def test_kev_maps_the_ransomware_string(tmp_path: Path) -> None:
    payload = fixture_json("kev.json")
    payload["vulnerabilities"][0]["knownRansomwareCampaignUse"] = "Known"
    catalog = KevCatalog(
        path=tmp_path / "kev.json",
        http=ScriptedClient.always(json_response(payload)),
    )
    entry = catalog.get("CVE-2026-132165")
    assert entry is not None
    assert entry.ransomware is True


def test_kev_reuses_a_fresh_cache_without_network(tmp_path: Path) -> None:
    path = tmp_path / "kev.json"
    payload = fixture_json("kev.json")
    first = ScriptedClient.always(json_response(payload))
    KevCatalog(path=path, http=first).load()
    assert first.count == 1
    assert path.is_file()

    offline = ScriptedClient.raising(AssertionError("the cache should have answered"))
    catalog = KevCatalog(path=path, http=offline)

    assert "CVE-2026-132165" in catalog.load()
    assert offline.count == 0


def test_kev_prefers_a_stale_cache_over_no_catalog(tmp_path: Path) -> None:
    path = tmp_path / "kev.json"
    path.write_text(json.dumps(fixture_json("kev.json")), encoding="utf-8")

    offline = ScriptedClient.raising(HttpError("feed is down"))
    catalog = KevCatalog(path=path, http=offline, max_age_hours=0)

    entries = catalog.load()

    assert "CVE-2026-132165" in entries
    assert offline.count == 1  # it did try to refresh, then fell back


@pytest.mark.parametrize(
    ("spec", "message"),
    [
        (response(503), "download failed with HTTP 503"),
        (response(200, text="<html>not json</html>"), "non-JSON"),
    ],
)
def test_kev_raises_when_there_is_no_cache_to_fall_back_on(
    tmp_path: Path, spec: HttpResponse, message: str
) -> None:
    catalog = KevCatalog(
        path=tmp_path / "missing" / "kev.json",
        http=ScriptedClient.always(spec),
    )
    with pytest.raises(HttpError, match=message):
        catalog.load()


# -- EPSS ------------------------------------------------------------------


def test_epss_enrich_casts_the_string_numbers() -> None:
    fake = ScriptedClient.always(json_response(fixture_json("epss.json")))
    cve = drupal_cve()
    cve.epss = None
    cve.epss_percentile = None

    EpssClient(http=fake).enrich([cve])

    assert isinstance(cve.epss, float)
    assert isinstance(cve.epss_percentile, float)
    assert cve.epss == pytest.approx(0.13979)
    assert cve.epss_percentile == pytest.approx(0.97216)
    assert fake.calls[0].params is not None
    assert "CVE-2026-132165" in fake.calls[0].params["cve"]


def test_epss_score_omits_unknown_ids() -> None:
    fake = ScriptedClient.always(json_response(fixture_json("epss.json")))
    scores = EpssClient(http=fake).score(["cve-2026-132165", "CVE-1999-0001"])

    assert set(scores) == {"CVE-2026-132165"}
    assert scores["CVE-2026-132165"].epss == pytest.approx(0.13979)
    assert scores["CVE-2026-132165"].percentile == pytest.approx(0.97216)
    assert scores["CVE-2026-132165"].date == "2026-11-28"


def test_epss_enrich_leaves_unknown_records_untouched() -> None:
    fake = ScriptedClient.always(json_response(fixture_json("epss.json")))
    known = drupal_cve()
    known.epss = None
    unknown = Cve(id="CVE-1999-0001")

    EpssClient(http=fake).enrich([known, unknown])

    assert known.epss is not None
    assert unknown.epss is None
    assert unknown.epss_percentile is None


def test_epss_treats_404_as_no_score() -> None:
    scores = EpssClient(http=ScriptedClient.always(response(404))).score(["CVE-2026-132165"])
    assert scores == {}


@pytest.mark.parametrize(
    ("status", "message"),
    [
        (500, "HTTP 500"),
        (200, "non-JSON"),
    ],
)
def test_epss_raises_on_a_broken_response(status: int, message: str) -> None:
    text = "" if status == 500 else "not json"
    fake = ScriptedClient.always(response(status, text=text))
    with pytest.raises(HttpError, match=message):
        EpssClient(http=fake).score(["CVE-2026-132165"])


@pytest.mark.parametrize("batch", [0, 1001])
def test_epss_rejects_an_impossible_batch_size(batch: int) -> None:
    with pytest.raises(ValueError, match="batch"):
        EpssClient(http=ScriptedClient.always(response(404)), batch=batch)


def test_epss_empty_input_makes_no_request() -> None:
    fake = ScriptedClient.raising(AssertionError("no ids means no request"))
    client = EpssClient(http=fake)
    assert client.score([]) == {}
    assert client.enrich([]) == []
    assert fake.count == 0
