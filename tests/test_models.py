"""The core data model: severities, priority arithmetic and serialisation.

The worked priority examples are the thesis of the project in two numbers: a
KEV-listed 9.8 scores 78 while an unexploited 9.3 scores 37.
"""

from __future__ import annotations

from datetime import date, datetime, timezone

import pytest

from cveradar.models import (
    Confidence,
    CpeMatch,
    Cve,
    CvssScore,
    Finding,
    Severity,
    Status,
    Target,
)


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (None, Severity.UNKNOWN),
        (0.0, Severity.NONE),
        (0.1, Severity.LOW),
        (3.9, Severity.LOW),
        (4.0, Severity.MEDIUM),
        (6.9, Severity.MEDIUM),
        (7.0, Severity.HIGH),
        (8.9, Severity.HIGH),
        (9.0, Severity.CRITICAL),
        (10.0, Severity.CRITICAL),
    ],
)
def test_severity_from_score_boundaries(score: float | None, expected: Severity) -> None:
    assert Severity.from_score(score) is expected


def test_severity_rank_orders_unknown_below_none() -> None:
    ordered = [
        Severity.UNKNOWN,
        Severity.NONE,
        Severity.LOW,
        Severity.MEDIUM,
        Severity.HIGH,
        Severity.CRITICAL,
    ]
    ranks = [severity.rank for severity in ordered]
    assert ranks == sorted(ranks)
    assert len(set(ranks)) == len(ranks)
    assert Severity.UNKNOWN.rank < Severity.NONE.rank
    assert Severity.CRITICAL.rank > Severity.HIGH.rank


def test_confidence_rank_orders_informational_last() -> None:
    assert Confidence.INFORMATIONAL.rank < Confidence.LOW.rank
    assert Confidence.LOW.rank < Confidence.MEDIUM.rank
    assert Confidence.MEDIUM.rank < Confidence.HIGH.rank
    assert Confidence.HIGH.rank < Confidence.CONFIRMED.rank


def test_priority_worked_examples() -> None:
    exploited = Cve(
        id="CVE-2026-132165",
        scores=[CvssScore(version="3.1", base_score=9.8)],
        epss=0.1398,
        kev=True,
    )
    quiet = Cve(
        id="CVE-2026-137481",
        scores=[CvssScore(version="3.1", base_score=9.3)],
        epss=0.0104,
    )
    assert exploited.priority == 78
    assert quiet.priority == 37
    assert exploited.priority > quiet.priority


def test_priority_without_metrics_is_zero() -> None:
    assert Cve(id="CVE-1999-0001").priority == 0


def test_priority_is_clamped_to_one_hundred() -> None:
    maximal = Cve(
        id="CVE-2026-000001",
        scores=[CvssScore(version="3.1", base_score=10.0)],
        epss=1.0,
        kev=True,
    )
    assert maximal.priority == 100


def test_cvss_helpers_pick_the_highest_score() -> None:
    cve = Cve(
        id="CVE-2026-137481",
        scores=[
            CvssScore(version="3.1", base_score=9.3, vector="CVSS:3.1/AV:N"),
            CvssScore(version="4.0", base_score=7.8, vector="CVSS:4.0/AV:N"),
        ],
    )
    assert cve.cvss_score == pytest.approx(9.3)
    assert cve.cvss_vector == "CVSS:3.1/AV:N"
    assert cve.severity is Severity.CRITICAL
    assert Cve(id="CVE-1999-0001").cvss_score is None
    assert Cve(id="CVE-1999-0001").cvss_vector is None
    assert Cve(id="CVE-1999-0001").severity is Severity.UNKNOWN


def test_cve_from_dict_accepts_z_timestamps_and_kev_due_date() -> None:
    data = {
        "id": "CVE-2026-132165",
        "description": "Drupal core missing authentication.",
        "published": "2026-11-26T14:15:00Z",
        "last_modified": "2026-11-29T09:00:00.000+00:00",
        "status": "Analyzed",
        "scores": [
            {
                "version": "3.1",
                "base_score": 9.8,
                "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "source": "nvd@nist.gov",
            }
        ],
        "cwes": ["CWE-306"],
        "cpes": [
            {
                "criteria": "cpe:2.3:a:drupal:drupal:*:*:*:*:*:*:*:*",
                "vulnerable": True,
                "version_start_including": None,
                "version_start_excluding": None,
                "version_end_including": None,
                "version_end_excluding": "10.6.22",
            }
        ],
        "references": ["https://www.drupal.org/security"],
        "kev": True,
        "kev_due_date": "2026-11-27",
        "epss": 0.13979,
        "epss_percentile": 0.97216,
    }

    cve = Cve.from_dict(data)

    assert cve.published == datetime(2026, 11, 26, 14, 15, tzinfo=timezone.utc)
    assert cve.last_modified == datetime(2026, 11, 29, 9, 0, tzinfo=timezone.utc)
    assert cve.kev is True
    assert cve.kev_due_date == date(2026, 11, 27)
    assert cve.cwes == ["CWE-306"]
    assert cve.cpes[0].version_end_excluding == "10.6.22"
    assert cve.scores[0].base_score == pytest.approx(9.8)
    assert cve.priority == 78


def test_cve_dict_round_trip_is_lossless() -> None:
    original = Cve(
        id="CVE-2026-132165",
        description="Drupal core missing authentication.",
        published=datetime(2026, 11, 26, 14, 15, tzinfo=timezone.utc),
        last_modified=datetime(2026, 11, 29, 9, 0, tzinfo=timezone.utc),
        status="Analyzed",
        scores=[CvssScore(version="3.1", base_score=9.8, vector="V31", source="nvd@nist.gov")],
        cwes=["CWE-306"],
        cpes=[CpeMatch(criteria="cpe:2.3:a:drupal:drupal:*:*:*:*:*:*:*:*", version_end_excluding="10.6.22")],
        references=["https://www.drupal.org/security"],
        kev=True,
        kev_due_date=date(2026, 11, 27),
        epss=0.13979,
        epss_percentile=0.97216,
    )

    restored = Cve.from_dict(original.to_dict())

    assert restored == original
    payload = original.to_dict()
    assert payload["published"] == "2026-11-26T14:15:00+00:00"
    assert payload["kev_due_date"] == "2026-11-27"


def test_cve_from_dict_minimal_record() -> None:
    cve = Cve.from_dict({"id": "CVE-1999-0001"})
    assert cve.id == "CVE-1999-0001"
    assert cve.scores == []
    assert cve.cpes == []
    assert cve.published is None
    assert cve.kev is False
    assert cve.kev_due_date is None


def test_cpe_match_extracts_vendor_and_product() -> None:
    match = CpeMatch(
        criteria="cpe:2.3:a:traefik:traefik:*:*:*:*:*:*:*:*",
        version_start_including="3.0.0",
        version_end_excluding="3.7.18",
    )
    assert match.vendor == "traefik"
    assert match.product == "traefik"
    assert match.matches_version("3.0.0") is True
    assert match.matches_version("3.7.17") is True
    assert match.matches_version("3.7.18") is False
    assert match.matches_version("2.11.62") is False


def test_cpe_match_rejects_truncated_criteria() -> None:
    malformed = CpeMatch(criteria="cpe:2.3:a:drupal")
    assert malformed.vendor is None
    assert malformed.product is None


def test_cpe_match_dict_round_trip() -> None:
    match = CpeMatch(
        criteria="cpe:2.3:a:drupal:drupal:*:*:*:*:*:*:*:*",
        vulnerable=True,
        version_start_including="11.0.0",
        version_end_excluding="11.3.22",
    )
    assert CpeMatch.from_dict(match.to_dict()) == match


@pytest.mark.parametrize(
    ("status", "confidence", "expected"),
    [
        (Status.VULNERABLE, Confidence.MEDIUM, True),
        (Status.VULNERABLE, Confidence.HIGH, True),
        (Status.VULNERABLE, Confidence.CONFIRMED, True),
        (Status.VULNERABLE, Confidence.LOW, False),
        (Status.VULNERABLE, Confidence.INFORMATIONAL, False),
        (Status.NOT_VULNERABLE, Confidence.CONFIRMED, False),
        (Status.UNKNOWN, Confidence.CONFIRMED, False),
        (Status.ERROR, Confidence.CONFIRMED, False),
    ],
)
def test_finding_is_actionable_truth_table(
    status: Status, confidence: Confidence, expected: bool
) -> None:
    finding = Finding(
        cve_id="CVE-2026-132165",
        status=status,
        confidence=confidence,
        title="test finding",
        summary="test summary",
    )
    assert finding.is_actionable is expected
    assert finding.to_dict()["actionable"] is expected


def test_target_normalises_url_and_host() -> None:
    target = Target(url="https://Example.test:8443/base/", product="drupal", version="10.6.21")
    assert target.url == "https://Example.test:8443/base"
    assert target.host == "Example.test"
    assert Target().host is None
    assert target.to_dict()["host"] == "Example.test"
    assert target.to_dict()["product"] == "drupal"
