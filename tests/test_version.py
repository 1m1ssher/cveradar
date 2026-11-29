"""Version parsing and range matching.

The Drupal advisory is the reason this file exists: NVD's CPE bounds are
exclusive, so ``10.6.22`` is the *fixed* release, not the first affected one.
Every bound kind is asserted directly so a lenient parser cannot hide a
boundary regression.
"""

from __future__ import annotations

import pytest

from cveradar.version import (
    compare_versions,
    is_at_least,
    is_older_than,
    parse_version,
    strip_epoch,
    version_in_range,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("3.7.18", (3, 7, 18)),
        ("v2.11.62", (2, 11, 62)),
        ("V2.11.62", (2, 11, 62)),
        ("1.03.B01", (1, 3, 1)),
        ("15.03.06.48_multi_TDE01", (15, 3, 6, 48, 1)),
        ("3.8.0-rc.1", (3, 8, 0, 1)),
        ("  3.7.18  ", (3, 7, 18)),
        ("", ()),
        ("not-a-version", ()),
    ],
)
def test_parse_version_handles_vendor_spellings(raw: str, expected: tuple[int, ...]) -> None:
    assert parse_version(raw) == expected


def test_strip_epoch_only_drops_numeric_prefixes() -> None:
    assert strip_epoch("1:2.4.1") == "2.4.1"
    assert strip_epoch("2.4.1") == "2.4.1"
    assert strip_epoch("release:2.4.1") == "release:2.4.1"


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("3.7.18", "3.7.18", 0),
        # Missing components are zero, not a different version.
        ("3.7", "3.7.0", 0),
        ("3.7.0", "3.7", 0),
        ("3.7.1", "3.7", 1),
        ("3.6.9", "3.7.0", -1),
        ("2.11.62", "3.0.0", -1),
        ("3.8.0-rc.1", "3.7.18", 1),
    ],
)
def test_compare_versions(left: str, right: str, expected: int) -> None:
    assert compare_versions(left, right) == expected


@pytest.mark.parametrize(
    ("version", "bounds", "expected"),
    [
        # start_including is inclusive.
        ("11.0.0", {"start_including": "11.0.0", "end_excluding": "11.3.22"}, True),
        ("10.9.9", {"start_including": "11.0.0", "end_excluding": "11.3.22"}, False),
        # start_excluding rejects the boundary itself.
        ("3.7.18", {"start_excluding": "3.7.18"}, False),
        ("3.7.19", {"start_excluding": "3.7.18"}, True),
        # end_including accepts the boundary itself.
        ("10.6.22", {"end_including": "10.6.22"}, True),
        ("10.6.23", {"end_including": "10.6.22"}, False),
        # end_excluding is the Drupal shape: the named build is already fixed.
        ("10.6.21", {"end_excluding": "10.6.22"}, True),
        ("10.6.22", {"end_excluding": "10.6.22"}, False),
        ("11.3.21", {"start_including": "11.0.0", "end_excluding": "11.3.22"}, True),
        ("11.3.22", {"start_including": "11.0.0", "end_excluding": "11.3.22"}, False),
        # Everything at once, to prove the bounds compose.
        (
            "11.4.12",
            {
                "start_including": "11.4.0",
                "end_including": "11.4.13",
                "start_excluding": "11.3.99",
            },
            True,
        ),
    ],
)
def test_version_in_range_bound_kinds(
    version: str, bounds: dict[str, str], expected: bool
) -> None:
    assert version_in_range(version, **bounds) is expected


@pytest.mark.parametrize("version", ["", "   ", "latest", "n/a"])
def test_unparseable_version_is_not_in_a_bounded_range(version: str) -> None:
    assert version_in_range(version, end_excluding="10.6.22") is False
    assert version_in_range(version, start_including="1.0.0") is False


def test_unparseable_version_is_inside_an_unbounded_range() -> None:
    # An all-wildcard CPE means "every version"; the docstring promises this.
    assert version_in_range("") is True
    assert version_in_range("latest") is True


def test_is_older_than_and_is_at_least_are_complementary() -> None:
    assert is_older_than("3.7.17", "3.7.18") is True
    assert is_older_than("3.7.18", "3.7.18") is False
    assert is_at_least("3.7.18", "3.7.18") is True
    assert is_at_least("2.11.61", "2.11.62") is False
    assert is_at_least("3.8.0", "3.7.18") is True
