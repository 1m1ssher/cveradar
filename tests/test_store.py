"""SQLite persistence: filters, ordering and reopen behaviour.

The store is the only stateful component, so these tests lean on ``tmp_path``
and reopen the same file to prove the JSON column survives a process boundary.
"""

from __future__ import annotations

import sqlite3
from datetime import date, datetime, timezone
from pathlib import Path

import pytest

from conftest import drupal_cve, traefik_cve
from cveradar.models import Cve, CvssScore, Severity
from cveradar.store import SCHEMA_VERSION, Store


def low_cve() -> Cve:
    return Cve(
        id="CVE-2026-000042",
        description="A low-severity record used to exercise the severity filter.",
        scores=[CvssScore(version="3.1", base_score=3.1)],
        published=datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc),
    )


def test_upsert_get_and_count(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "cves.db"
    with Store(path) as store:
        store.upsert(drupal_cve())

        loaded = store.get("cve-2026-132165")
        assert loaded is not None
        assert loaded.id == "CVE-2026-132165"
        assert loaded.priority == 78
        assert loaded.kev is True
        assert loaded.kev_due_date == date(2026, 11, 27)
        assert loaded.cvss_score == pytest.approx(9.8)
        assert loaded.cwes == ["CWE-306"]
        assert store.count() == 1

    assert path.is_file()


def test_reopening_the_same_path_still_reads_the_record(tmp_path: Path) -> None:
    path = tmp_path / "cves.db"
    first = Store(path)
    first.upsert(drupal_cve())
    first.close()

    reopened = Store(path)
    try:
        assert reopened.get("CVE-2026-132165") is not None
        assert reopened.count() == 1
    finally:
        reopened.close()


def test_context_manager_closes_and_reconnects(tmp_path: Path) -> None:
    store = Store(tmp_path / "cves.db")
    with store:
        store.upsert(drupal_cve())

    with pytest.raises(RuntimeError, match="Store is closed"):
        store.get("CVE-2026-132165")

    # The same object can be reused; entering reconnects.
    with store:
        assert store.count() == 1
    store.close()


def test_list_orders_by_priority_then_filters(tmp_path: Path) -> None:
    with Store(tmp_path / "cves.db") as store:
        store.upsert_many([traefik_cve(), low_cve(), drupal_cve()])

        assert [cve.id for cve in store.list()] == [
            "CVE-2026-132165",
            "CVE-2026-137481",
            "CVE-2026-000042",
        ]
        assert [cve.id for cve in store.list(severity=Severity.CRITICAL)] == [
            "CVE-2026-132165",
            "CVE-2026-137481",
        ]
        assert [cve.id for cve in store.list(severity=Severity.LOW)] == ["CVE-2026-000042"]
        assert [cve.id for cve in store.list(kev_only=True)] == ["CVE-2026-132165"]
        assert [cve.id for cve in store.list(limit=1)] == ["CVE-2026-132165"]
        assert store.list(limit=0) == []
        assert store.list(severity=Severity.NONE) == []


def test_priority_order_puts_kev_ahead_of_a_higher_cvss(tmp_path: Path) -> None:
    plain_critical = Cve(
        id="CVE-2026-111111",
        scores=[CvssScore(version="3.1", base_score=9.8)],
    )
    exploited_moderate = Cve(
        id="CVE-2026-222222",
        scores=[CvssScore(version="3.1", base_score=8.0)],
        kev=True,
    )
    assert plain_critical.priority == 39
    assert exploited_moderate.priority == 67

    with Store(tmp_path / "cves.db") as store:
        store.upsert_many([plain_critical, exploited_moderate])
        assert [cve.id for cve in store.list()] == ["CVE-2026-222222", "CVE-2026-111111"]


def test_upsert_updates_derived_columns_and_counts_distinct_ids(tmp_path: Path) -> None:
    first = drupal_cve()
    updated = drupal_cve()
    updated.description = "updated description"
    updated.kev = False
    updated.epss = 0.0
    updated.kev_due_date = None

    with Store(tmp_path / "cves.db") as store:
        written = store.upsert_many([first, updated, traefik_cve()])
        assert written == 2
        assert store.count() == 2

        loaded = store.get(first.id)
        assert loaded is not None
        assert loaded.description == "updated description"
        assert loaded.kev is False
        assert loaded.kev_due_date is None
        assert loaded.priority == 39
        assert [cve.id for cve in store.list(kev_only=True)] == []


def test_get_normalises_ids_and_misses_cleanly(tmp_path: Path) -> None:
    with Store(tmp_path / "cves.db") as store:
        store.upsert(drupal_cve())
        assert store.get("  cve-2026-132165  ") is not None
        assert store.get("CVE-1999-0001") is None
        assert store.get("") is None


def test_default_uses_the_configured_database(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "default.db"
    monkeypatch.setenv("CVERADAR_DB", str(target))

    store = Store.default()
    try:
        assert store.path == target
        assert store.count() == 0
    finally:
        store.close()

    assert target.is_file()


def test_schema_version_is_recorded(tmp_path: Path) -> None:
    path = tmp_path / "cves.db"
    with Store(path):
        pass

    connection = sqlite3.connect(path)
    try:
        row = connection.execute("PRAGMA user_version").fetchone()
    finally:
        connection.close()
    assert row is not None
    assert row[0] == SCHEMA_VERSION
