"""CLI exit codes and end-to-end command wiring.

Scans here use ``--product drupal --version <build>``, which the detector answers
from the supplied string: no transport call is made, and the shared
``HttpxClient`` is only constructed and closed. Every database is a ``tmp_path``
file so nothing leaks into the user's cache directory.
"""

from __future__ import annotations

import json
import runpy
import sys
from pathlib import Path

import pytest

from conftest import drupal_cve, traefik_cve
from cveradar.cli import main
from cveradar.engines.base import Detector
from cveradar.models import CpeMatch, Cve, CvssScore, Finding, Target
from cveradar.store import Store


def scan_args(db: Path, *extra: str, version: str = "10.6.21") -> list[str]:
    return [
        "scan",
        "--product",
        "drupal",
        "--version",
        version,
        "--format",
        "json",
        "--db",
        str(db),
        *extra,
    ]


def test_version_command(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["version"]) == 0
    out = capsys.readouterr().out
    assert "cveradar 0.1.0" in out
    assert "detectors: 3" in out


def test_detectors_command(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["detectors"]) == 0
    out = capsys.readouterr().out
    for name in ("traefik-cve-2026-137481", "drupal-cve-2026-132165", "generic-cpe"):
        assert name in out


def test_scan_without_a_target_is_a_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan"]) == 2
    assert "nothing to scan" in capsys.readouterr().err


def test_scan_version_requires_a_product(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", "--version", "1.2.3"]) == 2
    assert "--version needs --product" in capsys.readouterr().err


def test_unknown_format_exits_two(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["scan", "--url", "https://example.test", "--format", "bogus"])
    assert excinfo.value.code == 2
    assert "invalid choice" in capsys.readouterr().err


def test_unknown_detector_is_a_usage_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main([*scan_args(tmp_path / "scan.db"), "--detector", "no-such-detector"])
    assert code == 2
    assert "unknown detector" in capsys.readouterr().err


def test_no_command_exits_two(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main([])
    assert excinfo.value.code == 2
    assert "usage:" in capsys.readouterr().err


def test_python_m_entry_point(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["cveradar", "version"])

    with pytest.raises(SystemExit) as excinfo:
        runpy.run_module("cveradar.__main__", run_name="__main__")

    assert excinfo.value.code == 0
    assert "cveradar 0.1.0" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("version", "fail_on", "expected"),
    [
        ("10.6.21", "any", 1),
        ("10.6.21", "critical", 1),
        ("10.6.21", "none", 0),
        ("10.6.22", "any", 0),
    ],
)
def test_fail_on_follows_the_verdict(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    version: str,
    fail_on: str,
    expected: int,
) -> None:
    code = main([*scan_args(tmp_path / "scan.db", version=version), "--fail-on", fail_on])
    assert code == expected

    payload = json.loads(capsys.readouterr().out)
    assert len(payload["findings"]) == 1
    status = payload["findings"][0]["status"]
    assert status == ("vulnerable" if version == "10.6.21" else "not_vulnerable")


def test_fail_on_kev_uses_the_cached_record(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db = tmp_path / "scan.db"
    with Store(db) as store:
        store.upsert(drupal_cve())

    code = main([*scan_args(db), "--fail-on", "kev"])

    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    finding = payload["findings"][0]
    assert finding["kev"] is True
    assert finding["priority"] == 78


def test_scan_writes_the_report_to_a_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "reports" / "report.json"
    code = main([*scan_args(tmp_path / "scan.db"), "--output", str(output)])

    assert code == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "report written to" in captured.err
    document = json.loads(output.read_text(encoding="utf-8"))
    assert document["findings"][0]["status"] == "vulnerable"


def test_explain_prints_the_priority_arithmetic(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db = tmp_path / "explain.db"
    with Store(db) as store:
        store.upsert(drupal_cve())

    assert main(["explain", "cve-2026-132165", "--db", str(db)]) == 0

    out = capsys.readouterr().out
    assert "why this ranks 78/100" in out
    assert "priority = 40*(cvss/10) + 25*epss + 35*kev" in out
    assert "= 39.20 + 3.49 + 35.00" in out
    assert "-> 78/100" in out
    assert "Patch or isolate now" in out
    assert "2026-11-27" in out


def test_explain_without_kev_recommends_the_patch_cycle(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db = tmp_path / "explain.db"
    with Store(db) as store:
        store.upsert(traefik_cve())

    assert main(["explain", "CVE-2026-137481", "--db", str(db)]) == 0

    out = capsys.readouterr().out
    assert "why this ranks 37/100" in out
    assert "not in the KEV catalogue" in out
    assert "Schedule remediation soon" in out


def test_list_prints_the_priority_table(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db = tmp_path / "list.db"
    with Store(db) as store:
        store.upsert_many([drupal_cve(), traefik_cve()])

    assert main(["list", "--db", str(db)]) == 0

    out = capsys.readouterr().out
    assert "CVE-2026-132165" in out
    assert "CVE-2026-137481" in out
    assert "2 of 2 stored CVEs" in out


def test_list_json_format(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db = tmp_path / "list.db"
    with Store(db) as store:
        store.upsert_many([drupal_cve(), traefik_cve()])

    assert main(["list", "--format", "json", "--db", str(db)]) == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 2
    assert payload["stored"] == 2
    assert [cve["id"] for cve in payload["cves"]] == [
        "CVE-2026-132165",
        "CVE-2026-137481",
    ]


def test_list_on_an_empty_store_is_not_an_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["list", "--db", str(tmp_path / "empty.db")]) == 0
    assert "no stored CVEs matched" in capsys.readouterr().out


def test_cve_prints_a_cached_record(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db = tmp_path / "cve.db"
    with Store(db) as store:
        store.upsert(drupal_cve())

    assert main(["cve", "cve-2026-132165", "--db", str(db)]) == 0

    out = capsys.readouterr().out
    assert out.startswith("CVE-2026-132165")
    assert "78/100" in out
    assert "known exploited" in out
    assert "CWE-306" in out


def test_invalid_cve_id_is_a_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["cve", "not-a-cve"]) == 2
    assert "is not a CVE identifier" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("extra", "message"),
    [
        (["--max-requests", "0"], "--max-requests must be at least 1"),
        (["--timeout", "0"], "--timeout must be positive"),
    ],
)
def test_scan_rejects_invalid_limits(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    extra: list[str],
    message: str,
) -> None:
    assert main([*scan_args(tmp_path / "scan.db"), *extra]) == 2
    assert message in capsys.readouterr().err


def test_list_kev_only_filter(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db = tmp_path / "list.db"
    with Store(db) as store:
        store.upsert_many([drupal_cve(), traefik_cve()])

    assert main(["list", "--kev", "--db", str(db)]) == 0

    out = capsys.readouterr().out
    assert "CVE-2026-132165" in out
    assert "CVE-2026-137481" not in out
    assert "1 of 2 stored CVEs" in out


class _BrokenDetector(Detector):
    """A deliberately contract-violating detector: detect() raises."""

    name = "broken-detector"
    cve_ids = ("CVE-2026-132165",)
    summary = "raises to prove a scan survives a broken detector"

    def detect(self, target: Target, cve: Cve | None = None) -> Finding:
        raise RuntimeError("kaboom")


def test_a_crashing_detector_becomes_an_error_finding(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("cveradar.cli._select_detectors", lambda args: [_BrokenDetector])

    code = main(
        [
            "scan",
            "--url",
            "https://host.example",
            "--format",
            "json",
            "--db",
            str(tmp_path / "scan.db"),
        ]
    )

    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert len(payload["findings"]) == 1
    finding = payload["findings"][0]
    assert finding["status"] == "error"
    assert finding["detector"] == "broken-detector"
    assert "kaboom" in finding["summary"]


class _FakeHttp:
    def __enter__(self) -> _FakeHttp:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class _FakeNvd:
    def __init__(self, **kwargs: object) -> None:
        self.kwargs = kwargs

    def search(self, **kwargs: object) -> list[Cve]:
        return [drupal_cve()]


class _FakeKev:
    def __init__(self, **kwargs: object) -> None:
        self.kwargs = kwargs

    def enrich(self, cves: list[Cve]) -> list[Cve]:
        return cves


class _FakeEpss:
    def __init__(self, **kwargs: object) -> None:
        self.kwargs = kwargs

    def enrich(self, cves: list[Cve]) -> list[Cve]:
        return cves


def test_refresh_stores_the_enriched_records(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("cveradar.util.HttpxClient", _FakeHttp)
    monkeypatch.setattr("cveradar.feeds.nvd.NvdClient", _FakeNvd)
    monkeypatch.setattr("cveradar.feeds.kev.KevCatalog", _FakeKev)
    monkeypatch.setattr("cveradar.feeds.epss.EpssClient", _FakeEpss)
    monkeypatch.setattr("cveradar.cli._cache_dir", lambda: tmp_path)

    db = tmp_path / "refresh.db"
    assert main(["refresh", "--days", "7", "--db", str(db)]) == 0

    out = capsys.readouterr().out
    assert "nvd: 1 critical CVEs from the last 7 days" in out
    assert "kev: 1 known exploited" in out
    assert "epss: 1 scored" in out
    assert "store: 1 upserted (1 total)" in out

    with Store(db) as store:
        assert store.get("CVE-2026-132165") is not None


def test_cve_without_a_bespoke_detector_falls_back_to_generic_cpe(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A CPE-only CVE must be answerable offline via ``--cve --product --version``.

    Regression: selection went through ``for_cve`` alone, and the wildcard
    detector declares no CVE ids, so ``--cve`` was a dead end for every product
    without a bespoke detector -- including the documented ``generic-cpe`` route.
    """
    db = tmp_path / "generic.db"
    routeros = Cve(
        id="CVE-2026-86060",
        description="RouterOS argument-handling flaw in the SSH login path.",
        scores=[CvssScore(version="3.1", base_score=9.8, source="nvd@nist.gov")],
        cpes=[
            CpeMatch(
                criteria="cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*",
                version_start_including="6.0",
                version_end_excluding="6.49.21",
            )
        ],
    )
    with Store(db) as store:
        store.upsert(routeros)

    code = main(
        [
            "scan",
            "--cve",
            "CVE-2026-86060",
            "--product",
            "routeros",
            "--version",
            "6.49.20",
            "--format",
            "json",
            "--db",
            str(db),
        ]
    )

    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    finding = payload["findings"][0]
    assert finding["detector"] == "generic-cpe"
    assert finding["status"] == "vulnerable"
