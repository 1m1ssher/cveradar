"""Reporters: stable machine formats and the human formats that mirror them.

The JSON and SARIF envelopes are consumed by CI, so their shape is asserted
rather than eyeballed: version strings, one rule per CVE, critical mapped to
``error``, and no SARIF result for a clean ``not_vulnerable`` check.
"""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from conftest import sample_findings
from cveradar.models import Confidence, Finding, Severity, Status
from cveradar.reporters import available, render


def test_available_formats_are_stable() -> None:
    assert available() == ["console", "json", "sarif", "markdown"]


@pytest.mark.parametrize("fmt", ["console", "json", "sarif", "markdown"])
def test_every_reporter_returns_text_for_empty_and_populated_input(fmt: str) -> None:
    empty = render([], fmt)
    assert isinstance(empty, str)
    assert empty

    populated = render(sample_findings(), fmt)
    assert isinstance(populated, str)
    assert populated


def test_render_rejects_an_unknown_format() -> None:
    with pytest.raises(ValueError, match="unknown report format"):
        render([], "bogus")


def test_render_format_names_are_case_and_space_tolerant() -> None:
    document = json.loads(render([], " JSON "))
    assert document["schema_version"] == "1.0"


# -- JSON ------------------------------------------------------------------


def test_json_report_envelope_and_counts() -> None:
    findings = sample_findings()
    document = json.loads(render(findings, "json"))

    assert document["schema_version"] == "1.0"
    assert document["generator"] == "cveradar"
    assert isinstance(document["generated_at"], str)
    assert document["summary"]["total"] == 3
    assert document["summary"]["actionable"] == 2
    assert document["summary"]["kev"] == 1
    assert document["summary"]["targets"] == 3
    assert document["summary"]["by_status"]["vulnerable"] == 2
    assert document["summary"]["by_status"]["not_vulnerable"] == 1
    assert document["summary"]["by_severity"]["critical"] == 2

    assert len(document["findings"]) == 3
    first = document["findings"][0]
    assert first["cve_id"] == findings[0].cve_id
    assert first["status"] == "vulnerable"
    assert first["confidence"] == "confirmed"
    assert first["kev"] is True
    assert first["priority"] == 78
    assert first["actionable"] is True
    assert first["evidence"][0]["kind"] == "version"

    clean = document["findings"][2]
    assert clean["status"] == "not_vulnerable"
    assert clean["actionable"] is False


def test_json_indent_zero_is_a_single_line() -> None:
    compact = render([], "json", indent=0)
    assert compact.rstrip("\n").count("\n") == 0
    assert json.loads(compact)["findings"] == []


# -- SARIF -----------------------------------------------------------------


def test_sarif_is_2_1_0_with_a_rule_per_cve() -> None:
    findings = sample_findings()
    document = json.loads(render(findings, "sarif"))

    assert document["version"] == "2.1.0"
    assert document["$schema"].endswith("sarif-2.1.0.json")
    run = document["runs"][0]
    assert run["tool"]["driver"]["name"] == "cveradar"

    rules = run["tool"]["driver"]["rules"]
    assert {rule["id"] for rule in rules} == {finding.cve_id for finding in findings}
    assert all(isinstance(rule["properties"]["security-severity"], str) for rule in rules)
    assert all(rule["helpUri"] for rule in rules)


def test_sarif_maps_critical_to_error_and_drops_clean_results() -> None:
    findings = sample_findings()
    run = json.loads(render(findings, "sarif"))["runs"][0]

    results = run["results"]
    # Three findings, but the not_vulnerable one is not a SARIF result.
    assert len(results) == 2
    by_rule = {result["ruleId"]: result for result in results}
    assert "CVE-2026-999001" not in by_rule

    critical = by_rule["CVE-2026-132165"]
    assert critical["level"] == "error"
    assert critical["properties"]["kev"] is True
    assert critical["properties"]["priority"] == 78
    assert critical["properties"]["detector"] == "drupal-cve-2026-132165"
    assert len(critical["partialFingerprints"]["primaryLocationLineHash"]) == 32
    assert critical["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == (
        "https://drupal.example"
    )


def test_sarif_maps_medium_severity_to_warning() -> None:
    finding = Finding(
        cve_id="CVE-2026-000003",
        status=Status.VULNERABLE,
        confidence=Confidence.MEDIUM,
        title="Medium band",
        summary="A medium-severity finding.",
        severity=Severity.MEDIUM,
        target="https://medium.example",
    )
    result = json.loads(render([finding], "sarif"))["runs"][0]["results"][0]
    assert result["level"] == "warning"


def test_sarif_collapses_duplicate_cves_into_one_rule() -> None:
    first = sample_findings()[0]
    second = replace(first, title="The same CVE seen from another angle")
    run = json.loads(render([first, second], "sarif"))["runs"][0]

    assert len(run["tool"]["driver"]["rules"]) == 1
    assert len(run["results"]) == 2
    assert {result["ruleIndex"] for result in run["results"]} == {0}


# -- Markdown --------------------------------------------------------------


def test_markdown_contains_the_table_and_actionable_sections() -> None:
    text = render(sample_findings(), "markdown", title="Nightly triage")

    assert text.startswith("# Nightly triage")
    assert "| CVE | Severity | Priority | KEV | Status | Target |" in text
    assert "| CVE-2026-132165 | critical | 78 | yes | vulnerable | https://drupal.example |" in text
    assert "## CVE-2026-132165" in text
    assert "CVE-2026-137481" in text
    assert "https://www.drupal.org/security" in text
    assert "**2 of 3 findings are actionable**" in text


def test_markdown_empty_report_says_so() -> None:
    text = render([], "markdown")
    assert "No findings were produced" in text
    assert "_No findings._" in text
    assert "## Actionable findings" in text


def test_markdown_indent_is_clamped_below_code_block_depth() -> None:
    text = render(sample_findings(), "markdown", indent=9)
    assert not any(line.startswith("    - ") for line in text.splitlines())
    assert any(line.startswith("   - **version**") for line in text.splitlines())


# -- console ---------------------------------------------------------------


def test_console_has_no_ansi_escapes_when_no_color_is_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NO_COLOR", "1")

    assert "\x1b[" not in render([], "console")
    text = render(sample_findings(), "console")
    assert "\x1b[" not in text
    assert "CVE-2026-132165" in text
    assert "2 actionable" in text
    assert "1 KEV-listed" in text


def test_console_uses_the_supplied_title() -> None:
    text = render([], "console", title="Quarterly exposure review")
    assert "Quarterly exposure review" in text
    assert "No findings." in text


def test_console_degrades_to_plain_text_without_rich(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("cveradar.reporters.console._rich_available", lambda: False)

    text = render(sample_findings(), "console")

    assert text.startswith("cveradar scan\n")
    assert "CVE-2026-132165" in text
    assert "\x1b[" not in text
    assert "\u2500" not in text  # no rich box-drawing characters
    empty = render([], "console")
    assert empty.endswith("No findings.\n")
