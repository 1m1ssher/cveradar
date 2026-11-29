"""SARIF 2.1.0 report.

SARIF is what code-scanning dashboards, DefectDojo and CI security gates
ingest, so this is the format that carries cveradar's prioritisation into the
tools developers already watch. Rules are keyed by CVE and each result keeps
the exploitation signals (KEV, priority) as properties, because an alert that
says "9.8, patch today" is worth more than an alert that only says "scanner
fired".

Findings whose status is ``not_vulnerable`` produce no result: SARIF models
problems, and a clean check is not one. Rules, by contrast, describe the
tool's catalogue and are emitted once per distinct CVE the scan touched, so a
merged SARIF log keeps a stable rule set even when this run found nothing to
report.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Final

from .. import __version__
from ..models import Finding, Status
from ..util import truncate

__all__ = ["SARIF_SCHEMA", "SARIF_VERSION", "render"]

SARIF_VERSION: Final[str] = "2.1.0"
#: SchemaStore serves the official OASIS 2.1.0 schema; this is the URI that
#: GitHub code scanning and other SARIF consumers validate against.
SARIF_SCHEMA: Final[str] = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_NAME: Final[str] = "cveradar"
TOOL_URI: Final[str] = "https://github.com/1m1ssher/cveradar"

_LEVEL: Final[dict[str, str]] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "none": "note",
    "unknown": "none",
}

# Findings carry a severity band, not the raw CVSS vector, so the rule exposes
# the lower bound of that band. It is deliberately conservative: claiming 9.0
# for a "critical" finding is honest when the real score is 9.8, claiming 9.8
# would be invented precision.
_SEVERITY_FLOOR: Final[dict[str, float]] = {
    "critical": 9.0,
    "high": 7.0,
    "medium": 4.0,
    "low": 0.1,
    "none": 0.0,
}

_RULE_NAME_INVALID: Final[re.Pattern[str]] = re.compile(r"[^A-Za-z0-9_-]")


def render(findings: list[Finding], *, title: str | None = None, indent: int = 2) -> str:
    """Render a single-run SARIF log.

    ``title`` is ignored because SARIF names the tool, not the scan; the
    document is meant to be merged with other runs. ``indent`` controls JSON
    pretty-printing, with <= 0 producing the compact form log pipelines expect.
    """
    reportable = [finding for finding in findings if finding.status is not Status.NOT_VULNERABLE]
    rules, rule_index = _build_rules(findings)
    document: dict[str, Any] = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "semanticVersion": __version__,
                        "informationUri": TOOL_URI,
                        "rules": rules,
                    }
                },
                "results": [_result(finding, rule_index) for finding in reportable],
            }
        ],
    }
    return json.dumps(document, indent=indent if indent > 0 else None, ensure_ascii=False) + "\n"


def _build_rules(findings: list[Finding]) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Group findings by CVE and return rules plus their ``ruleIndex`` map.

    Rules are sorted by CVE id so the document is stable regardless of the
    order detectors finished in. Duplicate CVEs collapse into one rule whose
    severity is the worst band observed, which is what a dashboard should
    surface when one CVE has several findings (e.g. version-only and active).
    """
    grouped: dict[str, list[Finding]] = {}
    for finding in findings:
        grouped.setdefault(finding.cve_id, []).append(finding)

    rules: list[dict[str, Any]] = []
    index: dict[str, int] = {}
    for position, cve_id in enumerate(sorted(grouped)):
        group = grouped[cve_id]
        worst = max(group, key=lambda item: item.severity.rank)
        summary = next((item.summary for item in group if item.summary), worst.title)
        references = next((item.references for item in group if item.references), [])
        properties: dict[str, Any] = {"tags": ["security", "cve"]}
        floor = _SEVERITY_FLOOR.get(worst.severity.value)
        if floor is not None:
            properties["security-severity"] = f"{floor:.1f}"
        rules.append(
            {
                "id": cve_id,
                "name": _rule_name(cve_id),
                "shortDescription": {"text": truncate(worst.title or cve_id, 200)},
                "fullDescription": {"text": truncate(summary or worst.title or cve_id, 1000)},
                "helpUri": references[0] if references else TOOL_URI,
                "properties": properties,
            }
        )
        index[cve_id] = position
    return rules, index


def _rule_name(cve_id: str) -> str:
    """Turn a CVE id into a SARIF identifier.

    SARIF rule names match ``^[a-zA-Z0-9_-]+$``; the hyphens in
    ``CVE-2026-137481`` are legal but the function also normalises the
    fallback identifiers detectors emit when no CVE is known.
    """
    return _RULE_NAME_INVALID.sub("_", cve_id) or "cveradar-finding"


def _result(finding: Finding, rule_index: dict[str, int]) -> dict[str, Any]:
    """Build one SARIF result, including the properties that drive triage."""
    position = rule_index.get(finding.cve_id)
    result: dict[str, Any] = {
        "ruleId": finding.cve_id,
        **({"ruleIndex": position} if position is not None else {}),
        "level": _LEVEL.get(finding.severity.value, "none"),
        "message": {"text": _message(finding)},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.target or "unknown"},
                }
            }
        ],
        "properties": {
            "status": finding.status.value,
            "confidence": finding.confidence.value,
            "kev": finding.kev,
            "priority": finding.priority,
        },
        "partialFingerprints": {
            "primaryLocationLineHash": _fingerprint(finding),
        },
    }
    if finding.detector:
        result["properties"]["detector"] = finding.detector
    return result


def _message(finding: Finding) -> str:
    """Compose a one-paragraph alert body from the title and the summary."""
    title = " ".join(finding.title.split())
    summary = " ".join(finding.summary.split())
    if title and summary and summary != title:
        return truncate(f"{title}: {summary}", 1000)
    return truncate(summary or title or finding.cve_id, 1000)


def _fingerprint(finding: Finding) -> str:
    """A stable dedupe key for (CVE, target).

    ``hash()`` is salted per process and would make every CI run look like a
    new alert, so the digest is SHA-256 rendered as hex: same pair, same value,
    on every machine and every Python version.
    """
    material = f"{finding.cve_id}\x00{finding.target or 'unknown'}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]
