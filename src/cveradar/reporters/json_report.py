"""Stable JSON report.

CI jobs, ticket automation and diff-based review consume this document, so the
envelope is versioned and the key order is fixed: a diff between two runs must
show changed data, never changed formatting. Counts are computed once in
:func:`summarize` so every other reporter can quote the same numbers.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Final

from ..models import Finding, Severity, Status

__all__ = ["GENERATOR", "SCHEMA_VERSION", "render", "summarize"]

#: Bumped only when a consumer-visible shape changes.
SCHEMA_VERSION: Final[str] = "1.0"
GENERATOR: Final[str] = "cveradar"


def summarize(findings: list[Finding]) -> dict[str, Any]:
    """Count findings by status and severity in a fixed, diff-friendly order.

    The key order follows the model enums rather than insertion order of the
    input, so two scans of the same target produce byte-identical summaries
    even when detectors finish in a different order.
    """
    by_status: dict[str, int] = {status.value: 0 for status in Status}
    by_severity: dict[str, int] = {severity.value: 0 for severity in Severity}
    actionable = 0
    kev = 0
    targets: set[str] = set()
    for finding in findings:
        by_status[finding.status.value] += 1
        by_severity[finding.severity.value] += 1
        if finding.is_actionable:
            actionable += 1
        if finding.kev:
            kev += 1
        if finding.target:
            targets.add(finding.target)
    return {
        "total": len(findings),
        "actionable": actionable,
        "kev": kev,
        "targets": len(targets),
        "by_status": by_status,
        "by_severity": by_severity,
    }


def render(findings: list[Finding], *, title: str | None = None, indent: int = 2) -> str:
    """Render the versioned envelope described by ``SCHEMA_VERSION``.

    ``title`` is a presentation concern and deliberately absent from the
    envelope: machines key off ``schema_version``, and a free-text title in a
    machine document invites schema drift. ``indent`` <= 0 emits one compact
    line, which is what log shippers prefer.
    """
    document: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "generator": GENERATOR,
        "generated_at": _utc_now(),
        "summary": summarize(findings),
        "findings": [finding.to_dict() for finding in findings],
    }
    return json.dumps(document, indent=indent if indent > 0 else None, ensure_ascii=False) + "\n"


def _utc_now() -> str:
    """Second-resolution UTC timestamp.

    Sub-second precision would make otherwise identical reports differ, which
    defeats the point of a diffable artefact.
    """
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
