"""Markdown report.

Markdown is the format a human forwards: the ticket, the weekly security note,
the incident write-up. It therefore leads with the decision (how much is
actually actionable, how much is known-exploited), then gives each actionable
finding enough evidence and remediation text to defend that decision without a
second tool.
"""

from __future__ import annotations

from typing import Final

from ..models import Evidence, Finding
from ..util import truncate

__all__ = ["render"]

_DEFAULT_TITLE: Final[str] = "cveradar report"
_CELL_LIMIT: Final[int] = 80
_MAX_LIST_INDENT: Final[int] = 3


def render(findings: list[Finding], *, title: str | None = None, indent: int = 2) -> str:
    """Render the summary table plus one section per actionable finding.

    ``indent`` indents list items, clamped to 0-3 spaces: in Markdown four or
    more leading spaces turn a list item into a code block, so an operator
    asking for ``indent=4`` would silently get unrendered bullets.
    """
    heading = title or _DEFAULT_TITLE
    pad = " " * min(max(0, indent), _MAX_LIST_INDENT)
    actionable = [finding for finding in findings if finding.is_actionable]

    lines = [
        f"# {heading}",
        "",
        _executive_summary(findings),
        "",
        "## Findings",
        "",
        _summary_table(findings),
        "",
    ]
    if actionable:
        for finding in actionable:
            lines.extend(_finding_section(finding, pad))
    else:
        lines.extend(
            [
                "## Actionable findings",
                "",
                "None. Every finding was clean, unknown, or below medium confidence.",
                "",
            ]
        )
    return "\n".join(lines).rstrip("\n") + "\n"


def _executive_summary(findings: list[Finding]) -> str:
    """State the two numbers a reader needs before scrolling: actionable, KEV."""
    total = len(findings)
    if total == 0:
        return "No findings were produced, so there is nothing to triage in this report."
    actionable = sum(1 for finding in findings if finding.is_actionable)
    kev = sum(1 for finding in findings if finding.kev)
    kev_actionable = sum(1 for finding in findings if finding.kev and finding.is_actionable)
    kev_sentence = (
        f"**{kev} {'is' if kev == 1 else 'are'} listed in CISA KEV**"
        f"{f', {kev_actionable} of which actionable.' if kev else '.'}"
    )
    return (
        f"**{actionable} of {total} findings are actionable** "
        "(status vulnerable at medium confidence or better). "
        f"{kev_sentence}"
    )


def _summary_table(findings: list[Finding]) -> str:
    """One row per finding so a reviewer can scan status before reading detail."""
    if not findings:
        return "_No findings._"
    lines = [
        "| CVE | Severity | Priority | KEV | Status | Target |",
        "| --- | --- | ---: | :---: | --- | --- |",
    ]
    for finding in findings:
        kev = "yes" if finding.kev else "no"
        lines.append(
            f"| {_cell(finding.cve_id)} | {_cell(finding.severity.value)} | "
            f"{finding.priority} | {kev} | {_cell(finding.status.value)} | "
            f"{_cell(finding.target or 'unknown')} |"
        )
    return "\n".join(lines)


def _finding_section(finding: Finding, pad: str) -> list[str]:
    """Expand one actionable finding into its own H2 with evidence and fix."""
    heading = f"## {finding.cve_id}"
    if finding.title:
        heading += f" \u2014 {' '.join(finding.title.split())}"
    meta = [
        f"**Severity:** {finding.severity.value}",
        f"**Priority:** {finding.priority}/100",
        f"**Confidence:** {finding.confidence.value}",
        f"**Status:** {finding.status.value}",
        f"**KEV:** {'yes' if finding.kev else 'no'}",
    ]
    if finding.detector:
        meta.append(f"**Detector:** {finding.detector}")
    meta.append(f"**Target:** {finding.target or 'unknown'}")

    lines = [heading, "", " \u00b7 ".join(meta), ""]
    lines.extend(["### Summary", "", _paragraph(finding.summary or finding.title), ""])

    lines.extend(["### Evidence", ""])
    if finding.evidence:
        lines.extend(f"{pad}- {_evidence(evidence)}" for evidence in finding.evidence)
    else:
        lines.append(f"{pad}- No evidence was attached to this finding.")
    lines.append("")

    lines.extend(
        [
            "### Remediation",
            "",
            _paragraph(
                finding.remediation or "No remediation guidance was supplied by the detector."
            ),
            "",
            "### References",
            "",
        ]
    )
    if finding.references:
        lines.extend(f"{pad}- {reference}" for reference in finding.references)
    else:
        lines.append(f"{pad}- No references were recorded.")
    lines.append("")
    return lines


def _evidence(evidence: Evidence) -> str:
    """Render one observed fact, keeping the structured data in the same line."""
    detail = " ".join(evidence.detail.split())
    text = f"**{evidence.kind}**: {detail}" if detail else f"**{evidence.kind}**"
    if evidence.data:
        pairs = ", ".join(f"{key}={value}" for key, value in sorted(evidence.data.items()))
        text += f" ({truncate(pairs, _CELL_LIMIT)})"
    return text


def _paragraph(text: str | None) -> str:
    collapsed = " ".join((text or "").split())
    return collapsed or "Not recorded."


def _cell(value: str) -> str:
    """Keep table cells on one row and escape the Markdown column separator."""
    return truncate(value, _CELL_LIMIT).replace("|", "\\|")
