"""Offline CPE matcher for any CVE that carries ``cpeMatch`` ranges.

Not every advisory in the store has a bespoke detector. When the operator knows
the deployed product and version, NVD's own configuration data can answer the
only question this toolkit asks: *is this build inside a vulnerable range?*
This module runs that comparison with no network traffic at all, which makes it
safe to use against inventories and air-gapped asset lists.

The verdict is a statement about the CPE data, not about a host: a match proves
the supplied version falls inside a published range, and a non-match is only as
good as NVD's coverage. Confidence therefore stops at HIGH, and a missing
product entry is reported as UNKNOWN rather than as a clean result.
"""

from __future__ import annotations

from ..engines.base import Detector
from ..engines.registry import register
from ..models import Confidence, CpeMatch, Cve, Evidence, Finding, Severity, Status, Target
from ..version import parse_version

__all__ = ["GenericCpeDetector"]


@register
class GenericCpeDetector(Detector):
    """Match ``product``/``version`` against a CVE record's CPE intervals."""

    name = "generic-cpe"
    # Product-driven: it declares no cve_ids and takes the identifier from the
    # record it is handed. `wildcard` exempts it from the registration check
    # that otherwise requires a fixed CVE or product list.
    cve_ids = ()
    wildcard = True
    summary = (
        "Compares a caller-supplied product and version with the vulnerable CPE ranges on "
        "a CVE record. Offline by design: it proves whether the stated build is in the "
        "published range, not whether a live host is running it."
    )
    products: tuple[str, ...] = ()
    requires_network = False
    supports_active = False
    remediation = (
        "Apply the vendor fix for the matched CPE range and confirm the fixed release "
        "against the references on the CVE record."
    )

    # -- public contract -------------------------------------------------
    def detect(self, target: Target, cve: Cve | None = None) -> Finding:
        """Evaluate the first vulnerable CPE interval that contains ``version``."""
        try:
            return self._detect(target, cve)
        except Exception as exc:
            return self.error(target, exc, cve)

    # -- matching --------------------------------------------------------
    def _detect(self, target: Target, cve: Cve | None) -> Finding:
        if cve is None:
            return self.unknown(
                target,
                "Generic CPE matching needs a CVE record with cpeMatch entries; fetch the "
                "CVE first (cveradar cve <id>) and pass the record to this detector.",
            )

        product = (target.product or self.options.product or "").strip()
        version = (target.version or self.options.version or "").strip()

        if not product:
            return self.unknown(
                target,
                "No product was supplied. Pass --product with the CPE product token, for "
                "example 'traefik' or 'drupal'.",
                cve,
            )
        if not version:
            return self.unknown(
                target,
                "No version was supplied. Pass --version with the deployed build so it can "
                "be compared with the record's CPE intervals.",
                cve,
            )
        if not parse_version(version):
            return self.unknown(
                target,
                f"Version {version!r} could not be parsed into comparable components, so no "
                "CPE interval can be evaluated.",
                cve,
            )

        candidates = [
            entry for entry in cve.cpes if entry.vulnerable and _product_matches(entry, product)
        ]
        if not candidates:
            return self.unknown(target, self._missing_product_reason(cve, product), cve)

        match = next((entry for entry in candidates if entry.matches_version(version)), None)
        if match is not None:
            return self.finding(
                cve.id,
                status=Status.VULNERABLE,
                confidence=Confidence.HIGH,
                title=f"{product} {version} falls inside a vulnerable CPE range",
                summary=(
                    f"{product} {version} matches the vulnerable CPE interval "
                    f"{_describe(match)} on {cve.id}. This is a range verdict from the CVE "
                    "record, not a live host check: confirm the deployed build before "
                    "scheduling the patch."
                ),
                target=target,
                evidence=[
                    Evidence(
                        kind="cpe",
                        detail=f"matched {_describe(match)}",
                        data=match.to_dict(),
                    ),
                    Evidence(
                        kind="version",
                        detail=f"evaluated {product} {version}",
                        data={"product": product, "version": version},
                    ),
                ],
                severity=_severity(cve),
                cve=cve,
            )

        return self.finding(
            cve.id,
            status=Status.NOT_VULNERABLE,
            confidence=Confidence.MEDIUM,
            title=f"{product} {version} is outside the vulnerable CPE ranges",
            summary=(
                f"{product} {version} does not fall inside any vulnerable CPE interval that "
                f"{cve.id} records for this product. The verdict is only as complete as NVD's "
                "cpeMatch data, so confirm against the vendor advisory before closing the "
                "item."
            ),
            target=target,
            evidence=[
                *(Evidence(kind="cpe", detail=_describe(entry), data=entry.to_dict()) for entry in candidates),
                Evidence(
                    kind="version",
                    detail=f"evaluated {product} {version}",
                    data={"product": product, "version": version},
                ),
            ],
            severity=_severity(cve),
            cve=cve,
        )

    @staticmethod
    def _missing_product_reason(cve: Cve, product: str) -> str:
        available = sorted({entry.product for entry in cve.cpes if entry.product})
        if not available:
            return (
                f"{cve.id} has no cpeMatch entries at all, so there is nothing to compare "
                f"{product!r} against."
            )
        return (
            f"{cve.id} has no vulnerable CPE entries for product {product!r}; the record "
            f"covers: {', '.join(available)}. Pass --product with one of those CPE tokens."
        )


def _product_matches(entry: CpeMatch, product: str) -> bool:
    """Compare the CPE product token, ignoring case and surrounding space."""
    token = entry.product
    if token is None:
        return False
    return token.strip().lower() == product.strip().lower()


def _describe(entry: CpeMatch) -> str:
    """Render a CPE interval as human-readable bounds for evidence."""
    bounds: list[str] = []
    if entry.version_start_including is not None:
        bounds.append(f">= {entry.version_start_including}")
    if entry.version_start_excluding is not None:
        bounds.append(f"> {entry.version_start_excluding}")
    if entry.version_end_including is not None:
        bounds.append(f"<= {entry.version_end_including}")
    if entry.version_end_excluding is not None:
        bounds.append(f"< {entry.version_end_excluding}")
    rendered = ", ".join(bounds) if bounds else "all versions"
    return f"{entry.criteria} ({rendered})"


def _severity(cve: Cve) -> Severity:
    """Use the record's CVSS-derived severity when one is present."""
    if cve.cvss_score is not None:
        return cve.severity
    return Severity.UNKNOWN
