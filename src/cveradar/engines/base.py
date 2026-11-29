"""Detector contract.

A detector answers a narrow question for one CVE against one target and
returns a :class:`~cveradar.models.Finding`. Three rules keep the project
honest and safe:

1. **Read-only by default.** ``DetectorOptions.active`` is ``False`` unless the
   operator opts in with ``--active``.
2. **No destructive payloads.** Detection establishes *state*, not access. A
   detector that needs to prove impact belongs in the lab, not in this repo.
3. **Evidence or silence.** Every non-``UNKNOWN`` status must attach concrete
   evidence: the version string it parsed, the config key it read, the
   response code it compared.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import ClassVar

from ..models import Confidence, Cve, Evidence, Finding, Severity, Status, Target
from ..util import HttpClient, NullClient

__all__ = ["Detector", "DetectorOptions", "budget"]


@dataclass
class DetectorOptions:
    """Knobs shared by every detector."""

    active: bool = False
    timeout: float = 8.0
    max_requests: int = 8
    verify_tls: bool = True
    path: str | None = None
    product: str | None = None
    version: str | None = None

    def __post_init__(self) -> None:
        if self.max_requests < 1:
            raise ValueError("max_requests must be >= 1")


class budget:
    """Context manager that enforces ``max_requests`` per detector run."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.used = 0

    def spend(self) -> None:
        if self.used >= self.limit:
            raise RuntimeError(f"request budget of {self.limit} exhausted")
        self.used += 1

    def __enter__(self) -> budget:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class Detector(ABC):
    """Base class for a single-CVE detector."""

    name: ClassVar[str] = ""
    cve_ids: ClassVar[tuple[str, ...]] = ()
    summary: ClassVar[str] = ""
    requires_network: ClassVar[bool] = True
    supports_active: ClassVar[bool] = False
    #: True for detectors that evaluate whatever record they are handed rather
    #: than one fixed CVE (``generic-cpe``). Such a detector declares neither
    #: ``cve_ids`` nor ``products`` and must not be auto-selected for a CVE.
    wildcard: ClassVar[bool] = False
    remediation: ClassVar[str] = ""

    def __init__(
        self,
        http: HttpClient | None = None,
        *,
        options: DetectorOptions | None = None,
    ) -> None:
        self.options = options or DetectorOptions()
        # An injected client always wins. Without one we fall back to a client
        # that refuses requests, so a misconfigured detector reports UNKNOWN
        # rather than silently reaching the network.
        self.http: HttpClient = http or NullClient()
        self._requests = budget(self.options.max_requests)

    # -- optional hooks -------------------------------------------------
    @classmethod
    def validate_options(cls, options: DetectorOptions) -> list[str]:
        """Return human-readable complaints about unusable options."""
        return []

    # -- required behaviour ---------------------------------------------
    @abstractmethod
    def detect(self, target: Target, cve: Cve | None = None) -> Finding:
        """Inspect ``target`` and return a finding. Must not raise."""

    # -- helpers --------------------------------------------------------
    def finding(
        self,
        cve_id: str,
        *,
        status: Status,
        confidence: Confidence,
        title: str,
        summary: str,
        target: Target | None = None,
        evidence: list[Evidence] | None = None,
        severity: Severity = Severity.UNKNOWN,
        cve: Cve | None = None,
        references: list[str] | None = None,
    ) -> Finding:
        refs = list(references if references is not None else (cve.references if cve else []))
        return Finding(
            cve_id=cve_id,
            status=status,
            confidence=confidence,
            title=title,
            summary=summary,
            severity=severity,
            detector=self.name,
            target=(target.url or target.host) if target else None,
            evidence=evidence or [],
            remediation=self.remediation or None,
            references=refs,
            kev=bool(cve.kev) if cve else False,
            priority=cve.priority if cve else 0,
        )

    def resolve_cve_id(self, cve: Cve | None = None, override: str | None = None) -> str:
        """Best available identifier for a finding.

        Product-driven detectors declare no ``cve_ids``; they take the id from
        the record they were handed, falling back to the wildcard sentinel.
        """
        if override:
            return override
        if cve is not None:
            return cve.id
        if self.cve_ids:
            return self.cve_ids[0]
        return "UNKNOWN"

    def unknown(
        self,
        target: Target,
        reason: str,
        cve: Cve | None = None,
        *,
        cve_id: str | None = None,
    ) -> Finding:
        return self.finding(
            self.resolve_cve_id(cve, cve_id),
            status=Status.UNKNOWN,
            confidence=Confidence.INFORMATIONAL,
            title="Could not determine exposure",
            summary=reason,
            target=target,
            evidence=[Evidence(kind="error", detail=reason)],
            cve=cve,
        )

    def error(
        self,
        target: Target,
        exc: BaseException,
        cve: Cve | None = None,
        *,
        cve_id: str | None = None,
    ) -> Finding:
        return self.finding(
            self.resolve_cve_id(cve, cve_id),
            status=Status.ERROR,
            confidence=Confidence.INFORMATIONAL,
            title="Detector error",
            summary=f"{type(exc).__name__}: {exc}",
            target=target,
            evidence=[Evidence(kind="error", detail=str(exc))],
            cve=cve,
        )

    def __repr__(self) -> str:
        return f"<{type(self).__name__} cves={list(self.cve_ids)}>"
