"""Core data model.

Every other module speaks these types. They are plain dataclasses with
explicit ``to_dict``/``from_dict`` so the SQLite cache, the JSON reporter and
the detectors never disagree about shape.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime
from enum import Enum
from typing import Any

from .version import version_in_range

__all__ = [
    "Confidence",
    "CpeMatch",
    "Cve",
    "CvssScore",
    "Evidence",
    "Finding",
    "Severity",
    "Status",
    "Target",
]


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NONE = "none"
    UNKNOWN = "unknown"

    @classmethod
    def from_score(cls, score: float | None) -> Severity:
        if score is None:
            return cls.UNKNOWN
        if score >= 9.0:
            return cls.CRITICAL
        if score >= 7.0:
            return cls.HIGH
        if score >= 4.0:
            return cls.MEDIUM
        if score > 0.0:
            return cls.LOW
        return cls.NONE

    @property
    def rank(self) -> int:
        """Sortable weight; ``unknown`` sorts below ``none``."""
        return {
            "unknown": -1,
            "none": 0,
            "low": 1,
            "medium": 2,
            "high": 3,
            "critical": 4,
        }[self.value]


class Confidence(str, Enum):
    """How strongly the evidence supports the reported status."""

    CONFIRMED = "confirmed"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"

    @property
    def rank(self) -> int:
        return {
            "informational": 0,
            "low": 1,
            "medium": 2,
            "high": 3,
            "confirmed": 4,
        }[self.value]


class Status(str, Enum):
    VULNERABLE = "vulnerable"
    NOT_VULNERABLE = "not_vulnerable"
    UNKNOWN = "unknown"
    ERROR = "error"


@dataclass(frozen=True)
class CvssScore:
    version: str
    base_score: float
    vector: str | None = None
    source: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "base_score": self.base_score,
            "vector": self.vector,
            "source": self.source,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CvssScore:
        return cls(
            version=data["version"],
            base_score=float(data["base_score"]),
            vector=data.get("vector"),
            source=data.get("source"),
        )


@dataclass(frozen=True)
class CpeMatch:
    """One ``cpeMatch`` entry from NVD, evaluated as a version interval."""

    criteria: str
    vulnerable: bool = True
    version_start_including: str | None = None
    version_start_excluding: str | None = None
    version_end_including: str | None = None
    version_end_excluding: str | None = None

    @property
    def vendor(self) -> str | None:
        parts = self.criteria.split(":")
        return parts[3] if len(parts) > 4 else None

    @property
    def product(self) -> str | None:
        parts = self.criteria.split(":")
        return parts[4] if len(parts) > 4 else None

    def matches_version(self, version: str) -> bool:
        return version_in_range(
            version,
            start_including=self.version_start_including,
            start_excluding=self.version_start_excluding,
            end_including=self.version_end_including,
            end_excluding=self.version_end_excluding,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "criteria": self.criteria,
            "vulnerable": self.vulnerable,
            "version_start_including": self.version_start_including,
            "version_start_excluding": self.version_start_excluding,
            "version_end_including": self.version_end_including,
            "version_end_excluding": self.version_end_excluding,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CpeMatch:
        return cls(
            criteria=data["criteria"],
            vulnerable=bool(data.get("vulnerable", True)),
            version_start_including=data.get("version_start_including"),
            version_start_excluding=data.get("version_start_excluding"),
            version_end_including=data.get("version_end_including"),
            version_end_excluding=data.get("version_end_excluding"),
        )


@dataclass
class Cve:
    """A single vulnerability record, enriched with KEV and EPSS signals."""

    id: str
    description: str = ""
    published: datetime | None = None
    last_modified: datetime | None = None
    status: str | None = None
    scores: list[CvssScore] = field(default_factory=list)
    cwes: list[str] = field(default_factory=list)
    cpes: list[CpeMatch] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    kev: bool = False
    kev_due_date: date | None = None
    epss: float | None = None
    epss_percentile: float | None = None

    @property
    def cvss_score(self) -> float | None:
        """Highest CVSS base score across all metric versions."""
        if not self.scores:
            return None
        return max(score.base_score for score in self.scores)

    @property
    def cvss_vector(self) -> str | None:
        best = max(self.scores, key=lambda s: s.base_score, default=None)
        return best.vector if best else None

    @property
    def severity(self) -> Severity:
        return Severity.from_score(self.cvss_score)

    @property
    def priority(self) -> int:
        """0-100 exploitation-first score.

        ``40 * (cvss/10) + 25 * epss + 35 * kev``

        CVSS describes potential impact, EPSS estimates exploitation
        probability, and KEV states that exploitation has already been
        observed. A 9.3 that nobody exploits scores far below a 9.8 that is
        actively being used.
        """
        score = self.cvss_score or 0.0
        epss = self.epss or 0.0
        value = 40.0 * (min(score, 10.0) / 10.0) + 25.0 * epss + (35.0 if self.kev else 0.0)
        return max(0, min(100, round(value)))

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "description": self.description,
            "published": self.published.isoformat() if self.published else None,
            "last_modified": self.last_modified.isoformat() if self.last_modified else None,
            "status": self.status,
            "scores": [s.to_dict() for s in self.scores],
            "cwes": list(self.cwes),
            "cpes": [c.to_dict() for c in self.cpes],
            "references": list(self.references),
            "kev": self.kev,
            "kev_due_date": self.kev_due_date.isoformat() if self.kev_due_date else None,
            "epss": self.epss,
            "epss_percentile": self.epss_percentile,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Cve:
        def _dt(value: str | None) -> datetime | None:
            if not value:
                return None
            # Python 3.10's fromisoformat rejects the "Z" suffix that NVD and
            # many other producers emit, so normalise before parsing.
            if value.endswith("Z"):
                value = value[:-1] + "+00:00"
            return datetime.fromisoformat(value)

        due = data.get("kev_due_date")
        return cls(
            id=data["id"],
            description=data.get("description", ""),
            published=_dt(data.get("published")),
            last_modified=_dt(data.get("last_modified")),
            status=data.get("status"),
            scores=[CvssScore.from_dict(s) for s in data.get("scores", [])],
            cwes=list(data.get("cwes", [])),
            cpes=[CpeMatch.from_dict(c) for c in data.get("cpes", [])],
            references=list(data.get("references", [])),
            kev=bool(data.get("kev", False)),
            kev_due_date=date.fromisoformat(due) if due else None,
            epss=data.get("epss"),
            epss_percentile=data.get("epss_percentile"),
        )


@dataclass
class Target:
    """What we are inspecting: a live service, a version string, or both."""

    url: str | None = None
    product: str | None = None
    version: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.url:
            self.url = self.url.rstrip("/")

    @property
    def host(self) -> str | None:
        if not self.url:
            return None
        without_scheme = self.url.split("://", 1)[-1]
        return without_scheme.split("/", 1)[0].split(":", 1)[0]

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "product": self.product,
            "version": self.version,
            "host": self.host,
            "metadata": dict(self.metadata),
        }


@dataclass
class Evidence:
    """A single observed fact supporting a finding."""

    kind: str
    detail: str
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "detail": self.detail, "data": dict(self.data)}


@dataclass
class Finding:
    cve_id: str
    status: Status
    confidence: Confidence
    title: str
    summary: str
    severity: Severity = Severity.UNKNOWN
    detector: str = ""
    target: str | None = None
    evidence: list[Evidence] = field(default_factory=list)
    remediation: str | None = None
    references: list[str] = field(default_factory=list)
    kev: bool = False
    priority: int = 0

    @property
    def is_actionable(self) -> bool:
        return self.status is Status.VULNERABLE and self.confidence.rank >= Confidence.MEDIUM.rank

    def to_dict(self) -> dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "status": self.status.value,
            "confidence": self.confidence.value,
            "severity": self.severity.value,
            "title": self.title,
            "summary": self.summary,
            "detector": self.detector,
            "target": self.target,
            "evidence": [e.to_dict() for e in self.evidence],
            "remediation": self.remediation,
            "references": list(self.references),
            "kev": self.kev,
            "priority": self.priority,
            "actionable": self.is_actionable,
        }
