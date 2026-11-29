"""Upstream vulnerability feeds.

Three sources answer three different questions:

* NVD — what is this CVE, how bad is it, and which versions does it affect?
* CISA KEV — is it being exploited in the wild right now?
* FIRST EPSS — how likely is exploitation in the next thirty days?

They are re-exported here so callers can ``from cveradar.feeds import NvdClient``
without caring which file a client lives in.
"""

from __future__ import annotations

from .epss import EpssClient, EpssScore
from .kev import KevCatalog, KevEntry
from .nvd import NvdClient, parse_cve

__all__ = [
    "EpssClient",
    "EpssScore",
    "KevCatalog",
    "KevEntry",
    "NvdClient",
    "parse_cve",
]
