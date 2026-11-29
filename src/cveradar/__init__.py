"""cveradar - exploitation-first triage for critical CVEs.

Critical severity is not the same as urgent. ``cveradar`` ingests NVD, CISA KEV
and EPSS, then runs non-destructive detectors that establish whether a host is
*actually* exposed, so a 9.8 that is being exploited outranks a 9.3 that is not.
"""

from __future__ import annotations

__version__ = "0.1.0"
__all__ = ["__version__"]
