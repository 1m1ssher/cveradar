---
name: Detector request
about: Ask for a detector for a specific CVE, with the evidence it would collect
title: "[detector] CVE-"
labels: ["detector"]
---

## The vulnerability

- **CVE:**
- **Product and version range:**
- **Vendor advisory URL:**
- **CISA KEV:** yes / no — if yes, the date added
- **EPSS:** current score, and the date you read it
- **Flaw class**, in the advisory's language (for example CWE-22 path
  normalisation, CWE-306 missing authentication):

## Why it is worth a detector

One or two sentences. "It is critical" is not a reason — the priority formula is
public, and severity alone is the thing this project exists to look past. What
makes this one worth an operator's attention: KEV listing, a large installed
base, an edge position, a common deployment shape?

## Evidence a detector could collect without exploiting anything

Be specific. This section decides whether the request is actionable.

- **Version fingerprint:** which endpoint, header, or document reports the build?
  Is it authoritative, or is it a banner that a proxy could be setting?
- **Configuration:** is there a setting whose state matters, and can an operator
  supply it as a file?
- **Behaviour:** is there an observable difference that does *not* require
  reaching a protected resource? If it requires access, say so — the answer will
  be a version-range check only, and that is a fine outcome.

## Lab plan

A detector ships with a lab entry. What would it look like?

- Pinned vulnerable build:
- Pinned fixed build:
- What the fixture backend needs to expose:
- Expected verdicts (vulnerable build / fixed build):

If the flaw cannot be reproduced locally, explain how the detector could be
validated instead. "It cannot" is an acceptable answer if the reasoning is
sound; it may mean the request is declined.

## Boundaries

- [ ] This request contains no exploit code, payload, or working attack
      procedure.
- [ ] I have read
      [docs/ethics.md](https://github.com/1m1ssher/cveradar/blob/main/docs/ethics.md)
      and
      [docs/detection-method.md](https://github.com/1m1ssher/cveradar/blob/main/docs/detection-method.md).
- [ ] I understand that a detector may be declined if the only way to establish
      exposure is to attempt the exploit.

## Anything else

Prior art, a public write-up that stays at advisory depth, or a reason the
version range in NVD looks wrong.
