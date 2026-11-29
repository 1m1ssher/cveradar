# cveradar

**Exploitation-first triage for critical CVEs.** Pull NVD 2.0, CISA KEV and FIRST
EPSS into one local SQLite cache, rank by evidence of exploitation rather than by
severity alone, then establish exposure on a real target with read-only detectors.

[![PyPI](https://img.shields.io/badge/pypi-not--yet--published-lightgrey)](#install)
[![CI](https://github.com/1m1ssher/cveradar/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/1m1ssher/cveradar/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)

## Why this exists

Two vulnerabilities were published on 2026-11-26. Both are remotely reachable,
both are authentication failures, both are rated critical.

| | CVE-2026-137481 — Traefik | CVE-2026-132165 — Drupal core |
|---|---|---|
| CVSS 3.1 base | 9.3 | **9.8** |
| CISA KEV | no | **yes — known exploited** |
| EPSS | ~0.010 | ~0.14 |
| cveradar priority | 37 | **78** |

Sort by CVSS and the Drupal bug comes second. It is the one that is being used
today. A 9.3 that nobody has exploited is a patch-someday ticket. A 9.8 in the
KEV catalog is an incident with a due date, and the score tells you nothing
about that.

**Critical severity is not the same as urgent.** cveradar makes that ordering
explicit, and then answers the other half of the question: *is this particular
build actually exposed?* A priority of 78 on software you do not run is noise;
a priority of 37 on the edge proxy in front of everything is not.

## What this is, and what it is not

cveradar is a **detection and triage toolkit**. It is not an exploit kit.

- It answers *"is this build in the affected range?"* and, where a detector
  supports it, *"does this deployment show the behaviour the advisory
  describes?"*
- It never answers *"can I get in?"*, and it never tries to.
- No detector carries a working authentication bypass, RCE, or file-read
  payload. The Traefik module may test path-normalisation behaviour on a random
  token path it invents itself — never on a privileged path it discovered on the
  target.

Proving impact is a different job. Do it in a lab you own, under a separate
authorisation, with a tool that is honest about what it is.

## Install

The package is not on PyPI yet. Once it is published:

```bash
pip install cveradar
```

Until then, install from source. Python 3.10 or newer.

```bash
git clone https://github.com/1m1ssher/cveradar.git
cd cveradar
uv venv
uv pip install -e ".[dev]"
```

`uv run cveradar version` then works without activating anything. A plain
`python -m venv .venv && .venv/bin/pip install -e ".[dev]"` is equivalent if you
would rather not use uv.

Runtime dependencies are `httpx`, `pyyaml` and `rich`. `rich` is optional at
render time: the console reporter degrades to plain text when it is missing.

## Quickstart

```bash
# 1. Fill the local cache from NVD, then enrich from KEV and EPSS.
#    First run pulls the KEV catalog and a window of NVD records; later runs
#    reuse the cache at ~/.cache/cveradar/cveradar.db.
cveradar refresh

# 2. What is being exploited right now, ordered by priority.
cveradar list --kev

# 3. Is this host running a build in the affected range?
cveradar scan --url https://traefik.example.com --cve CVE-2026-137481
```

The scan above is passive: it reads the version the service reports and compares
it with the NVD bounds. Add `--active` only on systems you are authorised to
probe:

```bash
cveradar scan --url https://traefik.example.com --cve CVE-2026-137481 --active
```

Other useful entry points:

```bash
cveradar detectors                        # what is installed, and what it needs
cveradar cve CVE-2026-132165              # cached record, scores, KEV status
cveradar explain CVE-2026-132165          # how the priority number was produced
cveradar scan --product drupal --version 11.4.12 --cve CVE-2026-132165
cveradar scan --url https://example.com --format sarif --output cveradar.sarif
```

## Detectors

| Detector | CVE | Mechanism | Network | Active |
|---|---|---|---|---|
| `traefik-cve-2026-137481` | CVE-2026-137481 | Version fingerprint (`/api/version`, `/dashboard/`, `Server`), plus an opt-in path-normalisation probe on a caller-chosen random token path | yes | yes (`--active`) |
| `drupal-cve-2026-132165` | CVE-2026-132165 | Version fingerprint (`/CHANGELOG.txt`, `core/lib/Drupal.php`, `X-Generator`), then a range check against the NVD bounds; offline when `--version` is supplied | optional | no |
| `generic-cpe` | any cached CVE with CPE bounds | CPE and version-interval matching against a supplied product/version | no | no |

Passive version fingerprints run by default; every **probe** is opt-in
(`--active`), read-only, redirect-free and budgeted. Detector internals and the
limits of each approach are documented in
[docs/detection-method.md](docs/detection-method.md).

## Scanning safely

- **Read-only.** Detectors issue observation requests. No state-changing verb,
  no upload, no authentication attempt, no credential replay.
- **Opt-in probing.** Version checks are passive. Anything that observes
  behaviour requires `--active`, and the default is off for every detector.
- **Budgeted.** `DetectorOptions.max_requests` caps requests per detector run
  (default 8), spent through a budget object attached to the detector rather than
  left to each request site. Default timeout is 8 seconds.
- **No redirects.** A redirect is recorded as a redirect. The scanner does not
  follow it into an authenticated area to see what happens next.
- **No discovered paths.** A behavioural probe builds its request from a random
  token, so the scanner cannot end up requesting something it found on the
  target.
- **Nothing sensitive is cached.** The SQLite cache holds vulnerability
  metadata, not scan output. URLs are redacted (credentials and query strings
  removed) before they reach a log line, and response excerpts are truncated
  before they enter evidence.

What it deliberately does not do: exploit a flaw, brute-force a login, enumerate
users, fingerprint a WAF into a bypass, or turn a differential response into an
access claim.

Run it only against systems you own or have written permission to test. The
licence grants you software rights, not authorisation to test third parties. See
[docs/ethics.md](docs/ethics.md).

## Prioritisation

```
priority = 40 * (cvss / 10) + 25 * epss + 35 * kev        # 0..100, rounded
```

CVSS describes potential impact, EPSS estimates the probability of exploitation
in the next 30 days, and KEV states that exploitation has already been observed.
The weights deliberately let the KEV flag outweigh a large score gap.

**CVE-2026-137481 — Traefik, 9.3, EPSS 0.010, not in KEV**

```
impact   40 * (9.3 / 10) = 37.20
epss     25 * 0.0104     =  0.26
kev      35 * 0          =  0.00
                           -----
                           37.46   ->  37
```

**CVE-2026-132165 — Drupal core, 9.8, EPSS 0.14, in KEV**

```
impact   40 * (9.8 / 10) = 39.20
epss     25 * 0.14       =  3.50
kev      35 * 1          = 35.00
                           -----
                           77.70   ->  ~78
```

The entire CVSS difference between these two bugs is 0.5 points, worth 2 points
of priority. The KEV flag alone is worth 35. That is the inversion, expressed as
arithmetic.

Two caveats, stated plainly:

- Priority moves with the EPSS snapshot, so treat the figure as a reading, not a
  constant. At the 2026-11-28 snapshot (EPSS 0.01041) the raw value is 37.46 and
  it reports 37; it crosses to 38 once EPSS reaches about 0.012.
- Priority is a **ranking device, not a risk score**. It knows nothing about
  whether you run the product, whether the vulnerable path is reachable, or what
  the asset is worth. `cveradar scan` is the part that checks exposure.

Where sources disagree — NVD scores CVE-2026-132165 at 9.8, the CNA at 8.1 —
cveradar uses the highest published base score. `cveradar explain` prints each
input so you can see the disagreement rather than inherit it silently.

## Architecture

```
   NVD 2.0 ──┐
 CISA KEV ───┼──► feeds/*  ──►  Cve (models)  ──►  store.py  ──►  SQLite
  FIRST EPSS ┘                                        │        ~/.cache/cveradar
                                                      │
  Target ─────────────────────► engines.registry ──► detectors/*
                                                      │
                                                      ▼
                                                  Finding ──► reporters/*
                                                                  │
                                              console · json · sarif · markdown
                                                                  │
                                                               cli.py
```

One direction of dependency: models are passive, feeds and detectors depend on
the transport protocol, reporters depend only on findings, and the CLI wires
everything together. Full module map, data flow and extension points are in
[docs/architecture.md](docs/architecture.md).

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Clean. No actionable findings, or `--fail-on none`. |
| `1` | Actionable findings, as selected by `--fail-on`. A finding is actionable when its status is `vulnerable` and confidence is at least `medium`. |
| `2` | Usage error: bad arguments, unknown detector, unreadable input. |
| `3` | Runtime error: feed unavailable, cache corrupt, transport failure. |

`--fail-on {none,any,critical,kev}` decides what breaks a build. The default is
`none`, which always exits `0` on a completed run — a scan that reports a
vulnerable host and exits `0` is the right default for an operator, and the wrong
default for CI. Use `--fail-on any` there:

```bash
cveradar scan --url https://traefik.example.com --cve CVE-2026-137481 --fail-on any
```

## Contributing

Detector contributions are welcome, exploit payloads are not. Read
[CONTRIBUTING.md](CONTRIBUTING.md) first: new detectors ship with offline tests,
a lab entry and a documentation page, or they do not ship.

## Security and disclosure

Report vulnerabilities in cveradar itself through GitHub Security Advisories,
not a public issue — see [SECURITY.md](SECURITY.md). False positives and false
negatives in a detector count as bugs and are in scope.

This project follows a 90-day coordinated disclosure posture: vendor first, then
the public advisory, earlier if the issue is being exploited. If you find a
vulnerability while scanning, stop, preserve what you observed, and tell the
owner of the system.

## License

Apache-2.0. See [LICENSE](LICENSE).

Copyright 2026 1m1ssher.
