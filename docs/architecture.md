# Architecture

cveradar is a small pipeline with two entries: one fills a cache from public
feeds, the other runs detectors against a target and renders findings. Nothing
in the design is clever; the constraints are.

- **Detection is separable from exploitation.** No module needs an exploit
  primitive, so none exists to import by accident.
- **The network is a boundary, not a detail.** Everything that talks to a remote
  host goes through one protocol, which is why the test suite never touches a
  socket.
- **The cache is disposable.** Anything stored locally can be deleted and
  rebuilt from the feeds. That is what makes a hand-written SQLite layer
  sufficient.

## Module map

```
src/cveradar/
├── models.py        Passive dataclasses: Severity, Confidence, Status, CvssScore,
│                    CpeMatch, Cve, Target, Evidence, Finding. Priority lives on Cve.
├── version.py       Vendor-aware parsing and comparison: parse_version,
│                    compare_versions, version_in_range, is_older_than, is_at_least.
├── util.py          HttpResponse, HttpClient protocol, HttpxClient, NullClient,
│                    HttpError, random_token, truncate, redact_url.
├── store.py         SQLite cache: upsert, upsert_many, get, list, count, close.
├── feeds/
│   ├── nvd.py       NvdClient (fetch, search) and parse_cve for NVD 2.0 payloads.
│   ├── kev.py       KevEntry and KevCatalog (load, get, enrich).
│   └── epss.py      EpssScore and EpssClient (score, enrich), batched by 100.
├── engines/
│   ├── base.py      DetectorOptions, request budget, Detector ABC and its
│   │                finding()/unknown()/error() constructors.
│   └── registry.py  @register, all_detectors, get, for_cve, for_product,
│                    load_builtin.
├── detectors/
│   ├── traefik_cve_2026_137481.py
│   ├── drupal_cve_2026_132165.py
│   └── generic_cpe.py
├── reporters/
│   ├── console.py   rich table, plain text when rich is absent.
│   ├── json_report.py  schema_version 1.0, stable key order.
│   ├── sarif.py     SARIF 2.1.0 with rules per CVE and partialFingerprints.
│   └── markdown.py  summary table plus per-finding sections.
└── cli.py           Argument parsing, wiring, exit codes. The only module that
                     knows every other module exists.
```

## Dependency direction

```
models ◄── version
   ▲
   ├── feeds ──── util
   ├── store
   ├── engines ── util
   │      ▲
   │      └── detectors
   ├── reporters
   └── cli ──► everything
```

Arrows point one way. `models.py` imports `version.py` and nothing else;
`util.py` imports nothing project-local; detectors import `engines` and `models`
but never `store`, `feeds` or `reporters`. That last rule matters: a detector
receives the `Cve` it is judging, so it cannot quietly decide to fetch a fresher
record and change its own input.

`cli.py` is the composition root. If you are looking for where a dependency is
constructed, it is there.

## Data flow

### `cveradar refresh`

```
NvdClient.search()  ──► list[Cve] ──┐
                                    ├──► KevCatalog.enrich()  ──► .kev, .kev_due_date
                                    ├──► EpssClient.enrich()  ──► .epss, .epss_percentile
                                    └──► Store.upsert_many()  ──► SQLite (WAL)
```

Enrichment is additive and idempotent: KEV sets one boolean and a due date, EPSS
sets two floats. Re-running `refresh` after a KEV update changes priorities
without touching anything else. If a feed is unreachable the run reports which
one failed and still writes what it has; stale data is labelled as stale rather
than silently presented as current.

### `cveradar scan`

```
Target ──► registry.for_cve / for_product / get ──► Detector(detect)
                                                       │
                                            Evidence[] │
                                                       ▼
                                                    Finding ──► reporter ──► stdout/file
                                                       │
                                                       └──► exit code
```

The CLI selects detectors, constructs one `DetectorOptions` for the whole run,
gives each detector the same `HttpClient`, and collects findings. A detector
that raises is a bug; the base class contract requires `detect` to catch and
return `self.error(...)`, so one broken detector cannot abort a scan of twenty
targets.

## Why detectors depend on `HttpClient`, not `httpx`

`util.HttpClient` is a `typing.Protocol` with two members: `request(...)` and
`get(...)`, both returning `HttpResponse`. Detectors accept an instance and never
import `httpx`.

Four reasons, in order of importance:

1. **Offline tests are structural, not aspirational.** `NullClient` raises
   `HttpError` on any call. A detector test that accidentally reaches the network
   fails loudly instead of passing on a developer's machine and timing out in
   CI. A scripted stub returns recorded responses, so the parser is tested
   against real NVD vocabulary without a socket.
2. **Policy lives in one place.** Redirects off, a fixed User-Agent, an 8-second
   default timeout, a 64 KiB response cap, and the `verify_tls` switch are
   properties of the transport, not of each detector. If the redirect policy
   ever changes, it changes once.
3. **The detector signature stays stable.** Detectors are pure functions of
   `(Target, Cve, HttpResponse)`. Swapping `httpx` for something else, adding
   request signing, or inserting a recording proxy is a change to one class.
4. **The budget has a seam.** The detector counts its own requests through
   `budget`; the transport does not need to know about budgets, and a detector
   cannot launder an unbounded loop through retries.

`HttpResponse` carries `status_code`, `url`, `headers`, `text` and `elapsed_ms`,
plus a case-insensitive `header()` helper — because header casing varies between
servers and nothing is more tiresome than a detector that only works against
one reverse proxy.

## Why the store is SQLite and not an ORM

The cache has five operations and no relationships. An ORM would add a
dependency, a session lifecycle, and a migration framework to manage a file that
can be deleted with `rm`.

Concretely:

- **The data is derived.** Every row can be rebuilt from NVD, KEV and EPSS. There
  is no user-authored state to protect, so there is no need for the safety
  machinery an ORM provides.
- **One file, no server.** `~/.cache/cveradar/cveradar.db`, WAL mode so a `list`
  can read while a `refresh` writes. No daemon, no port, no credentials.
- **The query surface is the schema.** `list(severity=, kev_only=, limit=,
  order_by_priority=)` is a handful of indexed columns. The SQL is shorter than
  the equivalent ORM declarations would be, and it is readable by anyone who
  knows SQL.
- **Schema changes are explicit.** `PRAGMA user_version` plus a numbered
  migration hook. Adding a field to `Cve` does not require DDL because the full
  record is stored as JSON alongside the indexed columns; the JSON column is the
  source of truth for reconstruction, the columns exist for filtering and
  ordering.
- **Upsert is atomic.** One `INSERT ... ON CONFLICT DO UPDATE` per record, in a
  transaction per batch. A killed `refresh` leaves a consistent cache.

The trade-off is real and worth stating: SQLite serialises writers, so two
concurrent `refresh` runs contend. For a CLI cache that is acceptable; for a
shared service it would not be, and the store would need to move.

## Detector lifecycle

1. `load_builtin()` imports every module in `cveradar.detectors`, which runs the
   `@register` decorators. Registration validates that `name` and `cve_ids` are
   present and that the name is unique.
2. The CLI selects detectors by name, CVE or product. `for_cve` is a substring
   match on the declared `cve_ids`; `for_product` compares against the optional
   `products` tuple.
3. The detector is constructed with a shared `HttpClient` and a
   `DetectorOptions`. `max_requests` must be at least 1.
4. `detect(target, cve)` runs. It spends requests through `self._requests`, and
   the budget raises when exhausted rather than silently truncating.
5. The result is a `Finding`. `is_actionable` is true when the status is
   `vulnerable` **and** confidence is at least `medium` — a low-confidence
   vulnerability claim is reported but does not fail a CI job on its own.

## Extension points

### A new detector

The smallest complete detector. It is a template: the version comparison is
deliberately left to you, and there is no CVE-specific request anywhere in it.

```python
from __future__ import annotations

from ..engines.base import Detector
from ..engines.registry import register
from ..models import Cve, Finding, Target


@register
class ExampleDetector(Detector):
    name = "example-cve-0000-0000"
    cve_ids = ("CVE-0000-0000",)
    summary = "One sentence describing the state this detector establishes."
    products = ("example",)
    requires_network = False
    supports_active = False
    remediation = "Upgrade to the fixed release named in the vendor advisory."

    def detect(self, target: Target, cve: Cve | None = None) -> Finding:
        # Compare target.version with the CVE's CPE bounds. Return
        # self.finding(...) with evidence, or self.unknown(...) with a reason.
        ...
```

Place it in `src/cveradar/detectors/`, and `load_builtin()` will find it. It also
needs offline tests, a lab entry and a documentation page — see
[CONTRIBUTING.md](../CONTRIBUTING.md).

### A new feed

Add `feeds/<name>.py` with a client that accepts an `HttpClient` and an
`enrich(cves)` method that mutates records in place, then call it from the
`refresh` command. Keep the enrichment additive: a new feed must not change
existing fields, or the cache stops being idempotent.

### A new reporter

Add `reporters/<name>.py` with `render(findings, *, title=None, indent=2) -> str`,
export it from `reporters/__init__.py`, and add the format name to `--format`.
Reporters receive findings and return a string; they never perform I/O, which is
what lets `--output` be a one-line concern in the CLI.

## Failure behaviour

| Failure | Behaviour |
|---|---|
| A feed is unavailable | `refresh` reports which one failed, writes what succeeded, exits `3`. |
| The cache is missing or empty | `list` and `cve` say so and exit `3`; they do not fabricate a record. |
| A detector raises | Caught by its own `try/except`, returned as `Status.ERROR`. The scan continues. |
| The request budget is exhausted | The detector stops and reports what it established up to that point. |
| TLS verification fails | The finding is `error`, not `vulnerable`; `--insecure` is an explicit operator choice. |
| A target is unreachable | `error`, never `not_vulnerable`. The distinction is the whole point of the status enum. |

## What is deliberately absent

No exploit modules. No payload corpus. No authentication logic. No write
operations against targets. No plugin loading from arbitrary paths — detectors
are Python modules inside the package, so shipping one is a code review, not a
configuration change.

That is a design decision, not a gap. A detection toolkit that can be argued
into attacking things is a detection toolkit nobody should run.
