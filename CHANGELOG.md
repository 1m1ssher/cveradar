# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
While the version is `0.x`, a minor bump may contain breaking changes.

## [0.1.0] - 2026-11-29

First release. Detection and triage only: nothing in this version attempts to
exploit anything.

### Added

- **Priority model.** `40 * (cvss / 10) + 25 * epss + 35 * kev`, clamped to
  0–100, so that a KEV-listed 9.8 outranks an unexploited 9.3. Exposed through
  `cveradar list`, `cveradar explain` and every reporter.
- **Feed ingestion.** NVD 2.0 client with CVSS 4.0/3.1/3.0/2 parsing, `cpeMatch`
  version bounds and weakness extraction; CISA KEV catalog with due dates and
  ransomware flags; FIRST EPSS batch scoring with percentile.
- **Local cache.** SQLite store at `~/.cache/cveradar/cveradar.db` with WAL,
  `PRAGMA user_version` schema versioning, and the full record kept as JSON so
  feed additions do not require a migration.
- **Detectors.**
  - `traefik-cve-2026-137481` — version fingerprint, plus an opt-in
    path-normalisation behaviour probe on a caller-chosen token path.
  - `drupal-cve-2026-132165` — version-range check against the NVD bounds,
    reporting "affected per NVD" rather than inventing a fixed release.
  - `generic-cpe` — CPE and version-interval matching for any cached CVE.
- **Reporters.** Console (`rich` table with plain-text fallback), JSON with a
  versioned schema, SARIF 2.1.0 with per-CVE rules and partial fingerprints, and
  Markdown with a summary table plus per-finding sections.
- **CLI.** `version`, `detectors`, `refresh`, `cve`, `list`, `scan`, `explain`;
  `--format`, `--output`, `--fail-on` and CI-friendly exit codes `0`/`1`/`2`/`3`.
- **Detection lab.** `lab/` brings up Traefik `v3.7.17` and `v3.7.18` behind the
  same static configuration with a shared fixture backend, bound to
  `127.0.0.1`, so the version detector and the behavioural probe can be checked
  against a known-vulnerable and a known-fixed build.
- **Documentation.** Architecture, detection method (the three tiers and their
  false positive/negative modes), advisory-style write-ups for both CVEs, and an
  ethics statement.

### Changed

- Version comparison is vendor-aware rather than lexicographic, so `2.11.62` is
  correctly ordered above `2.11.9` and pre-releases sort below their finals.

### Security

- Detectors are read-only, redirect-free and opt-in: behavioural probes require
  `--active`, and nothing is sent by default.
- Per-detector request budget (`max_requests`, default 8) enforced in the
  detector base class, with a default 8-second timeout.
- Probe paths are constructed from a random token, so a detector cannot request
  a path it discovered on the target and cannot follow a redirect into an
  authenticated area.
- URLs are redacted (credentials and query strings stripped) before logging;
  response excerpts are truncated before they become evidence.
- No exploit payloads, authentication attempts or credential replay exist in the
  codebase, by design. See [docs/ethics.md](docs/ethics.md).

[0.1.0]: https://github.com/1m1ssher/cveradar/releases/tag/v0.1.0
