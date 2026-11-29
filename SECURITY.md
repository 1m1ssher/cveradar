# Security policy

cveradar reads vulnerability data and sends a small number of observation
requests at targets. Both of those surfaces can fail badly, so security reports
about the tool itself are taken seriously.

## Supported versions

| Version | Supported | Notes |
|---|---|---|
| `0.1.x` | yes | Security fixes land on the latest patch of this line. |
| `< 0.1` | no | Pre-release snapshots. Upgrade before reporting. |

Only the latest patch release of a supported line receives fixes. There are no
backports to older minors while the project is pre-1.0.

## Reporting a vulnerability

**Do not open a public issue.** Use GitHub Security Advisories:

<https://github.com/1m1ssher/cveradar/security/advisories/new>

That channel is private between you and the maintainer, and it produces a CVE
and a published advisory if the issue warrants one.

A useful report contains:

- the cveradar version (`cveradar version`), Python version and OS;
- the exact command and the data that produced the problem;
- what you expected, and what happened instead;
- a minimal reproduction — a crafted cached record, a feed response, or a
  target response is usually enough. Do not point a reproducer at a system you
  do not own.

Please do not include real credentials, customer hostnames, or third-party scan
output in a report. Redact first.

## In scope

- **The scanner's own code**: memory-safety-adjacent bugs in parsers, path
  traversal or command injection in file handling, unsafe deserialisation,
  credential or token leakage into logs, reports or the cache, TLS verification
  being skipped silently, request-budget or redirect guarantees being violated.
- **Feed handling**: a malicious or malformed NVD, KEV or EPSS response that
  causes code execution, unbounded resource use, or corrupts the cache.
- **Detector accuracy**: false positives and false negatives. A detector that
  reports `vulnerable` with `confirmed` confidence on a fixed build is a security
  bug, not a cosmetic one — it sends operators to the wrong place during an
  incident. False negatives are equally in scope.
- **Safety-boundary violations**: any code path that sends a request without
  `--active`, follows a redirect, exceeds `max_requests`, or requests a path it
  discovered on the target rather than one it constructed.

## Out of scope

- **Requests for exploits.** Reports asking for a working payload, a bypass
  technique for a third-party product, or "just a PoC to confirm" are closed
  without action. This project detects state; it does not demonstrate access.
- **Vulnerabilities in the products cveradar detects.** Traefik, Drupal and
  anything else in the feed data are the vendor's responsibility. Report those
  to the vendor, or to CERT/CC if the vendor is unresponsive.
- **Findings from scans you ran without authorisation.** If you scanned a system
  you do not own, that is your legal problem, not a cveradar vulnerability. See
  [docs/ethics.md](docs/ethics.md).
- **Denial of service through your own target.** Sending `--active` at a
  production host with a large target list is operator error, not a tool flaw.
- **Social engineering, physical access, and dependency reports that are already
  public and patched.**

## Response expectations

| Stage | Target |
|---|---|
| Acknowledgement | 3 business days |
| Initial triage and severity call | 10 business days |
| Fix or documented mitigation | 90 days from triage |
| Public advisory | coordinated with the fix |

Severity follows the same reasoning as the rest of the project: an issue that is
being exploited in the wild, or that silently disables the tool's safety
guarantees, gets treated as urgent regardless of its CVSS score.

## Disclosure posture

Ninety days from the date of triage, by default. The window shortens when:

- the issue is already being exploited;
- it is already public elsewhere;
- a fix has shipped and keeping the report private no longer protects anyone.

It lengthens only by agreement, and only when a coordinated fix genuinely needs
more time. If a report is disputed as out of scope, you get the reasoning in
writing.

Credit is given in the advisory unless you ask otherwise. There is no bug
bounty.

## Legal

Running any detector against a system you do not own, or do not have written
permission to test, is outside the scope of the licence grant in
[LICENSE](LICENSE) and may be a criminal offence in your jurisdiction. The
maintainer cannot authorise testing of systems the maintainer does not control.
