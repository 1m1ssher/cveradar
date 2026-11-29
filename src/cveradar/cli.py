"""Command line interface for cveradar.

The CLI is the only module that wires feeds, the CVE store, detectors and
reporters together, which keeps every other module side-effect free. Two rules
shape the code:

* ``httpx``, ``rich`` and the peer feed/store packages are imported inside the
  command that needs them, so ``cveradar --help`` and ``cveradar version`` work
  on a bare interpreter and in a checkout where the detector package has not
  been imported yet.
* No traceback ever reaches the user. Expected failures become exit code 2
  (usage) or 3 (runtime); only ``scan`` returns 1, and only when ``--fail-on``
  says the findings should break a build.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import sys
import textwrap
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import __version__
from .engines import registry
from .engines.base import Detector, DetectorOptions
from .models import Confidence, Cve, Finding, Severity, Status, Target
from .reporters import available as report_formats
from .reporters import render as render_report
from .util import truncate

if TYPE_CHECKING:
    from .store import Store

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_ERROR = 3

_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE")
_FAIL_ON = ("none", "any", "critical", "kev")
_CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_LABEL_WIDTH = 13


class UsageError(Exception):
    """A bad flag combination that argparse cannot detect on its own."""


class CommandError(Exception):
    """A recoverable runtime failure, reported without a traceback."""


def main(argv: list[str] | None = None) -> int:
    """Parse ``argv`` and run one subcommand, returning its exit code.

    Exceptions are mapped here rather than in each handler so the "no
    traceback" guarantee holds for every future subcommand by construction.
    """
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args, parser))
    except UsageError as exc:
        # The subcommand's own usage is more useful than the top-level one:
        # it shows the flags the operator got wrong.
        subparser = getattr(args, "subparser", parser)
        subparser.print_usage(sys.stderr)
        print(f"{parser.prog}: error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except CommandError as exc:
        print(f"{parser.prog}: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except BrokenPipeError:
        # `cveradar ... | head` closes the pipe early; that is not a failure.
        return EXIT_OK
    except KeyboardInterrupt:
        print(f"{parser.prog}: interrupted", file=sys.stderr)
        return EXIT_ERROR
    except Exception as exc:  # the contract is "never a traceback"
        print(f"{parser.prog}: unexpected error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_ERROR


def _build_parser() -> argparse.ArgumentParser:
    """Build the full command tree.

    Kept in one function so ``cveradar --help`` is cheap: no feed or detector
    import happens until a command actually runs.
    """
    parser = argparse.ArgumentParser(
        prog="cveradar",
        description=(
            "Exploitation-first triage for critical CVEs: NVD + KEV + EPSS, "
            "then non-destructive exposure checks."
        ),
        epilog=(
            "exit codes: 0 clean, 1 actionable findings (see --fail-on), "
            "2 usage error, 3 runtime error."
        ),
    )
    parser.add_argument("--version", action="version", version=f"cveradar {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, metavar="<command>")

    version = sub.add_parser("version", help="show the version and detector count")
    version.set_defaults(func=_cmd_version, subparser=version)

    detectors = sub.add_parser("detectors", help="list the registered detectors")
    detectors.set_defaults(func=_cmd_detectors, subparser=detectors)

    refresh = sub.add_parser("refresh", help="pull CVEs from NVD, enrich with KEV + EPSS")
    refresh.add_argument(
        "--days", type=int, default=30, help="how many days back to search (default: 30)"
    )
    refresh.add_argument(
        "--severity",
        type=_upper,
        choices=_SEVERITIES,
        default="CRITICAL",
        help="NVD severity filter (default: CRITICAL)",
    )
    refresh.add_argument(
        "--limit", type=int, default=None, help="stop after N CVEs (default: no limit)"
    )
    refresh.add_argument("--db", type=Path, default=None, help="SQLite database path")
    refresh.set_defaults(func=_cmd_refresh, subparser=refresh)

    cve = sub.add_parser("cve", help="show one CVE record, fetching it if necessary")
    cve.add_argument("cve_id", metavar="CVE-ID", help="identifier, e.g. CVE-2026-132165")
    cve.add_argument("--db", type=Path, default=None, help="SQLite database path")
    cve.set_defaults(func=_cmd_cve, subparser=cve)

    listing = sub.add_parser("list", help="list CVEs already cached in the store")
    listing.add_argument("--severity", type=_upper, choices=_SEVERITIES, default=None)
    listing.add_argument("--kev", action="store_true", help="only KEV-listed CVEs")
    listing.add_argument("--limit", type=int, default=50, help="maximum rows (default: 50)")
    listing.add_argument("--format", dest="format", choices=("console", "json"), default="console")
    listing.add_argument("--db", type=Path, default=None, help="SQLite database path")
    listing.set_defaults(func=_cmd_list, subparser=listing)

    scan = sub.add_parser("scan", help="run detectors against a target")
    scan.add_argument("--url", help="base URL of the live service to inspect")
    scan.add_argument("--product", help="product name for offline / version-based detection")
    scan.add_argument(
        "--version", dest="product_version", help="product version (requires --product)"
    )
    scan.add_argument(
        "--detector",
        action="append",
        metavar="NAME",
        help="run only this detector (repeatable; overrides --cve/--all/--product)",
    )
    scan.add_argument(
        "--cve",
        action="append",
        metavar="CVE-ID",
        help="run detectors covering this CVE (repeatable)",
    )
    scan.add_argument("--all", action="store_true", help="run every registered detector")
    scan.add_argument(
        "--active", action="store_true", help="enable opt-in read-only network probes"
    )
    scan.add_argument("--format", dest="format", choices=report_formats(), default="console")
    scan.add_argument(
        "--output", type=Path, default=None, help="write the report to a file ('-' = stdout)"
    )
    scan.add_argument(
        "--fail-on",
        dest="fail_on",
        choices=_FAIL_ON,
        default="none",
        help="exit 1 when this class of finding is present (default: none)",
    )
    scan.add_argument("--timeout", type=float, default=8.0, help="per-request timeout in seconds")
    scan.add_argument(
        "--max-requests",
        dest="max_requests",
        type=int,
        default=8,
        help="request budget per detector (default: 8)",
    )
    scan.add_argument(
        "--db", type=Path, default=None, help="SQLite database path for CVE enrichment"
    )
    scan.add_argument(
        "--no-color", action="store_true", help="disable ANSI colour in the console report"
    )
    scan.set_defaults(func=_cmd_scan, subparser=scan)

    explain = sub.add_parser("explain", help="show the triage arithmetic for one CVE")
    explain.add_argument("cve_id", metavar="CVE-ID", help="identifier, e.g. CVE-2026-132165")
    explain.add_argument("--db", type=Path, default=None, help="SQLite database path")
    explain.set_defaults(func=_cmd_explain, subparser=explain)

    return parser


# -- commands ------------------------------------------------------------


def _cmd_version(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """Report what is installed and how many detectors resolved."""
    classes = _detector_classes()
    print(f"cveradar {__version__}")
    print(f"detectors: {len(classes)}")
    return EXIT_OK


def _cmd_detectors(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """Show the detection surface, including which detectors touch the network."""
    classes = _detector_classes()
    if not classes:
        print("no detectors registered")
        return EXIT_OK
    rows = [
        (
            detector_cls.name,
            ", ".join(detector_cls.cve_ids) or "-",
            _yes_no(detector_cls.requires_network),
            _yes_no(detector_cls.supports_active),
            detector_cls.summary or "-",
        )
        for detector_cls in classes
    ]
    _print_table(("Detector", "CVEs", "Network", "Active", "Summary"), rows)
    return EXIT_OK


def _cmd_refresh(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """Pull NVD records, attach the exploitation signals, and persist them.

    KEV and EPSS enrichment is best-effort: a feed outage must not discard a
    perfectly good NVD payload, so each enrichment warns and continues.
    """
    if args.days < 1:
        raise UsageError("--days must be at least 1")
    if args.limit is not None and args.limit < 1:
        raise UsageError("--limit must be at least 1")

    try:
        from .feeds.epss import EpssClient
        from .feeds.kev import KevCatalog
        from .feeds.nvd import NvdClient
        from .util import HttpxClient
    except ImportError as exc:
        raise CommandError(f"feed support is unavailable in this installation: {exc}") from exc

    api_key = os.environ.get("NVD_API_KEY") or None
    cves: list[Cve]
    try:
        with HttpxClient() as http:
            nvd = NvdClient(api_key=api_key, http=http, cache_dir=_cache_dir())
            cves = list(nvd.search(severity=args.severity, days=args.days, limit=args.limit))
            if cves:
                try:
                    cves = KevCatalog(http=http).enrich(cves)
                except Exception as exc:  # enrichment is optional
                    print(f"cveradar: warning: KEV enrichment skipped: {exc}", file=sys.stderr)
                try:
                    cves = EpssClient(http=http).enrich(cves)
                except Exception as exc:  # enrichment is optional
                    print(f"cveradar: warning: EPSS enrichment skipped: {exc}", file=sys.stderr)
    except Exception as exc:  # turned into a clean CLI error
        hint = ""
        if "403" in str(exc) or "429" in str(exc):
            hint = " (set NVD_API_KEY to raise NVD's anonymous rate limit)"
        raise CommandError(f"NVD query failed: {exc}{hint}") from exc

    print(f"nvd: {len(cves)} {args.severity.lower()} CVEs from the last {args.days} days")
    print(f"kev: {sum(1 for cve in cves if cve.kev)} known exploited")
    print(f"epss: {sum(1 for cve in cves if cve.epss is not None)} scored")
    if not cves:
        print("store: nothing to store")
        return EXIT_OK

    with _store(args.db) as store:
        written = store.upsert_many(cves)
        total = store.count()
    print(f"store: {written} upserted ({total} total)")
    return EXIT_OK


def _cmd_cve(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """Print one CVE as a plain block, fetching it when it is not cached."""
    cve_id = _parse_cve_id(args.cve_id)
    with _store(args.db) as store:
        cve = _load_cve(cve_id, store)
    _print_cve(cve)
    return EXIT_OK


def _cmd_list(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """List cached CVEs, ordered by the exploitation-first priority."""
    if args.limit < 1:
        raise UsageError("--limit must be at least 1")
    severity = Severity(args.severity.lower()) if args.severity else None
    with _store(args.db) as store:
        cves = store.list(severity=severity, kev_only=args.kev, limit=args.limit)
        total = store.count()

    if args.format == "json":
        payload = {
            "count": len(cves),
            "stored": total,
            "cves": [cve.to_dict() for cve in cves],
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return EXIT_OK
    if not cves:
        print("no stored CVEs matched (run `cveradar refresh` first)")
        return EXIT_OK

    rows = [
        (
            cve.id,
            cve.severity.value,
            str(cve.priority),
            _yes_no(cve.kev),
            cve.published.strftime("%Y-%m-%d") if cve.published else "-",
            truncate(cve.description or "-", 70),
        )
        for cve in cves
    ]
    _print_table(("CVE", "Severity", "Priority", "KEV", "Published", "Description"), rows)
    print(f"\n{len(cves)} of {total} stored CVEs")
    return EXIT_OK


def _cmd_scan(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """Run the selected detectors, render a report, and apply ``--fail-on``."""
    if not (args.url or args.product or args.product_version):
        raise UsageError("nothing to scan: give --url, --product or --version")
    if args.product_version and not args.product:
        raise UsageError("--version needs --product so detectors know what is running")
    if args.max_requests < 1:
        raise UsageError("--max-requests must be at least 1")
    if args.timeout <= 0:
        raise UsageError("--timeout must be positive")
    if args.active and not args.url:
        print("cveradar: warning: --active has no effect without --url", file=sys.stderr)

    classes = _select_detectors(args)
    target = Target(url=args.url, product=args.product, version=args.product_version)
    options = DetectorOptions(
        active=bool(args.active),
        timeout=float(args.timeout),
        max_requests=int(args.max_requests),
        product=args.product,
        version=args.product_version,
    )

    store = _open_store_quiet(args.db)
    _warn_missing_records(classes, store, args.cve)
    findings: list[Finding] = []
    try:
        findings = _execute_scan(classes, args, target, options, store)
        findings = [_attach_stored_cve(finding, store) for finding in findings]
        findings = _ordered(findings)
    finally:
        if store is not None:
            with contextlib.suppress(Exception):
                store.close()

    previous_no_color = os.environ.get("CVERADAR_NO_COLOR")
    if args.no_color:
        os.environ["CVERADAR_NO_COLOR"] = "1"
    try:
        report = render_report(findings, args.format, title=_scan_title(target))
    finally:
        if args.no_color:
            if previous_no_color is None:
                os.environ.pop("CVERADAR_NO_COLOR", None)
            else:
                os.environ["CVERADAR_NO_COLOR"] = previous_no_color

    if args.output is not None and str(args.output) != "-":
        try:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(report, encoding="utf-8")
        except OSError as exc:
            raise CommandError(f"could not write {args.output}: {exc}") from exc
        print(f"report written to {args.output}", file=sys.stderr)
    else:
        if not report.endswith("\n"):
            report += "\n"
        sys.stdout.write(report)
        sys.stdout.flush()

    return _fail_on_exit(findings, args.fail_on)


def _cmd_explain(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """Show the CVSS/EPSS/KEV arithmetic behind a record's priority."""
    cve_id = _parse_cve_id(args.cve_id)
    with _store(args.db) as store:
        cve = _load_cve(cve_id, store)
    _print_explanation(cve)
    return EXIT_OK


# -- detector selection and execution ------------------------------------


def _detector_classes() -> list[type[Detector]]:
    """Load the bundled detectors, tolerating a package that cannot import.

    A source checkout can legitimately lack the generated detector package
    while the reporters are being developed; ``version`` should still answer.
    ``scan`` turns the empty list into a runtime error, so nothing silently
    scans with zero detectors.
    """
    try:
        return registry.all_detectors()
    except ImportError as exc:
        print(f"cveradar: warning: detector package unavailable: {exc}", file=sys.stderr)
        return []


def _select_detectors(args: argparse.Namespace) -> list[type[Detector]]:
    """Resolve the detector set with the documented precedence.

    ``--detector`` beats ``--cve`` beats ``--all`` beats ``--product``, and a
    bare ``--url`` means "everything". An explicit override must never be
    widened by another flag, or ``--detector traefik`` would quietly run the
    whole catalogue.
    """
    classes = _detector_classes()
    if not classes:
        raise CommandError("no detectors are registered; the installation looks incomplete")

    if args.detector:
        by_name = {detector_cls.name: detector_cls for detector_cls in classes}
        chosen: list[type[Detector]] = []
        for name in args.detector:
            detector_cls = by_name.get(name)
            if detector_cls is None:
                known = ", ".join(sorted(by_name)) or "<none>"
                raise UsageError(f"unknown detector {name!r}; known: {known}")
            chosen.append(detector_cls)
        return _unique(chosen)

    if args.cve:
        cve_ids = [_parse_cve_id(raw) for raw in args.cve]
        matched = [detector_cls for cve_id in cve_ids for detector_cls in registry.for_cve(cve_id)]
        # No bespoke detector for this CVE: fall back to the wildcard detector
        # (generic-cpe) when the caller supplied the inputs it needs. Without
        # product+version it could only answer UNKNOWN, so it is not added
        # blindly. This is the documented route for any CVE with CPE bounds.
        if not matched and args.product and args.product_version:
            matched = [
                detector_cls for detector_cls in classes if getattr(detector_cls, "wildcard", False)
            ]
        if not matched:
            raise CommandError(
                f"no detector covers {', '.join(cve_ids)}; supply --product and --version "
                "for an offline CPE check, or pick a detector with --detector"
            )
        return _unique(matched)

    if args.all:
        return list(classes)

    if args.product:
        matched = registry.for_product(args.product)
        if not matched:
            # A wildcard detector such as ``generic-cpe`` declares no product
            # tokens because it evaluates whichever CVE record it is handed;
            # refusing the scan here would hide the only route to an offline
            # CPE verdict for an unlisted product.
            matched = [
                detector_cls for detector_cls in classes if getattr(detector_cls, "wildcard", False)
            ]
        if not matched:
            raise CommandError(
                f"no detector targets product {args.product!r}; try --detector or --all"
            )
        return _unique(matched)

    return list(classes)


def _unique(classes: list[type[Detector]]) -> list[type[Detector]]:
    """Drop duplicates while preserving registry order."""
    seen: dict[str, type[Detector]] = {}
    for detector_cls in classes:
        seen.setdefault(detector_cls.name, detector_cls)
    return list(seen.values())


def _execute_scan(
    classes: list[type[Detector]],
    args: argparse.Namespace,
    target: Target,
    options: DetectorOptions,
    store: Store | None,
) -> list[Finding]:
    """Run each detector once per CVE record it should evaluate.

    One ``HttpxClient`` is shared so connection setup and the user agent are
    consistent across detectors; detectors still own their request budgets.
    Most detectors cover a single CVE and run once, but a product-driven
    detector asked about several ``--cve`` values needs one call per record,
    because ``detect`` returns a finding for exactly one CVE.
    """
    from .util import HttpxClient

    findings: list[Finding] = []
    with HttpxClient() as http:
        for detector_cls in classes:
            for cve in _cve_plan(detector_cls, args, store):
                findings.append(_run_detector(detector_cls, http, options, target, cve))
    return findings


def _cve_plan(
    detector_cls: type[Detector],
    args: argparse.Namespace,
    store: Store | None,
) -> list[Cve | None]:
    """Choose the CVE record(s) a detector should be handed.

    A detector with fixed ``cve_ids`` runs once, with its own cached record
    when the operator did not narrow the scan. A detector with no fixed ids is
    record-driven: explicit ``--cve`` values become one run each, so
    ``generic-cpe`` can answer for more than one advisory in a single scan.
    """
    requested = [_parse_cve_id(raw) for raw in (args.cve or [])]
    if store is None:
        return [None]
    if getattr(detector_cls, "wildcard", False) or not detector_cls.cve_ids:
        return [store.get(cve_id) for cve_id in requested] if requested else [None]
    if requested:
        records = [store.get(cve_id) for cve_id in requested if cve_id in detector_cls.cve_ids]
        if records:
            return records
    if len(detector_cls.cve_ids) == 1:
        return [store.get(detector_cls.cve_ids[0])]
    return [None]


def _run_detector(
    detector_cls: type[Detector],
    http: Any,
    options: DetectorOptions,
    target: Target,
    cve: Cve | None,
) -> Finding:
    """Run one detector, converting a contract violation into an error finding.

    ``detect`` promises not to raise; if it does anyway, a scan should still
    finish and report that detector as broken rather than lose every other
    result in the run.
    """
    try:
        detector = detector_cls(http=http, options=options)
        return detector.detect(target, cve)
    except Exception as exc:  # a detector crash is a finding
        cve_id = (
            cve.id
            if cve is not None
            else (detector_cls.cve_ids[0] if detector_cls.cve_ids else "UNKNOWN")
        )
        return Finding(
            cve_id=cve_id,
            status=Status.ERROR,
            confidence=Confidence.INFORMATIONAL,
            title=f"{detector_cls.name} did not complete",
            summary=f"{type(exc).__name__}: {exc}",
            detector=detector_cls.name,
            target=target.url or target.host,
            evidence=[],
        )


def _warn_missing_records(
    classes: list[type[Detector]],
    store: Store | None,
    requested: list[str] | None = None,
) -> None:
    """Explain missing KEV/EPSS/priority before they silently read as zero.

    Scans never fetch CVE metadata on their own (that is ``refresh``'s job), so
    a cold cache produces findings with a zero priority. Saying why beats
    letting an operator assume the CVE carries no exploitation signal.
    """
    if store is None:
        return
    wanted = {cve_id for detector_cls in classes for cve_id in detector_cls.cve_ids}
    wanted.update(_parse_cve_id(raw) for raw in (requested or []))
    try:
        missing = sorted(cve_id for cve_id in wanted if store.get(cve_id) is None)
    except Exception:  # a cache read failure must not block the scan
        return
    if not missing:
        return
    preview = ", ".join(missing[:3])
    if len(missing) > 3:
        preview += f" (+{len(missing) - 3} more)"
    print(
        f"cveradar: hint: {preview} not cached, so KEV/EPSS/priority will be missing; "
        "run `cveradar refresh` or `cveradar cve <id>` first",
        file=sys.stderr,
    )


def _attach_stored_cve(finding: Finding, store: Store | None) -> Finding:
    """Backfill severity, KEV and priority from the cached CVE record.

    A detector that ran without a ``Cve`` can only report state and evidence;
    the exploitation-first ordering lives in the record, so it is restored
    here before any reporter sees the finding.
    """
    if store is None:
        return finding
    try:
        cve = store.get(finding.cve_id)
    except Exception:  # a cache miss must not fail a scan
        return finding
    if cve is None:
        return finding
    if finding.severity is Severity.UNKNOWN:
        finding.severity = cve.severity
    if not finding.kev:
        finding.kev = cve.kev
    if finding.priority == 0:
        finding.priority = cve.priority
    if not finding.references:
        finding.references = list(cve.references)
    return finding


def _ordered(findings: list[Finding]) -> list[Finding]:
    """Sort findings the way an operator should read them.

    Reporters preserve input order so library callers stay in control; the CLI
    is where the exploitation-first policy lives, so actionable findings come
    first and KEV-listed CVEs rise above a higher CVSS that nobody exploits.
    """
    return sorted(
        findings,
        key=lambda finding: (
            not finding.is_actionable,
            -finding.priority,
            -finding.severity.rank,
            finding.cve_id,
        ),
    )


def _fail_on_exit(findings: list[Finding], fail_on: str) -> int:
    """Translate ``--fail-on`` into the process exit code.

    Only *actionable* findings count: a version match against a KEV CVE on a
    host that answered "clean" must never break a pipeline.
    """
    if fail_on == "none":
        return EXIT_OK
    actionable = [finding for finding in findings if finding.is_actionable]
    if fail_on == "any":
        return EXIT_FINDINGS if actionable else EXIT_OK
    if fail_on == "critical":
        hit = any(finding.severity is Severity.CRITICAL for finding in actionable)
    elif fail_on == "kev":
        hit = any(finding.kev for finding in actionable)
    else:  # pragma: no cover - argparse restricts the value
        raise UsageError(f"unknown --fail-on value {fail_on!r}")
    return EXIT_FINDINGS if hit else EXIT_OK


# -- store and CVE helpers -----------------------------------------------


def _store(db: Path | None) -> Store:
    """Open the SQLite cache, defaulting to the per-user location."""
    try:
        from .store import Store
    except ImportError as exc:
        raise CommandError(f"the CVE store is unavailable in this installation: {exc}") from exc
    try:
        return Store(db) if db is not None else Store.default()
    except Exception as exc:  # surfaced as a clean CLI error
        raise CommandError(f"could not open the CVE store: {exc}") from exc


def _open_store_quiet(db: Path | None) -> Store | None:
    """Open the cache, but never block a scan because the cache is broken."""
    try:
        return _store(db)
    except CommandError as exc:
        print(f"cveradar: warning: {exc}; continuing without stored CVE data", file=sys.stderr)
        return None


def _load_cve(cve_id: str, store: Store) -> Cve:
    """Return a cached CVE, fetching and caching it when the store is cold."""
    try:
        cached = store.get(cve_id)
    except Exception as exc:  # a broken cache should not look like a bad CVE id
        raise CommandError(f"could not read {cve_id} from the CVE store: {exc}") from exc
    if cached is not None:
        return cached
    cve = _fetch_cve(cve_id)
    try:
        store.upsert(cve)
    except Exception as exc:  # caching is a convenience
        print(f"cveradar: warning: could not cache {cve_id}: {exc}", file=sys.stderr)
    return cve


def _fetch_cve(cve_id: str) -> Cve:
    """Fetch one CVE from NVD and attach KEV/EPSS when the feeds answer."""
    try:
        from .feeds.nvd import NvdClient
        from .util import HttpxClient
    except ImportError as exc:
        raise CommandError(f"feed support is unavailable in this installation: {exc}") from exc

    api_key = os.environ.get("NVD_API_KEY") or None
    try:
        with HttpxClient() as http:
            client = NvdClient(api_key=api_key, http=http, cache_dir=_cache_dir())
            cve = client.fetch(cve_id)
            cve = _enrich_cve(cve, http)
    except Exception as exc:  # surfaced as a clean CLI error
        raise CommandError(f"could not fetch {cve_id} from NVD: {exc}") from exc
    return cve


def _enrich_cve(cve: Cve, http: Any) -> Cve:
    """Attach KEV and EPSS, tolerating either feed being unavailable.

    Both feeds live in the same optional package, so a missing module skips
    enrichment entirely rather than pretending one signal is trustworthy on its
    own.
    """
    try:
        from .feeds.epss import EpssClient
        from .feeds.kev import KevCatalog
    except ImportError:
        return cve
    try:
        enrichment = KevCatalog(http=http).enrich([cve])
        if enrichment:
            cve = enrichment[0]
    except Exception as exc:  # enrichment is optional
        print(f"cveradar: warning: KEV enrichment skipped: {exc}", file=sys.stderr)
    try:
        enrichment = EpssClient(http=http).enrich([cve])
        if enrichment:
            cve = enrichment[0]
    except Exception as exc:  # enrichment is optional
        print(f"cveradar: warning: EPSS enrichment skipped: {exc}", file=sys.stderr)
    return cve


def _parse_cve_id(raw: str) -> str:
    """Normalise and validate an identifier before any network call.

    A typo should cost the operator a usage error, not a pointless NVD query
    against a rate-limited API.
    """
    value = raw.strip().upper()
    if not _CVE_PATTERN.match(value):
        raise UsageError(f"{raw!r} is not a CVE identifier (expected CVE-YYYY-NNNN)")
    return value


def _cache_dir() -> Path:
    """Per-user cache directory, matching ``Store.default()``'s location."""
    path = Path.home() / ".cache" / "cveradar"
    with contextlib.suppress(OSError):
        path.mkdir(parents=True, exist_ok=True)
    return path


# -- presentation helpers ------------------------------------------------


def _print_cve(cve: Cve) -> None:
    """Print one record as a plain block.

    Deliberately rich-free: this output gets pasted into tickets and chat
    clients, where ANSI escapes are noise.
    """
    lines: list[str] = [cve.id, "=" * len(cve.id), ""]
    if cve.cvss_score is None:
        lines.append(_field("Severity", "unknown (no CVSS score published)"))
    else:
        lines.append(_field("Severity", f"{cve.severity.value} ({cve.cvss_score:.1f})"))
    for score in sorted(cve.scores, key=lambda item: item.version, reverse=True):
        detail = f"CVSS {score.version}: {score.base_score:.1f}"
        if score.source:
            detail += f" ({score.source})"
        lines.append(_field("Score", detail))
    if cve.cvss_vector:
        lines.append(_field("Vector", cve.cvss_vector))
    lines.append(_field("Priority", f"{cve.priority}/100"))
    if cve.kev:
        due = f", federal due date {cve.kev_due_date.isoformat()}" if cve.kev_due_date else ""
        lines.append(_field("KEV", f"yes - known exploited{due}"))
    else:
        lines.append(_field("KEV", "no"))
    lines.append(_field("EPSS", _epss_text(cve)))
    lines.append(_field("CWE", ", ".join(cve.cwes) if cve.cwes else "none recorded"))
    if cve.published:
        lines.append(_field("Published", cve.published.isoformat(sep=" ", timespec="seconds")))
    if cve.status:
        lines.append(_field("NVD status", cve.status))
    lines.extend(_wrapped_field("Affected", _affected_ranges(cve)))
    lines.extend(
        _wrapped_field("Description", _wrap(cve.description or "No description published.", 96))
    )
    if cve.references:
        lines.append(_field("References", cve.references[0]))
        lines.extend(_continuation() + reference for reference in cve.references[1:])
    else:
        lines.append(_field("References", "none recorded"))
    print("\n".join(lines))


def _print_explanation(cve: Cve) -> None:
    """Print the arithmetic that turns CVSS + EPSS + KEV into a priority."""
    score = cve.cvss_score if cve.cvss_score is not None else 0.0
    epss = cve.epss if cve.epss is not None else 0.0
    kev_weight = 35.0 if cve.kev else 0.0
    cvss_term = 40.0 * (min(score, 10.0) / 10.0)
    epss_term = 25.0 * epss
    raw = cvss_term + epss_term + kev_weight

    lines = [f"{cve.id} - why this ranks {cve.priority}/100", "=" * 60, ""]
    if cve.cvss_score is None:
        lines.append(_field("CVSS", "no score published"))
    else:
        lines.append(_field("CVSS", f"{cve.cvss_score:.1f} ({cve.severity.value})"))
    lines.append(_field("EPSS", _epss_text(cve)))
    lines.append(
        _field(
            "KEV",
            "yes - exploitation observed in the wild"
            if cve.kev
            else "no - not in the KEV catalogue",
        )
    )
    if cve.kev and cve.kev_due_date:
        lines.append(_field("KEV due", cve.kev_due_date.isoformat()))
    lines.extend(
        [
            "",
            "priority = 40*(cvss/10) + 25*epss + 35*kev",
            f"         = 40*({score:.1f}/10) + 25*({epss:.4f}) + 35*({1 if cve.kev else 0})",
            f"         = {cvss_term:.2f} + {epss_term:.2f} + {kev_weight:.2f}",
            f"         = {raw:.2f} -> {cve.priority}/100 (rounded, clamped to 0-100)",
            "",
            "Recommendation",
            "-" * 14,
        ]
    )
    lines.extend(textwrap.wrap(_recommendation(cve), width=100))
    print("\n".join(lines))


def _recommendation(cve: Cve) -> str:
    """Turn the numbers into an action, in the order a responder cares about."""
    if cve.kev:
        due = (
            f" The US federal remediation deadline is {cve.kev_due_date.isoformat()}."
            if cve.kev_due_date
            else ""
        )
        return (
            "Patch or isolate now. A KEV listing means exploitation has already been observed in "
            f"the wild, so this is a response task, not a backlog item.{due} If the fix cannot ship "
            "today, put compensating controls in front of the service and watch for the published "
            "indicators."
        )
    if cve.cvss_score is None:
        return (
            "No CVSS score is published, so severity cannot rank this record. Confirm the entry "
            f"upstream, then run `cveradar scan --cve {cve.id}` to check exposure. A missing score is "
            "not missing risk."
        )
    if (cve.epss or 0.0) >= 0.5:
        return (
            f"Treat as urgent despite the {cve.severity.value} severity: EPSS is {cve.epss:.4f}, so "
            "mass exploitation is plausible. Patch and check exposure now."
        )
    if (cve.epss or 0.0) >= 0.1 and cve.severity in {Severity.CRITICAL, Severity.HIGH}:
        return (
            f"Patch in the next change window. EPSS is {cve.epss:.4f}, so exploitation is plausible "
            "and the impact band is high. Confirm whether the host is exposed with "
            "`cveradar scan --active` before scheduling."
        )
    if cve.severity is Severity.CRITICAL:
        return (
            "Schedule remediation soon: the impact is critical even though current exploitation "
            "signals are quiet. Track EPSS; if it rises, move this ahead of feature work."
        )
    if cve.severity is Severity.HIGH:
        return "Fold the fix into the normal patch cycle and re-check EPSS before the window."
    return "Low expected urgency: monitor and include the fix in routine maintenance."


def _affected_ranges(cve: Cve) -> list[str]:
    """Render CPE intervals as ``>= x, < y``, falling back to the raw criteria."""
    ranges: list[str] = []
    for cpe in cve.cpes:
        if not cpe.vulnerable:
            continue
        label = ":".join(part for part in (cpe.vendor, cpe.product) if part) or cpe.criteria
        bounds: list[str] = []
        if cpe.version_start_including:
            bounds.append(f">= {cpe.version_start_including}")
        if cpe.version_start_excluding:
            bounds.append(f"> {cpe.version_start_excluding}")
        if cpe.version_end_including:
            bounds.append(f"<= {cpe.version_end_including}")
        if cpe.version_end_excluding:
            bounds.append(f"< {cpe.version_end_excluding}")
        ranges.append(f"{label} {', '.join(bounds)}" if bounds else label)
    unique = list(dict.fromkeys(ranges))
    if len(unique) > 8:
        return [*unique[:8], f"... and {len(unique) - 8} more"]
    return unique


def _epss_text(cve: Cve) -> str:
    if cve.epss is None:
        return "not scored"
    text = f"{cve.epss:.4f}"
    if cve.epss_percentile is not None:
        text += f" (above {_percentile(cve.epss_percentile):.1f}% of scored CVEs)"
    return text


def _percentile(value: float) -> float:
    """EPSS percentiles arrive as 0..1; tolerate a feed that already scaled them."""
    return value * 100.0 if value <= 1.0 else value


def _field(label: str, value: str) -> str:
    return f"{label:<{_LABEL_WIDTH}} {value}"


def _continuation() -> str:
    return " " * (_LABEL_WIDTH + 1)


def _wrapped_field(label: str, values: list[str]) -> list[str]:
    if not values:
        return [_field(label, "none recorded")]
    lines = [_field(label, values[0])]
    lines.extend(_continuation() + value for value in values[1:])
    return lines


def _wrap(text: str, width: int) -> list[str]:
    collapsed = " ".join(text.split())
    return textwrap.wrap(collapsed, width=width) or [""]


def _scan_title(target: Target) -> str:
    parts: list[str] = []
    if target.url:
        parts.append(target.url)
    if target.product:
        parts.append(f"{target.product} {target.version}".strip())
    return f"cveradar scan - {' / '.join(parts)}" if parts else "cveradar scan"


def _print_table(
    headers: Sequence[str], rows: Sequence[Sequence[str]], *, title: str | None = None
) -> None:
    """Print a compact table, using ``rich`` when it is importable."""
    try:
        from rich import box
        from rich.console import Console
        from rich.table import Table
    except ImportError:
        _print_plain_table(headers, rows, title)
        return

    table = Table(
        title=title, box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False, header_style="bold"
    )
    for header in headers:
        table.add_column(header, overflow="fold")
    for row in rows:
        table.add_row(*row)
    # An 80-column default would shred the summary column; a piped report gets
    # a fixed readable width, an interactive one follows the real terminal.
    console = Console(width=None if sys.stdout.isatty() else 140)
    console.print(table)


def _print_plain_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[str]],
    title: str | None = None,
) -> None:
    """Aligned fallback that works on any terminal, including a pipe."""
    clean_rows = [[" ".join(str(cell).split()) for cell in row] for row in rows]
    widths = [len(header) for header in headers]
    for row in clean_rows:
        for index, cell in enumerate(row):
            if index < len(widths):
                widths[index] = max(widths[index], len(cell))
    if title:
        print(title)
    print("  ".join(header.ljust(widths[index]) for index, header in enumerate(headers)).rstrip())
    print("  ".join("-" * width for width in widths))
    for row in clean_rows:
        print("  ".join(cell.ljust(widths[index]) for index, cell in enumerate(row)).rstrip())


def _yes_no(value: bool) -> str:
    return "yes" if value else "no"


def _upper(value: str) -> str:
    """Accept ``--severity critical`` as well as ``CRITICAL``."""
    return value.upper()
