"""SQLite persistence for enriched CVE records.

The store holds the full ``Cve.to_dict()`` document in a JSON column and a few
derived columns used for filtering and ordering. The duplication is deliberate:

* JSON is the source of truth, so a schema change in :mod:`cveradar.models`
  does not require a migration — old rows still deserialize as long as the
  fields they contain are valid;
* derived columns exist because ``priority`` is a Python property, and scanning
  every JSON blob to sort a few thousand CVEs would be wasteful.

Because the columns are derived, they are recomputed from the *serialised*
record on every write. A column can therefore never disagree with the document
that a reader will reconstruct, even if a caller mutates a ``Cve`` between
serialisation and insert.

WAL mode plus a busy timeout makes concurrent readers (the CLI while a refresh
runs) safe; SQLite still serialises writers, which is all a single-process tool
needs.
"""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any

from .models import Cve, Severity

__all__ = ["SCHEMA_VERSION", "Store"]

#: Bumped whenever ``_SCHEMA`` changes shape. ``Store`` refuses to open a file
#: written by a newer version instead of silently misreading columns.
SCHEMA_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cves (
    id        TEXT PRIMARY KEY,
    payload   TEXT NOT NULL,
    severity  TEXT,
    cvss      REAL,
    kev       INTEGER NOT NULL DEFAULT 0,
    epss      REAL,
    priority  INTEGER NOT NULL DEFAULT 0,
    published TEXT
);
CREATE INDEX IF NOT EXISTS idx_cves_priority
    ON cves (priority DESC, cvss DESC, published DESC);
CREATE INDEX IF NOT EXISTS idx_cves_severity ON cves (severity);
CREATE INDEX IF NOT EXISTS idx_cves_kev ON cves (kev);
CREATE INDEX IF NOT EXISTS idx_cves_published ON cves (published DESC);
"""

_UPSERT = """
INSERT INTO cves (id, payload, severity, cvss, kev, epss, priority, published)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
    payload   = excluded.payload,
    severity  = excluded.severity,
    cvss      = excluded.cvss,
    kev       = excluded.kev,
    epss      = excluded.epss,
    priority  = excluded.priority,
    published = excluded.published
"""

# (id, payload, severity, cvss, kev, epss, priority, published)
_Row = tuple[str, str, str, float | None, int, float | None, int, str | None]


def _row(cve: Cve) -> _Row:
    """Build the full column tuple, deriving filters from the JSON document."""
    data = cve.to_dict()
    payload = json.dumps(data, ensure_ascii=False, sort_keys=True)
    record = Cve.from_dict(data)
    return (
        record.id,
        payload,
        record.severity.value,
        record.cvss_score,
        int(record.kev),
        record.epss,
        record.priority,
        record.published.isoformat() if record.published else None,
    )


def _load(payload: str, cve_id: str) -> Cve:
    """Deserialize one row, turning corruption into an actionable error."""
    try:
        data: Any = json.loads(payload)
    except ValueError as exc:
        raise RuntimeError(f"corrupt JSON payload for {cve_id}") from exc
    if not isinstance(data, dict):
        raise RuntimeError(f"corrupt payload for {cve_id}: expected a JSON object")
    try:
        return Cve.from_dict(data)
    except (KeyError, TypeError, ValueError) as exc:
        raise RuntimeError(f"corrupt payload for {cve_id}: {exc}") from exc


class Store:
    """A small, dependency-free CVE store backed by SQLite."""

    def __init__(self, path: Path | str) -> None:
        raw = str(path)
        self.path = Path(raw).expanduser()
        if raw != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn: sqlite3.Connection | None = None
        self._connect()

    # -- lifecycle ------------------------------------------------------
    @classmethod
    def default(cls) -> Store:
        """Open the conventional cache database, creating its directory.

        ``CVERADAR_DB`` lets a CI job or a container point at a scratch file
        without threading a path through every command.
        """
        configured = os.environ.get("CVERADAR_DB") or "~/.cache/cveradar/cveradar.db"
        path = Path(configured).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        return cls(path)

    def close(self) -> None:
        """Release the connection; safe to call more than once."""
        connection, self._conn = self._conn, None
        if connection is not None:
            connection.close()

    def __enter__(self) -> Store:
        # Reconnect on entry so a store that was closed can be reused, and so
        # ``with Store(path) as store`` never depends on prior state.
        self._connect()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def __repr__(self) -> str:
        state = "closed" if self._conn is None else "open"
        return f"<Store {self.path} ({state})>"

    # -- connection -----------------------------------------------------
    def _connect(self) -> sqlite3.Connection:
        if self._conn is not None:
            return self._conn
        connection = sqlite3.connect(str(self.path), timeout=30.0)
        connection.row_factory = sqlite3.Row
        try:
            # busy_timeout first: acquiring the WAL lock itself may need to wait
            # for a concurrent writer.
            connection.execute("PRAGMA busy_timeout=30000")
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=NORMAL")
            self._migrate(connection)
        except Exception:
            connection.close()
            raise
        self._conn = connection
        return connection

    def _migrate(self, connection: sqlite3.Connection) -> None:
        """Create or upgrade the schema, keyed by ``PRAGMA user_version``.

        Version 0 is an empty file. Version 1 is the schema below. Future
        versions add a step here rather than rewriting existing tables, which
        keeps a user's cache readable across upgrades.
        """
        row = connection.execute("PRAGMA user_version").fetchone()
        version = int(row[0]) if row is not None else 0
        if version > SCHEMA_VERSION:
            raise RuntimeError(
                f"{self.path} uses schema version {version}, but this build "
                f"understands at most {SCHEMA_VERSION}"
            )
        connection.executescript(_SCHEMA)
        if version < SCHEMA_VERSION:
            connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        connection.commit()

    def _live_connection(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("Store is closed; use it as a context manager to reopen it")
        return self._conn

    # -- writes ---------------------------------------------------------
    def upsert(self, cve: Cve) -> None:
        """Insert or update one CVE, refreshing every derived column."""
        connection = self._live_connection()
        with connection:
            connection.execute(_UPSERT, _row(cve))

    def upsert_many(self, cves: list[Cve]) -> int:
        """Upsert a batch atomically; returns the number of distinct ids written.

        Duplicate ids inside the batch are collapsed with last-one-wins so the
        count matches the rows actually persisted rather than the input length.
        """
        if not cves:
            return 0
        connection = self._live_connection()
        by_id: dict[str, _Row] = {}
        for cve in cves:
            row = _row(cve)
            by_id[row[0]] = row
        with connection:
            connection.executemany(_UPSERT, list(by_id.values()))
        return len(by_id)

    # -- reads ----------------------------------------------------------
    def get(self, cve_id: str) -> Cve | None:
        """Return one stored CVE, or ``None`` when it has not been ingested."""
        normalized = cve_id.strip().upper()
        if not normalized:
            return None
        row = (
            self._live_connection()
            .execute("SELECT payload FROM cves WHERE id = ?", (normalized,))
            .fetchone()
        )
        if row is None:
            return None
        return _load(row["payload"], normalized)

    def list(
        self,
        *,
        severity: Severity | None = None,
        kev_only: bool = False,
        limit: int = 50,
        order_by_priority: bool = True,
    ) -> list[Cve]:
        """Filter in SQL and return the matching CVEs.

        Priority ordering is the default because it encodes the project's thesis:
        an exploited 9.8 outranks an unexploited 9.3. The id tiebreaker keeps
        output stable for reports and tests when scores are identical.
        """
        if limit <= 0:
            return []
        clauses: list[str] = []
        params: list[Any] = []
        if severity is not None:
            value = (
                severity.value
                if isinstance(severity, Severity)
                else str(severity).strip().lower()
            )
            if value:
                clauses.append("severity = ?")
                params.append(value)
        if kev_only:
            clauses.append("kev = 1")

        sql = "SELECT id, payload FROM cves"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        if order_by_priority:
            sql += " ORDER BY priority DESC, cvss DESC, published DESC, id ASC"
        else:
            sql += " ORDER BY published DESC, cvss DESC, id ASC"
        sql += " LIMIT ?"
        params.append(limit)

        rows = self._live_connection().execute(sql, params).fetchall()
        return [_load(row["payload"], row["id"]) for row in rows]

    def count(self) -> int:
        """Number of stored CVEs."""
        row = self._live_connection().execute("SELECT COUNT(*) FROM cves").fetchone()
        return int(row[0]) if row is not None else 0
