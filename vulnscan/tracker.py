"""Remember findings between scans, to show what is new and what got fixed.

The database lives in the user's home folder rather than in the project, so
that a list of open vulnerabilities is not committed by accident.
"""

from __future__ import annotations

import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from .models import Finding

DEFAULT_DB = Path.home() / ".vulnscan" / "history.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    project    TEXT NOT NULL,
    key        TEXT NOT NULL,
    kind       TEXT NOT NULL,
    severity   TEXT NOT NULL,
    id         TEXT NOT NULL,
    title      TEXT NOT NULL,
    location   TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL,
    fixed_at   TEXT,
    PRIMARY KEY (project, key)
)
"""


def _connect(database: Path) -> sqlite3.Connection:
    database.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(database)
    connection.row_factory = sqlite3.Row
    connection.execute(SCHEMA)
    return connection


def record(
    database: Path, project: str, findings: list[Finding], scanned: set[str]
) -> tuple[set[str], list[str]]:
    """Save a scan. Returns the keys that are new and the titles now fixed.

    Only kinds in `scanned` can be marked fixed: skipping a check must not
    make its earlier findings look resolved.
    """
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    current = {f.key: f for f in findings}
    with closing(_connect(database)) as db, db:
        open_rows = {
            row["key"]: row
            for row in db.execute(
                "SELECT * FROM findings WHERE project = ? AND fixed_at IS NULL", (project,)
            )
        }
        for f in current.values():
            db.execute(
                """INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                   ON CONFLICT (project, key) DO UPDATE SET
                     severity = excluded.severity, title = excluded.title,
                     location = excluded.location, last_seen = excluded.last_seen,
                     fixed_at = NULL""",
                (project, f.key, f.kind, f.severity, f.id, f.title, f.location, now, now),
            )
        fixed = [
            row for key, row in open_rows.items() if key not in current and row["kind"] in scanned
        ]
        for row in fixed:
            db.execute(
                "UPDATE findings SET fixed_at = ? WHERE project = ? AND key = ?",
                (now, project, row["key"]),
            )
    return current.keys() - open_rows.keys(), [f"{r['id']}  {r['title']}" for r in fixed]


def history(database: Path, project: str) -> list[sqlite3.Row]:
    with closing(_connect(database)) as db:
        return db.execute(
            "SELECT * FROM findings WHERE project = ? ORDER BY fixed_at IS NOT NULL, first_seen",
            (project,),
        ).fetchall()