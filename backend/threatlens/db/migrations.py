"""Numbered schema migrations, applied on start-up so a deploy never needs a manual step.

Rules for adding one: append it with the next version number, never edit or reorder a released one, and use
SQL both SQLite and Postgres accept. Each migration runs in one transaction with its `schema_version` row,
so a failure leaves the database at the previous version.
"""
from __future__ import annotations

from datetime import datetime, timezone

from .engine import Database, Tx

Migration = tuple[int, str, list[str]]

MIGRATIONS: list[Migration] = [
    # IF NOT EXISTS: databases created before migrations existed already have this table, with their alerts.
    (1, "alerts", ["CREATE TABLE IF NOT EXISTS alerts (id TEXT PRIMARY KEY, data TEXT NOT NULL)"]),
    (2, "baselines", ["CREATE TABLE baselines (site_id TEXT PRIMARY KEY, data TEXT NOT NULL, updated_at TEXT NOT NULL)"]),
]

# Any fixed number; Postgres serialises everyone who asks for the same advisory lock.
_LOCK_ID = 7311


def _lock(db: Database, tx: Tx) -> None:
    """Postgres: two instances starting together (a deploy overlapping the old one) migrate one at a time."""
    if db.dialect == "postgres":
        tx.execute("SELECT pg_advisory_xact_lock(?)", (_LOCK_ID,))


def _current(tx: Tx) -> int:
    return tx.fetchone("SELECT MAX(version) FROM schema_version")[0] or 0


def migrate(db: Database, migrations: list[Migration] = MIGRATIONS) -> int:
    """Apply every migration newer than the database; return the version reached."""
    versions = [v for v, _, _ in migrations]
    assert versions == sorted(set(versions)), "migration versions must be unique and ascending"
    with db.transaction() as tx:
        _lock(db, tx)
        tx.execute("CREATE TABLE IF NOT EXISTS schema_version "
                   "(version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)")
    for version, name, statements in migrations:
        with db.transaction() as tx:
            _lock(db, tx)
            if version <= _current(tx):  # re-read inside the lock: another instance may have just applied it
                continue
            for statement in statements:
                tx.execute(statement)
            tx.execute("INSERT INTO schema_version (version, name, applied_at) VALUES (?, ?, ?)",
                       (version, name, datetime.now(timezone.utc).isoformat()))
    with db.transaction() as tx:
        return _current(tx)
