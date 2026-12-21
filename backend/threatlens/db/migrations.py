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
    (3, "accounts_and_sites", [
        "CREATE TABLE users (id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, role TEXT NOT NULL, "
        "password_hash TEXT NOT NULL, disabled INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL)",
        "CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, "
        "user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at BIGINT NOT NULL, created_at TEXT NOT NULL)",
        # owner_id is NULL only for the 'default' site, until the first admin exists.
        "CREATE TABLE sites (id TEXT PRIMARY KEY, owner_id TEXT REFERENCES users(id), name TEXT NOT NULL, "
        "is_demo INTEGER NOT NULL DEFAULT 0, key_hash TEXT UNIQUE, key_prefix TEXT, created_at TEXT NOT NULL, "
        "last_seen_at TEXT, lines_received BIGINT NOT NULL DEFAULT 0)",
        # Alerts and the baseline from before accounts belong to this site.
        "INSERT INTO sites (id, owner_id, name, is_demo, created_at) VALUES ('default', NULL, 'Manual upload', 0, CURRENT_TIMESTAMP)",
        "ALTER TABLE alerts ADD COLUMN site_id TEXT NOT NULL DEFAULT 'default'",
        "CREATE INDEX alerts_site ON alerts (site_id)",
    ]),
    (4, "live_ingest", [
        # Merge identity: (site, rule, IP or '*' for campaigns), within 30 minutes of the alert's last event.
        "ALTER TABLE alerts ADD COLUMN rule_id TEXT",
        "ALTER TABLE alerts ADD COLUMN merge_ip TEXT",
        "ALTER TABLE alerts ADD COLUMN first_seen_epoch BIGINT",
        "ALTER TABLE alerts ADD COLUMN last_seen_epoch BIGINT",
        "CREATE INDEX alerts_merge ON alerts (site_id, rule_id, merge_ip, last_seen_epoch)",
        "ALTER TABLE sites ADD COLUMN agent_version TEXT",
        "ALTER TABLE sites ADD COLUMN dropped_lines BIGINT NOT NULL DEFAULT 0",
        "ALTER TABLE sites ADD COLUMN baseline_state TEXT NOT NULL DEFAULT 'learning'",
        "ALTER TABLE sites ADD COLUMN learning_started_at BIGINT",
        "UPDATE sites SET baseline_state = 'active' WHERE id IN (SELECT site_id FROM baselines)",
        # Recent login attempts and server errors per site, so correlation rules see across batches.
        "CREATE TABLE correlation_window (id TEXT PRIMARY KEY, site_id TEXT NOT NULL, received_at BIGINT NOT NULL, "
        "raw TEXT NOT NULL)",
        "CREATE INDEX correlation_site ON correlation_window (site_id, received_at)",
    ]),
    (5, "alert_routing", [
        # One channel of each kind per owner; `secret` is the Fernet-encrypted webhook URL or address.
        "CREATE TABLE notify_channels (owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, "
        "kind TEXT NOT NULL, secret TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY (owner_id, kind))",
        # Every notification outcome: sent, failed, suppressed (rate limit), dropped (queue full).
        "CREATE TABLE notifications (id TEXT PRIMARY KEY, alert_id TEXT, site_id TEXT NOT NULL, kind TEXT, "
        "severity TEXT, status TEXT NOT NULL, created_at TEXT NOT NULL)",
        "CREATE INDEX notifications_alert ON notifications (alert_id)",
    ]),
    (6, "retention", [
        # When ThreatLens last stored or changed the alert (wall clock, not log time) and its analyst status, so
        # the cleanup can delete by age without parsing JSON. Older rows are filled in by the first cleanup.
        "ALTER TABLE alerts ADD COLUMN updated_at BIGINT",
        "ALTER TABLE alerts ADD COLUMN status TEXT",
        "CREATE INDEX alerts_retention ON alerts (status, updated_at)",
        "CREATE INDEX notifications_site ON notifications (site_id)",
    ]),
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
