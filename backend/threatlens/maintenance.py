"""Housekeeping that keeps a free deployment healthy: retention (old data deleted on a schedule, so the database
never fills up), the storage guard, and the silent-agent check (an owner is told when their agent stops sending).

One background thread runs it: the silent check every minute, the cleanup at start-up and then hourly. A free
instance that sleeps runs neither, which is fine: nothing grows while it sleeps, and both catch up on wake.
"""
from __future__ import annotations

import hashlib
import logging
import threading
import time
from collections import deque
from datetime import datetime, timezone

from .auth import Sites
from .db import Database
from .models import SILENT_RULE, Alert
from .store import AlertStore

log = logging.getLogger(__name__)

DAY = 86400
CORRELATION_KEEP_S = 15 * 60
SILENT_AFTER_S = 10 * 60      # no batch and no heartbeat for this long...
SILENT_RECENT_S = DAY         # ...from a site that sent something in the last day
STORAGE_WARN_FRACTION = 0.8
DISMISSED_DAYS_WHEN_FULL = 7
CHECK_EVERY_S = 60
CLEANUP_EVERY_S = 3600


def _epoch(iso: str | None) -> float | None:
    if not iso:
        return None
    try:
        stamp = datetime.fromisoformat(iso)
    except ValueError:
        return None
    return (stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)).timestamp()


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="seconds")


class Maintenance:
    def __init__(self, db: Database, store: AlertStore, sites: Sites, settings, clock=time.time):
        self.db, self.store, self.sites, self.settings, self.clock = db, store, sites, settings, clock
        self.last_cleanup: dict | None = None
        # After a restart every agent looks silent (ThreatLens was the one away) and needs up to a minute or two
        # of backoff to reconnect: silence is counted from start-up at the earliest.
        self.started_at = clock()
        self._lines: dict[str, deque] = {}  # site id -> (monotonic time, lines) of the last minute's batches
        self._lines_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # ---- retention ------------------------------------------------------------------------------------

    def _backfill(self, now: int) -> None:
        """Rows from before migration 6 have no status or age: read the status once, and start their age now
        (deleting them at once would lose data; never would keep them forever)."""
        for alert_id, data in self.db.fetchall("SELECT id, data FROM alerts WHERE status IS NULL"):
            try:
                status = Alert.model_validate_json(data).status
            except Exception:  # unreadable: treat as an ordinary alert, retention still applies
                status = "new"
            self.db.execute("UPDATE alerts SET status = ? WHERE id = ?", (status, alert_id))
        self.db.execute("UPDATE alerts SET updated_at = ? WHERE updated_at IS NULL", (now,))

    def cleanup(self) -> dict:
        now = int(self.clock())
        s = self.settings
        size = self.db.size_bytes()
        quota = int(s.db_quota_mb * 1024 * 1024)
        warning = size is not None and quota > 0 and size > STORAGE_WARN_FRACTION * quota
        dismissed_days = min(s.retain_dismissed_days, DISMISSED_DAYS_WHEN_FULL) if warning else s.retain_dismissed_days
        self._backfill(now)
        deleted = {}
        # The public demo is seeded once and must not empty itself: its sites are exempt.
        not_demo = "AND site_id NOT IN (SELECT id FROM sites WHERE is_demo = 1)"
        with self.db.transaction() as tx:
            deleted["dismissed"] = tx.execute(
                f"DELETE FROM alerts WHERE status = 'false_positive' AND updated_at < ? {not_demo}",
                (now - dismissed_days * DAY,))
            deleted["alerts"] = tx.execute(
                f"DELETE FROM alerts WHERE updated_at < ? {not_demo}", (now - s.retain_alerts_days * DAY,))
            # NOT EXISTS, not NOT IN: Postgres plans NOT IN over a large table as a nested scan (quadratic).
            deleted["notifications"] = tx.execute(
                "DELETE FROM notifications WHERE alert_id IS NULL OR NOT EXISTS "
                "(SELECT 1 FROM alerts WHERE alerts.id = notifications.alert_id)")
            # Every site's window, including sites whose agent stopped (their own ingest would never prune it).
            deleted["correlation"] = tx.execute(
                "DELETE FROM correlation_window WHERE received_at < ?", (now - CORRELATION_KEEP_S,))
            deleted["sessions"] = tx.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
        report = {"ran_at": _iso(now), "deleted": deleted, "db_bytes": self.db.size_bytes(), "quota_bytes": quota,
                  "storage_warning": warning}
        if warning:
            log.warning("Database is above %d%% of DB_QUOTA_MB; dismissed alerts are kept %d days",
                        int(STORAGE_WARN_FRACTION * 100), dismissed_days)
        if any(deleted.values()):
            log.info("Cleanup deleted %s", deleted)
        self.last_cleanup = report
        return report

    # ---- silent agents --------------------------------------------------------------------------------

    def silent_sites(self, alerting: bool = True) -> list:
        """Sites with an agent key that have sent nothing for 10 minutes. For alerting, only those that sent
        something in the last day, with silence counted from start-up at the earliest; for the status page,
        every such site, however long ago."""
        now = self.clock()
        found = []
        for site in self.sites.all():
            last = _epoch(site.last_seen_at)
            if site.is_demo or site.key_prefix is None or last is None:
                continue
            if not alerting:
                if now - last >= SILENT_AFTER_S:
                    found.append(site)
            elif now - max(last, self.started_at) >= SILENT_AFTER_S and now - last <= SILENT_RECENT_S:
                found.append(site)
        return found

    def check_silent(self) -> int:
        """Raise one "agent silent" alert per silence (its id comes from the last contact, so checking again
        changes nothing, and a later silence is a new alert). Returns how many were raised."""
        raised = 0
        for site in self.silent_sites():
            episode = hashlib.sha1(f"{site.id}|{SILENT_RULE}|{site.last_seen_at}".encode()).hexdigest()[:16]
            alert = Alert(
                id=episode, rule_id=SILENT_RULE, title="Agent stopped sending logs",
                owasp="A09:2025 Security Logging and Alerting Failures", attack=[], severity="high", src_ip="-",
                first_seen=site.last_seen_at, last_seen=site.last_seen_at, count=1,
                evidence=[f"No log lines or heartbeat since {site.last_seen_at}"], statuses=[], site_id=site.id,
                details=["The agent sends a heartbeat every minute even when the site is quiet, so 10 minutes of "
                         "nothing means it stopped, lost its network, or its key was changed. Attacks during this "
                         "time are not seen."])
            if self.store.raise_alert(alert):
                raised += 1
                log.warning("Agent for site %s is silent since %s", site.id, site.last_seen_at)
        return raised

    def agent_back(self, site_id: str) -> None:
        """The site's agent sent something: resolve its open "agent silent" alerts."""
        for alert in self.store.open_by_rule(site_id, SILENT_RULE):
            note = f"The agent is sending again (since {_iso(self.clock())})."
            self.store.save(alert.model_copy(update={"status": "resolved", "details": [*alert.details, note]}))

    # ---- throughput -----------------------------------------------------------------------------------

    def record_lines(self, site_id: str, lines: int) -> None:
        now = time.monotonic()
        with self._lines_lock:
            recent = self._lines.setdefault(site_id, deque())
            recent.append((now, lines))
            while recent and now - recent[0][0] > 60:
                recent.popleft()

    def lines_per_min(self, site_id: str) -> int:
        now = time.monotonic()
        with self._lines_lock:
            return sum(n for t, n in self._lines.get(site_id, ()) if now - t <= 60)

    # ---- the background thread ------------------------------------------------------------------------

    def start(self) -> None:
        def loop():
            next_cleanup = 0.0
            while not self._stop.is_set():
                try:
                    if time.monotonic() >= next_cleanup:
                        self.cleanup()
                        next_cleanup = time.monotonic() + CLEANUP_EVERY_S
                    self.check_silent()
                except Exception:  # noqa: BLE001 - a failed run must not end housekeeping for good
                    log.exception("Maintenance run failed; will retry")
                self._stop.wait(CHECK_EVERY_S)
        self._thread = threading.Thread(target=loop, name="threatlens-maintenance", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
