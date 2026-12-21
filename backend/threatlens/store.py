"""Alerts and learned baselines, stored in the database (one JSON document per row)."""
from __future__ import annotations

import hashlib
import json
import logging
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from .db import Database
from .detect.baseline import Baseline
from .detect.owasp_rules import CAMPAIGN_RULES
from .merge import MERGE_WINDOW_S, merge_alert, to_epoch
from .models import SEVERITY_RANK, Alert

log = logging.getLogger(__name__)

# Until sites exist (stage 2), everything belongs to one implicit site.
DEFAULT_SITE = "default"


def scoped_alert_id(site_id: str, alert_id: str) -> str:
    """Detection ids are a hash of the evidence, so two customers hit by the same attack would collide:
    prefix the site. The stage-1 'default' site keeps its ids, so old alert links still work."""
    if site_id == DEFAULT_SITE:
        return alert_id
    return hashlib.sha1(f"{site_id}|{alert_id}".encode()).hexdigest()[:16]


def _alert(row: tuple) -> Alert:
    """The site column is the truth (alerts stored before sites existed have no site_id in their JSON)."""
    return Alert.model_validate_json(row[1]).model_copy(update={"site_id": row[0]})


def _in(ids: list[str]) -> str:
    return "(" + ", ".join("?" for _ in ids) + ")"


class AlertStore:
    def __init__(self, db: Database, clock: Callable[[], float] = time.time):
        self.db, self.clock = db, clock
        # Called with ("alert.created" | "alert.updated", alert, live) after each change is committed; `live`
        # is true only for detections from the agent (not uploads, not analyst actions).
        self.on_change: Callable[[str, Alert, bool], None] | None = None

    def _notify(self, changes: list[tuple[str, Alert]], live: bool = False) -> None:
        if self.on_change is not None:
            for kind, alert in changes:
                self.on_change(kind, alert, live)

    def upsert_many(self, alerts: list[Alert], site_id: str) -> int:
        """Insert new alerts for a site; an alert already stored keeps its analyst state."""
        added = 0
        with self.db.transaction() as tx:
            for a in alerts:
                a = a.model_copy(update={"id": scoped_alert_id(site_id, a.id), "site_id": site_id})
                added += tx.execute(
                    "INSERT INTO alerts (id, site_id, data, status, updated_at) VALUES (?, ?, ?, ?, ?) "
                    "ON CONFLICT (id) DO NOTHING",
                    (a.id, site_id, a.model_dump_json(), a.status, int(self.clock())))
        return added

    def upsert_merged(self, alerts: list[Alert], site_id: str, now: float, live: bool = False) -> tuple[int, int]:
        """Store detections, merging each into the site's open alert for the same attack. Returns
        (created, updated). A detection already merged (the same log uploaded again) changes nothing."""
        created = updated = 0
        changes: list[tuple[str, Alert]] = []
        with self.db.transaction() as tx:
            for a in alerts:
                merge_ip = "*" if a.rule_id in CAMPAIGN_RULES else a.src_ip
                first, last = to_epoch(a.first_seen, now), to_epoch(a.last_seen, now)
                row = tx.fetchone(
                    "SELECT id, data, first_seen_epoch, last_seen_epoch FROM alerts "
                    "WHERE site_id = ? AND rule_id = ? AND merge_ip = ? ORDER BY last_seen_epoch DESC LIMIT 1",
                    (site_id, a.rule_id, merge_ip))
                if row is not None:
                    old = _alert((site_id, row[1]))
                    if a.id in old.sources:
                        continue
                    if row[2] - MERGE_WINDOW_S <= first <= row[3] + MERGE_WINDOW_S:
                        merged = merge_alert(old, a)
                        tx.execute("UPDATE alerts SET data = ?, first_seen_epoch = ?, last_seen_epoch = ?, status = ?, "
                                   "updated_at = ? WHERE id = ?",
                                   (merged.model_dump_json(), min(row[2], first), max(row[3], last), merged.status,
                                    int(self.clock()), row[0]))
                        updated += 1
                        changes.append(("alert.updated", merged))
                        continue
                new = a.model_copy(update={"id": scoped_alert_id(site_id, a.id), "site_id": site_id, "sources": [a.id]})
                inserted = tx.execute(
                    "INSERT INTO alerts (id, site_id, data, rule_id, merge_ip, first_seen_epoch, last_seen_epoch, "
                    "status, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO NOTHING",
                    (new.id, site_id, new.model_dump_json(), a.rule_id, merge_ip, first, last, new.status,
                     int(self.clock())))
                created += inserted
                if inserted:
                    changes.append(("alert.created", new))
        self._notify(changes, live)
        return created, updated

    def save(self, alert: Alert) -> None:
        """Update a stored alert (triage, analyst decision). Its site never changes."""
        self.db.execute("UPDATE alerts SET data = ?, status = ?, updated_at = ? WHERE id = ?",
                        (alert.model_dump_json(), alert.status, int(self.clock()), alert.id))
        self._notify([("alert.updated", alert)])

    def raise_alert(self, alert: Alert) -> bool:
        """Store an alert ThreatLens raised itself (not from a log line) if its id is new, and publish it as a
        live detection so it notifies. Returns True if it was new."""
        inserted = self.db.execute(
            "INSERT INTO alerts (id, site_id, data, rule_id, status, updated_at) VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (id) DO NOTHING",
            (alert.id, alert.site_id, alert.model_dump_json(), alert.rule_id, alert.status, int(self.clock())))
        if inserted:
            self._notify([("alert.created", alert)], live=True)
        return bool(inserted)

    def open_by_rule(self, site_id: str, rule_id: str) -> list[Alert]:
        """The site's alerts from one rule that no analyst has closed."""
        rows = self.db.fetchall("SELECT site_id, data FROM alerts WHERE site_id = ? AND rule_id = ? "
                                "AND status IN ('new', 'triaged')", (site_id, rule_id))
        return [_alert(r) for r in rows]

    def get(self, alert_id: str, site_ids: list[str]) -> Alert | None:
        """The alert, only if it belongs to one of these sites."""
        if not site_ids:
            return None
        row = self.db.fetchone(f"SELECT site_id, data FROM alerts WHERE id = ? AND site_id IN {_in(site_ids)}",
                               (alert_id, *site_ids))
        return _alert(row) if row else None

    def site_of(self, alert_id: str) -> str | None:
        row = self.db.fetchone("SELECT site_id FROM alerts WHERE id = ?", (alert_id,))
        return row[0] if row else None

    def list(self, site_ids: list[str]) -> list[Alert]:
        if not site_ids:
            return []
        rows = self.db.fetchall(f"SELECT site_id, data FROM alerts WHERE site_id IN {_in(site_ids)}", tuple(site_ids))
        alerts = [_alert(r) for r in rows]
        return sorted(alerts, key=lambda a: (-SEVERITY_RANK[a.severity], a.first_seen or ""))

    def clear(self, site_id: str) -> None:
        with self.db.transaction() as tx:
            tx.execute("DELETE FROM alerts WHERE site_id = ?", (site_id,))
            tx.execute("DELETE FROM notifications WHERE site_id = ?", (site_id,))

    def reset_statuses(self, site_id: str) -> None:
        """Analyst decisions back to 'new' (AI triage kept): used to undo public-demo visitors' changes."""
        for alert in self.list([site_id]):
            if alert.status != "new":
                self.save(alert.model_copy(update={"status": "new"}))


class BaselineStore:
    """One learned baseline per site, as JSON (never pickle: loading one can't run code)."""

    def __init__(self, db: Database):
        self.db = db

    def get(self, site_id: str = DEFAULT_SITE) -> Baseline | None:
        row = self.db.fetchone("SELECT data FROM baselines WHERE site_id = ?", (site_id,))
        if row is None:
            return None
        try:
            return Baseline.from_dict(json.loads(row[0]))
        except Exception:  # damaged or from an incompatible version: relearn rather than crash
            log.warning("Stored baseline for site %r is unreadable; ignoring it", site_id)
            return None

    def save(self, baseline: Baseline, site_id: str = DEFAULT_SITE) -> None:
        self.db.execute(
            "INSERT INTO baselines (site_id, data, updated_at) VALUES (?, ?, ?) "
            "ON CONFLICT (site_id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at",
            (site_id, json.dumps(baseline.to_dict()), datetime.now(timezone.utc).isoformat()))

    def delete(self, site_id: str = DEFAULT_SITE) -> None:
        self.db.execute("DELETE FROM baselines WHERE site_id = ?", (site_id,))


def import_legacy_baseline(path: Path, store: BaselineStore) -> bool:
    """Move a `baseline.json` from before the database into it, once. Returns True if it was imported."""
    if not path.exists() or store.get() is not None:
        return False
    try:
        baseline = Baseline.load(path)
    except Exception:  # any damaged file: start without it rather than stop the app
        log.warning("Ignoring unreadable legacy baseline file %s", path.name)
        return False
    if baseline is None:
        return False
    store.save(baseline)
    try:
        path.replace(path.with_name(path.name + ".imported"))
    except OSError:  # read-only data dir: harmless, the database row now wins over the file
        log.warning("Imported %s but could not rename it", path.name)
    return True
