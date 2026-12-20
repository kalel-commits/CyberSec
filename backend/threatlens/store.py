"""Alerts and learned baselines, stored in the database (one JSON document per row)."""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path

from .db import Database
from .detect.baseline import Baseline
from .models import SEVERITY_RANK, Alert

log = logging.getLogger(__name__)

# Until sites exist (stage 2), everything belongs to one implicit site.
DEFAULT_SITE = "default"


class AlertStore:
    def __init__(self, db: Database):
        self.db = db

    def upsert_many(self, alerts: list[Alert]) -> int:
        """Insert new alerts; an alert already stored keeps its analyst state."""
        added = 0
        with self.db.transaction() as tx:
            for a in alerts:
                added += tx.execute("INSERT INTO alerts (id, data) VALUES (?, ?) ON CONFLICT (id) DO NOTHING",
                                    (a.id, a.model_dump_json()))
        return added

    def save(self, alert: Alert) -> None:
        self.db.execute("INSERT INTO alerts (id, data) VALUES (?, ?) ON CONFLICT (id) DO UPDATE SET data = excluded.data",
                        (alert.id, alert.model_dump_json()))

    def get(self, alert_id: str) -> Alert | None:
        row = self.db.fetchone("SELECT data FROM alerts WHERE id = ?", (alert_id,))
        return Alert.model_validate_json(row[0]) if row else None

    def list(self) -> list[Alert]:
        alerts = [Alert.model_validate_json(r[0]) for r in self.db.fetchall("SELECT data FROM alerts")]
        return sorted(alerts, key=lambda a: (-SEVERITY_RANK[a.severity], a.first_seen or ""))

    def clear(self) -> None:
        self.db.execute("DELETE FROM alerts")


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
