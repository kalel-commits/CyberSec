"""Alert storage in SQLite (one JSON document per alert)."""
from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

from .models import SEVERITY_RANK, Alert


class AlertStore:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        with closing(self._conn()) as c, c:
            c.execute("CREATE TABLE IF NOT EXISTS alerts (id TEXT PRIMARY KEY, data TEXT NOT NULL)")

    def _conn(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path)

    def upsert_many(self, alerts: list[Alert]) -> int:
        """Insert new alerts; an alert already stored keeps its analyst state."""
        added = 0
        with closing(self._conn()) as c, c:
            for a in alerts:
                cur = c.execute("INSERT OR IGNORE INTO alerts (id, data) VALUES (?, ?)", (a.id, a.model_dump_json()))
                added += cur.rowcount
        return added

    def save(self, alert: Alert) -> None:
        with closing(self._conn()) as c, c:
            c.execute("INSERT OR REPLACE INTO alerts (id, data) VALUES (?, ?)", (alert.id, alert.model_dump_json()))

    def get(self, alert_id: str) -> Alert | None:
        with closing(self._conn()) as c:
            row = c.execute("SELECT data FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        return Alert.model_validate_json(row[0]) if row else None

    def list(self) -> list[Alert]:
        with closing(self._conn()) as c:
            rows = c.execute("SELECT data FROM alerts").fetchall()
        alerts = [Alert.model_validate_json(r[0]) for r in rows]
        return sorted(alerts, key=lambda a: (-SEVERITY_RANK[a.severity], a.first_seen or ""))

    def clear(self) -> None:
        with closing(self._conn()) as c, c:
            c.execute("DELETE FROM alerts")
