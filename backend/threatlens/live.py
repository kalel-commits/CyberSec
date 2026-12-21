"""Live ingest: batches from the agent (and uploaded files) through detection, correlation and merging.

One `Pipeline` per process. Each site's batches are processed one at a time (a lock per site), so two
overlapping batches - an agent retrying, say - can't create two alerts for one attack.

Correlation rules (brute force, error bursts) need several requests that can arrive in different batches,
so the agent path keeps the last 15 minutes of login attempts and server errors per site in the
`correlation_window` table and runs those rules over window + batch.
"""
from __future__ import annotations

import dataclasses
import hashlib
import threading
import time
import uuid
from collections import defaultdict
from datetime import timedelta
from typing import Literal

from .auth.sites import Site, Sites
from .db import Database
from .detect.baseline import Baseline
from .detect.owasp_rules import CORRELATION_RULES, correlation_kind, detect, learn_baseline
from .ingest.parser import LogEvent, parse_lines
from .merge import MERGE_WINDOW_S, REOPEN_NOTE, merge_alert, to_epoch
from .models import Alert
from .store import AlertStore, BaselineStore

__all__ = ["Pipeline", "REOPEN_NOTE", "merge_alert"]

LEARN_DAYS = 7               # a new site learns for at least a week...
LEARN_MIN_REQUESTS = 20_000  # ...and at least this many clean requests, before its baseline scores anything
FLUSH_EVERY_S = 60           # learning state is written to the database at most this often per site
WINDOW_SECONDS = 15 * 60
NEAR = timedelta(minutes=5)  # correlation looks this far (in log time) around a batch's requests
WINDOW_MAX_ROWS = 5000  # per site; the oldest go first
MAX_EVIDENCE = 8

# Which request kinds feed each correlation rule.
_RULE_KINDS = {"WEB-BRUTEFORCE": ("login_fail", "login_ok"), "WEB-ERROR-BURST": ("error",)}


class Pipeline:
    def __init__(self, db: Database, store: AlertStore, sites: Sites, baselines: BaselineStore,
                 max_evidence: int = MAX_EVIDENCE, learn_days: float = LEARN_DAYS,
                 learn_min_requests: int = LEARN_MIN_REQUESTS):
        self.db, self.store, self.sites, self.baselines = db, store, sites, baselines
        self.max_evidence = max_evidence
        self.learn_seconds, self.learn_min_requests = learn_days * 86400, learn_min_requests
        self._flushed_at: dict[str, float] = {}
        self._locks: dict[str, threading.Lock] = defaultdict(threading.Lock)
        self._locks_guard = threading.Lock()
        self._baselines: dict[str, Baseline | None] = {}

    # ---- baselines ------------------------------------------------------------------------------

    def baseline(self, site_id: str) -> Baseline | None:
        if site_id not in self._baselines:
            self._baselines[site_id] = self.baselines.get(site_id)
        return self._baselines[site_id]

    def learn_text(self, site_id: str, text: str) -> tuple[Baseline, int, int]:
        with self._lock(site_id):
            baseline, used, skipped = learn_baseline(list(parse_lines(text.splitlines())), self.baseline(site_id))
            self.baselines.save(baseline, site_id)
            self._baselines[site_id] = baseline
            self.sites.set_baseline_state(site_id, "active", None)  # learned from a file: use it at once
            return baseline, used, skipped

    def forget_baseline(self, site_id: str) -> None:
        with self._lock(site_id):
            self.baselines.delete(site_id)
            self._baselines[site_id] = None
            self._flushed_at.pop(site_id, None)

    def relearn(self, site_id: str) -> None:
        """Forget the site's baseline and learn it again from the agent's traffic."""
        with self._lock(site_id):
            self.baselines.delete(site_id)
            self._baselines[site_id] = None
            self._flushed_at.pop(site_id, None)
            self.sites.set_baseline_state(site_id, "learning", None)

    # ---- batches --------------------------------------------------------------------------------

    def _lock(self, site_id: str) -> threading.Lock:
        with self._locks_guard:
            return self._locks[site_id]

    def process(self, site: Site, lines: list[str], source: Literal["agent", "upload"],
                now: float | None = None) -> dict:
        now = time.time() if now is None else now
        with self._lock(site.id):
            site = self.sites.get(site.id) or site  # fresh state: another batch may have switched it
            events = list(parse_lines(lines))
            if source == "agent" and site.baseline_state == "learning":
                self._learn(site, events, now)
                site = self.sites.get(site.id) or site
            baseline = self.baseline(site.id) if site.baseline_state == "active" else None
            alerts = detect(events, max_evidence=self.max_evidence, baseline=baseline)
            if source == "agent":
                alerts = [a for a in alerts if a.rule_id not in CORRELATION_RULES]
                alerts += self._correlate(site.id, events, now)
            created, updated = self.store.upsert_merged(alerts, site.id, now=now, live=source == "agent")
            return {"accepted": len(lines), "parsed": len(events), "alerts": len(alerts),
                    "alerts_created": created, "alerts_updated": updated}

    def _learn(self, site: Site, events: list[LogEvent], now: float) -> None:
        baseline, used, _ = learn_baseline(events, self.baseline(site.id))
        self._baselines[site.id] = baseline
        started = site.learning_started_at
        if used and started is None:
            started = int(now)
            self.sites.set_baseline_state(site.id, "learning", started)
        if started is None:
            return
        done = now - started >= self.learn_seconds and baseline.requests >= self.learn_min_requests
        if done or now - self._flushed_at.get(site.id, float("-inf")) >= FLUSH_EVERY_S:
            self.baselines.save(baseline, site.id)
            self._flushed_at[site.id] = now
        if done:
            self.sites.set_baseline_state(site.id, "active", started)

    def _correlate(self, site_id: str, events: list[LogEvent], now: float) -> list[Alert]:
        """Correlation alerts over the stored window plus this batch. When the attack already has an open
        alert, only this batch's requests are reported, so the merge doesn't count window lines again."""
        fresh = [ev for ev in events if correlation_kind(ev)]
        window = self._window(site_id, fresh, now)
        if not fresh:
            return []
        out = []
        for ip in dict.fromkeys(ev.ip for ev in fresh):
            for rule_id, kinds in _RULE_KINDS.items():
                mine = [ev for ev in fresh if ev.ip == ip and correlation_kind(ev) in kinds]
                if not mine:
                    continue  # nothing new from this attacker for this rule in this batch
                alert = self._detect_near(rule_id, ip, kinds, window + fresh, mine)
                if alert is None:
                    continue
                times = [ev.time for ev in mine if ev.time]
                first = int(min(times).timestamp()) if times else int(now)
                if self._has_open_alert(site_id, rule_id, ip, first):
                    # the attack already has an alert: report only this batch's requests, so the merge
                    # doesn't count the window again
                    alert = alert.model_copy(update={
                        "id": hashlib.sha1((f"{rule_id}|{ip}|" + "\n".join(ev.raw for ev in mine)).encode()).hexdigest()[:12],
                        "count": len(mine),
                        "evidence": [ev.raw for ev in mine][-self.max_evidence:],
                        "statuses": sorted({ev.status for ev in mine}),
                        "first_seen": min(times).isoformat() if times else None,
                        "last_seen": max(times).isoformat() if times else None,
                    })
                out.append(alert)
        return out

    def _detect_near(self, rule_id: str, ip: str, kinds: tuple, events: list[LogEvent],
                     mine: list[LogEvent]) -> Alert | None:
        """The rule's alert over this attacker's requests near (in log time) this batch's ones, or None.
        Requests from long before or after - a replayed old log, a lone retry hours later - don't count."""
        times = [ev.time for ev in mine if ev.time]
        lo, hi = (min(times) - NEAR, max(times) + NEAR) if times else (None, None)
        near = [ev for ev in events if ev.ip == ip and correlation_kind(ev) in kinds
                and (lo is None or ev.time is None or lo <= ev.time <= hi)]
        near = [dataclasses.replace(ev, line_no=i) for i, ev in enumerate(near)]  # evidence order
        return next((a for a in detect(near, max_evidence=self.max_evidence) if a.rule_id == rule_id), None)

    def _has_open_alert(self, site_id: str, rule_id: str, ip: str, first_epoch: int) -> bool:
        """Whether `upsert_merged` would merge a detection starting at `first_epoch` into an existing alert."""
        row = self.db.fetchone(
            "SELECT first_seen_epoch, last_seen_epoch FROM alerts WHERE site_id = ? AND rule_id = ? AND merge_ip = ? "
            "ORDER BY last_seen_epoch DESC LIMIT 1", (site_id, rule_id, ip))
        return (row is not None and row[0] is not None and row[1] is not None
                and row[0] - MERGE_WINDOW_S <= first_epoch <= row[1] + MERGE_WINDOW_S)

    def _window(self, site_id: str, fresh: list[LogEvent], now: float) -> list[LogEvent]:
        """Prune and read the site's window (before this batch), then append this batch's lines."""
        with self.db.transaction() as tx:
            tx.execute("DELETE FROM correlation_window WHERE site_id = ? AND received_at < ?",
                       (site_id, int(now) - WINDOW_SECONDS))
            rows = tx.fetchall("SELECT raw FROM correlation_window WHERE site_id = ? ORDER BY id", (site_id,))
            stamp = f"{int(now * 1000):015d}"
            for i, ev in enumerate(fresh):
                tx.execute("INSERT INTO correlation_window (id, site_id, received_at, raw) VALUES (?, ?, ?, ?)",
                           (f"{stamp}{i:05d}{uuid.uuid4().hex[:8]}", site_id, int(now), ev.raw))
            if fresh:
                tx.execute(
                    "DELETE FROM correlation_window WHERE site_id = ? AND id NOT IN "
                    "(SELECT id FROM (SELECT id FROM correlation_window WHERE site_id = ? ORDER BY id DESC LIMIT ?) AS keep)",
                    (site_id, site_id, WINDOW_MAX_ROWS))
        return list(parse_lines([r[0] for r in rows]))
