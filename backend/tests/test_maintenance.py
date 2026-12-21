"""Retention (each rule deletes exactly what it should), the storage guard, and the silent-agent alert."""
from __future__ import annotations

import json
import os
import time
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from conftest import reset_postgres
from threatlens.auth import Accounts, Sites
from threatlens.db import Database, migrate
from threatlens.maintenance import Maintenance
from threatlens.models import SILENT_RULE, Alert
from threatlens.store import AlertStore, scoped_alert_id

DAY = 86400
NOW = 1_800_000_000.0  # a fixed "now" (January 2027)


@pytest.fixture(params=["sqlite", "postgres"])
def db(request, tmp_path):
    if request.param == "sqlite":
        database = Database(f"sqlite:///{tmp_path / 'm.db'}")
    else:
        url = os.getenv("TEST_DATABASE_URL")
        if not url:
            pytest.skip("TEST_DATABASE_URL not set")
        database = Database(url)
        reset_postgres(database)
    migrate(database)
    yield database
    database.close()


def settings(**kw):
    base = dict(retain_alerts_days=90, retain_dismissed_days=30, db_quota_mb=512)
    base.update(kw)
    return SimpleNamespace(**base)


@pytest.fixture
def world(db):
    owner = Accounts(db).create_user("alice", "alice-password-1", "owner")
    sites = Sites(db)
    site = sites.create(owner.id, "Shop")[0]
    clock = [NOW - DAY]  # running for a day already: past the start-up grace for silent agents
    store = AlertStore(db, clock=lambda: clock[0])
    m = Maintenance(db, store, sites, settings(), clock=lambda: clock[0])
    clock[0] = NOW
    return SimpleNamespace(db=db, owner=owner, sites=sites, site=site, store=store, clock=clock, m=m)


def make_alert(i: str, **kw) -> Alert:
    base = dict(id=i, rule_id="WEB-SQLI", title="SQL injection", owasp="A05:2025 Injection", attack=[],
                severity="high", src_ip="203.0.113.5", first_seen="10/Dec/2026:10:00:00 +0000",
                last_seen="10/Dec/2026:10:00:00 +0000", count=1, evidence=["x"], statuses=[200])
    base.update(kw)
    return Alert(**base)


def stored(w, i: str, age_days: float, status: str = "new") -> str:
    """Store an alert last changed `age_days` ago; returns its id."""
    w.store.upsert_many([make_alert(i)], w.site.id)
    aid = scoped_alert_id(w.site.id, i)
    w.db.execute("UPDATE alerts SET updated_at = ?, status = ? WHERE id = ?", (int(NOW - age_days * DAY), status, aid))
    return aid


def ids(w) -> set[str]:
    return {r[0] for r in w.db.fetchall("SELECT id FROM alerts")}


def test_retention_rules(world):
    w = world
    old, recent = stored(w, "a1", 91), stored(w, "a2", 89)
    fp_old, fp_recent = stored(w, "a3", 31, "false_positive"), stored(w, "a4", 29, "false_positive")
    w.db.execute("INSERT INTO correlation_window (id, site_id, received_at, raw) VALUES ('c1', ?, ?, 'old')",
                 (w.site.id, int(NOW) - 16 * 60))
    w.db.execute("INSERT INTO correlation_window (id, site_id, received_at, raw) VALUES ('c2', ?, ?, 'new')",
                 (w.site.id, int(NOW) - 60))
    w.db.execute("INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES ('t1', ?, ?, 'x')",
                 (w.owner.id, int(NOW) - 10))
    w.db.execute("INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES ('t2', ?, ?, 'x')",
                 (w.owner.id, int(NOW) + 3600))
    report = w.m.cleanup()
    assert ids(w) == {recent, fp_recent}
    assert {r[0] for r in w.db.fetchall("SELECT id FROM correlation_window")} == {"c2"}
    assert {r[0] for r in w.db.fetchall("SELECT token_hash FROM sessions")} == {"t2"}
    assert report["deleted"]["alerts"] == 1 and report["deleted"]["dismissed"] == 1
    assert report["deleted"]["correlation"] == 1 and report["deleted"]["sessions"] == 1
    assert report["storage_warning"] is False and report["db_bytes"] > 0
    assert w.m.last_cleanup == report and old not in ids(w) and fp_old not in ids(w)


def test_retention_uses_stored_time_not_log_time(world):
    w = world
    old_log = make_alert("ancient", first_seen="01/Jan/2019:00:00:00 +0000", last_seen="01/Jan/2019:00:00:00 +0000")
    w.store.upsert_merged([old_log], w.site.id, now=NOW)
    w.clock[0] = NOW + 60
    w.m.cleanup()
    assert len(ids(w)) == 1  # stored a minute ago: kept, even though its log lines are from 2019


def test_backfill_of_old_rows(world):
    w = world
    w.db.execute("INSERT INTO alerts (id, site_id, data) VALUES ('legacy', ?, ?)",
                 (w.site.id, make_alert("legacy", status="false_positive").model_dump_json()))
    w.m.cleanup()
    row = w.db.fetchone("SELECT status, updated_at FROM alerts WHERE id = 'legacy'")
    assert row == ("false_positive", int(NOW))  # not deleted at once: its age starts now
    w.clock[0] = NOW + 31 * DAY
    w.m.cleanup()
    assert "legacy" not in ids(w)  # and not kept forever either


def test_store_keeps_columns_current(world):
    w = world
    w.store.upsert_merged([make_alert("m1")], w.site.id, now=NOW)
    (aid,) = ids(w)
    alert = w.store.get(aid, [w.site.id])
    w.store.save(alert.model_copy(update={"status": "false_positive"}))
    assert w.db.fetchone("SELECT status FROM alerts WHERE id = ?", (aid,)) == ("false_positive",)
    assert w.db.fetchone("SELECT updated_at FROM alerts WHERE id = ?", (aid,))[0] is not None


def test_storage_guard_shortens_dismissed(db):
    owner = Accounts(db).create_user("alice", "alice-password-1", "owner")
    sites = Sites(db)
    site = sites.create(owner.id, "Shop")[0]
    store = AlertStore(db)
    w = SimpleNamespace(db=db, owner=owner, sites=sites, site=site, store=store)
    fp8, fp5, other = stored(w, "b1", 8, "false_positive"), stored(w, "b2", 5, "false_positive"), stored(w, "b3", 40)
    m = Maintenance(db, store, sites, settings(db_quota_mb=0.001), clock=lambda: NOW)  # ~1 KB quota: always over
    report = m.cleanup()
    assert report["storage_warning"] is True
    assert ids(w) == {fp5, other}  # dismissed kept 7 days instead of 30; other alerts untouched


def test_cleanup_removes_orphan_notifications(world):
    w = world
    aid = stored(w, "n1", 91)
    keep = stored(w, "n2", 1)
    for i, alert_id in enumerate((aid, keep, "gone-already")):
        w.db.execute("INSERT INTO notifications (id, alert_id, site_id, kind, severity, status, created_at) "
                     "VALUES (?, ?, ?, 'discord', 'high', 'sent', ?)",
                     (f"n{i}", alert_id, w.site.id, datetime.fromtimestamp(NOW, timezone.utc).isoformat()))
    report = w.m.cleanup()
    assert [r[0] for r in w.db.fetchall("SELECT alert_id FROM notifications")] == [keep]
    assert report["deleted"]["notifications"] == 2
    w.store.clear(w.site.id)
    assert w.db.fetchall("SELECT id FROM notifications") == []  # clearing a site takes its notifications too


def seen(w, site_id: str, seconds_ago: float) -> None:
    stamp = datetime.fromtimestamp(w.clock[0] - seconds_ago, timezone.utc).isoformat(timespec="seconds")
    w.db.execute("UPDATE sites SET last_seen_at = ? WHERE id = ?", (stamp, site_id))


def silent_alerts(w, site_id: str) -> list[Alert]:
    return [a for a in w.store.list([site_id]) if a.rule_id == SILENT_RULE]


def test_silent_agent_fires_once_and_clears(world):
    w = world
    events = []
    w.store.on_change = lambda kind, alert, live: events.append((kind, alert.rule_id, live))
    seen(w, w.site.id, 5 * 60)
    assert w.m.check_silent() == 0  # 5 minutes is not silent
    seen(w, w.site.id, 11 * 60)
    assert w.m.check_silent() == 1
    assert w.m.check_silent() == 0  # once per silence, not once per check
    (alert,) = silent_alerts(w, w.site.id)
    assert alert.severity == "high" and alert.status == "new" and events == [("alert.created", SILENT_RULE, True)]
    seen(w, w.site.id, 0)
    w.m.agent_back(w.site.id)
    (alert,) = silent_alerts(w, w.site.id)
    assert alert.status == "resolved" and any("sending again" in d for d in alert.details)
    w.clock[0] += 3600
    assert w.m.check_silent() == 1  # a second silence later is a new alert
    assert len(silent_alerts(w, w.site.id)) == 2

    never = w.sites.create(w.owner.id, "Never sent")[0]
    old = w.sites.create(w.owner.id, "Gone for days")[0]
    seen(w, old.id, 2 * DAY)
    revoked = w.sites.create(w.owner.id, "Revoked")[0]
    seen(w, revoked.id, 20 * 60)
    w.sites.revoke_key(revoked.id)
    demo = w.sites.create(w.owner.id, "Demo", is_demo=True)[0]
    seen(w, demo.id, 20 * 60)
    assert w.m.check_silent() == 0
    for s in (never, old, revoked, demo):
        assert silent_alerts(w, s.id) == []


def test_silent_alert_notifies(world):
    from threatlens.notify import messages
    from threatlens.notify.notifier import Notifier
    w = world
    offered = []
    n = Notifier(w.db, w.sites, None, Accounts(w.db), SimpleNamespace(notify_min_severity="high"))
    w.store.on_change = lambda kind, alert, live: offered.append(n.should_notify(alert, live))
    seen(w, w.site.id, 11 * 60)
    w.m.check_silent()
    assert offered == [True]
    (alert,) = silent_alerts(w, w.site.id)
    text = messages.discord(alert, "Shop", None)["content"]
    assert "not an IP address" not in text and "last contact" in text


def test_agent_ingest_resolves_silent_alert(tmp_path, monkeypatch):
    import importlib
    for k, v in {"THREATLENS_DATA": str(tmp_path), "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "admin-password-123",
                 "RATE_LIMIT_PER_MIN": "10000"}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    import threatlens.api as api
    import threatlens.config as config
    importlib.reload(config)
    importlib.reload(api)
    from fastapi.testclient import TestClient
    with TestClient(api.app) as client:
        owner = api.state["accounts"].create_user("alice", "alice-password-1", "owner")
        site, key = api.state["sites"].create(owner.id, "Shop")
        stamp = datetime.fromtimestamp(time.time() - 11 * 60, timezone.utc).isoformat(timespec="seconds")
        api.state["db"].execute("UPDATE sites SET last_seen_at = ? WHERE id = ?", (stamp, site.id))
        api.state["maintenance"].started_at -= 3600  # as if running for an hour
        assert api.state["maintenance"].check_silent() == 1
        r = client.post("/api/v1/ingest", json={"lines": [], "agent": "test/1"},
                        headers={"Authorization": f"Bearer {key}"})
        assert r.status_code == 200
        (alert,) = [a for a in api.state["store"].list([site.id]) if a.rule_id == SILENT_RULE]
        assert alert.status == "resolved"


# ---- status API and logs ------------------------------------------------------------------------------

@pytest.fixture
def app(tmp_path, monkeypatch):
    import importlib
    for k, v in {"THREATLENS_DATA": str(tmp_path), "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "admin-password-123",
                 "RATE_LIMIT_PER_MIN": "10000", "DEMO_USERNAME": "demo", "DEMO_PASSWORD": "demo"}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    import threatlens.api as api
    import threatlens.config as config
    importlib.reload(config)
    importlib.reload(api)
    from fastapi.testclient import TestClient
    with TestClient(api.app) as client:
        client.headers["X-Requested-With"] = "threatlens"
        yield api, client


def login(client, user, password):
    assert client.post("/api/auth/login", json={"username": user, "password": password}).status_code == 200


def test_status_admin_only(app):
    api, client = app
    api.state["accounts"].create_user("alice", "alice-password-1", "owner")
    assert client.get("/api/status").status_code == 401
    login(client, "alice", "alice-password-1")
    assert client.get("/api/status").status_code == 403
    client.post("/api/auth/logout")
    login(client, "demo", "demo")
    assert client.get("/api/status").status_code == 403


def test_status_contents(app):
    api, client = app
    owner = api.state["accounts"].create_user("alice", "alice-password-1", "owner")
    site, key = api.state["sites"].create(owner.id, "Alice shop")
    quiet, _ = api.state["sites"].create(owner.id, "Quiet shop")
    stamp = datetime.fromtimestamp(time.time() - 11 * 60, timezone.utc).isoformat(timespec="seconds")
    api.state["db"].execute("UPDATE sites SET last_seen_at = ? WHERE id = ?", (stamp, quiet.id))
    line = '203.0.113.5 - - [21/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "x"'
    r = client.post("/api/v1/ingest", json={"lines": [line] * 30, "dropped": 2, "agent": "threatlens-agent/1.1.0"},
                    headers={"Authorization": f"Bearer {key}"})
    assert r.status_code == 200
    login(client, "admin", "admin-password-123")
    body = client.get("/api/status").json()
    by_name = {s["name"]: s for s in body["sites"]}
    shop = by_name["Alice shop"]
    assert shop["owner"] == "alice" and shop["lines_per_min"] == 30 and shop["dropped_lines"] == 2
    assert shop["agent_version"] == "threatlens-agent/1.1.0" and shop["baseline_state"] == "learning"
    assert shop["silent"] is False and shop["last_seen_at"]
    assert by_name["Quiet shop"]["silent"] is True
    assert set(body["notifications"]) == {"queue", "sent_24h", "failed_24h"}
    assert body["database"]["bytes"] > 0 and body["database"]["warning"] is False
    assert body["cleanup"]["ran_at"] and "deleted" in body["cleanup"]
    assert "key" not in json.dumps(body["sites"]).replace("has_key", "")  # no key material


def test_health_has_no_customer_data(app):
    api, client = app
    owner = api.state["accounts"].create_user("alice", "alice-password-1", "owner")
    api.state["sites"].create(owner.id, "Very private shop")
    text = client.get("/api/health").text
    assert "Very private shop" not in text and "alice" not in text and "admin" not in text


def test_json_logs():
    import io
    import logging as lg
    from threatlens.logs import JsonFormatter
    stream = io.StringIO()
    handler = lg.StreamHandler(stream)
    handler.setFormatter(JsonFormatter())
    logger = lg.getLogger("threatlens.test_json")
    logger.addHandler(handler)
    logger.setLevel(lg.INFO)
    logger.info("hello %s", "world")
    try:
        raise ValueError("boom")
    except ValueError:
        logger.exception("failed\nsecond line")
    lines = stream.getvalue().strip().split("\n")
    assert len(lines) == 2  # one JSON object per line, even with a newline in the message or a traceback
    first, second = json.loads(lines[0]), json.loads(lines[1])
    assert first["level"] == "INFO" and first["logger"] == "threatlens.test_json" and first["message"] == "hello world"
    assert "time" in first and "ValueError: boom" in second["exc"]


# ---- review fixes ---------------------------------------------------------------------------------

def test_no_silent_alerts_right_after_a_restart(db):
    owner = Accounts(db).create_user("alice", "alice-password-1", "owner")
    sites = Sites(db)
    site = sites.create(owner.id, "Shop")[0]
    clock = [NOW]
    stamp = datetime.fromtimestamp(NOW - 15 * 60, timezone.utc).isoformat(timespec="seconds")
    db.execute("UPDATE sites SET last_seen_at = ? WHERE id = ?", (stamp, site.id))
    m = Maintenance(db, AlertStore(db), sites, settings(), clock=lambda: clock[0])  # ThreatLens was down 15 min
    assert m.check_silent() == 0  # the agents haven't had time to reconnect: the silence was ours
    clock[0] += 11 * 60
    assert m.check_silent() == 1  # still nothing 11 minutes after we came back: now it's the agent


def test_demo_site_is_kept(world):
    w = world
    demo = w.sites.create(w.owner.id, "Demo", is_demo=True)[0]
    w.store.upsert_many([make_alert("d1")], demo.id)
    w.db.execute("UPDATE alerts SET updated_at = ? WHERE site_id = ?", (int(NOW - 200 * DAY), demo.id))
    w.m.cleanup()
    assert len(w.store.list([demo.id])) == 1  # seeded once; retention would empty the public demo for good


def test_status_flags_long_silence(app):
    api, client = app
    owner = api.state["accounts"].create_user("alice", "alice-password-1", "owner")
    site, _ = api.state["sites"].create(owner.id, "Gone shop")
    stamp = datetime.fromtimestamp(time.time() - 3 * DAY, timezone.utc).isoformat(timespec="seconds")
    api.state["db"].execute("UPDATE sites SET last_seen_at = ? WHERE id = ?", (stamp, site.id))
    login(client, "admin", "admin-password-123")
    (row,) = [s for s in client.get("/api/status").json()["sites"] if s["name"] == "Gone shop"]
    assert row["silent"] is True
