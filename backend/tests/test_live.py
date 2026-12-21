"""Live ingest: alerts that merge across batches, the agent API, correlation across batches, baseline learning."""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

import pytest

from threatlens.auth import Accounts, Sites
from threatlens.db import Database, migrate
from threatlens.detect.owasp_rules import detect
from threatlens.ingest.parser import parse_lines
from threatlens.live import merge_alert
from threatlens.models import Alert
from threatlens.store import AlertStore

TABLES = ("correlation_window", "sessions", "sites", "users", "alerts", "baselines", "schema_version")
T0 = datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc)


@pytest.fixture(params=["sqlite", "postgres"])
def db(request, tmp_path):
    if request.param == "sqlite":
        database = Database(f"sqlite:///{tmp_path / 'live.db'}")
    else:
        url = os.getenv("TEST_DATABASE_URL")
        if not url:
            pytest.skip("TEST_DATABASE_URL not set")
        database = Database(url)
        for table in TABLES:
            database.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
    migrate(database)
    yield database
    database.close()


@pytest.fixture
def site(db):
    owner = Accounts(db).create_user("alice", "alice-password-1", "owner")
    return Sites(db).create(owner.id, "Alice shop")[0]


def log(ip: str, path: str, status: int = 200, at: datetime = T0, method: str = "GET") -> str:
    stamp = at.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{stamp}] "{method} {path} HTTP/1.1" {status} 100 "-" "Mozilla/5.0"'


def alerts_for(lines: list[str]) -> list[Alert]:
    return detect(list(parse_lines(lines)))


SQLI = "/products?id=1%27%20UNION%20SELECT%20password%20FROM%20users--"


def make(rule="WEB-SQLI", severity="high", title="SQL injection attempt", status="new", count=1,
         evidence=("a",), statuses=(200,), first=T0, last=T0, details=(), alert_id="d1") -> Alert:
    return Alert(id=alert_id, rule_id=rule, title=title, owasp="A05:2025 Injection", attack=["T1190"],
                 severity=severity, src_ip="203.0.113.5", first_seen=first.isoformat(), last_seen=last.isoformat(),
                 count=count, evidence=list(evidence), statuses=list(statuses), details=list(details), status=status)


def test_merge_rules():
    old = make(count=3, evidence=[f"old{i}" for i in range(7)], statuses=[200], details=["x"], status="confirmed")
    new = make(count=2, evidence=["new1", "new2"], statuses=[500], severity="critical",
               title="SQL injection attempt (successful response)", last=T0 + timedelta(minutes=5), details=["y"],
               alert_id="d2")
    merged = merge_alert(old, new)
    assert merged.count == 5 and merged.evidence[-2:] == ["new1", "new2"] and len(merged.evidence) == 8
    assert merged.severity == "critical" and merged.title.endswith("(successful response)")
    assert merged.statuses == [200, 500] and merged.details == ["x", "y"]
    assert merged.status == "confirmed" and merged.last_seen == new.last_seen and merged.first_seen == old.first_seen
    assert merged.id == old.id
    lower = merge_alert(make(severity="critical", title="T crit"), make(severity="high", title="T high", alert_id="d3"))
    assert lower.severity == "critical" and lower.title == "T crit"  # never goes down
    reopened = merge_alert(make(status="false_positive"), make(alert_id="d4"))
    assert reopened.status == "new"
    assert "Reopened: fired again after being marked a false positive" in reopened.details


def test_same_attack_two_batches_one_alert(db, site):
    store = AlertStore(db)
    first = alerts_for([log("203.0.113.5", SQLI)])
    second = alerts_for([log("203.0.113.5", SQLI + "x", at=T0 + timedelta(minutes=10))])
    assert store.upsert_merged(first, site.id, now=T0.timestamp()) == (1, 0)
    assert store.upsert_merged(second, site.id, now=T0.timestamp()) == (0, 1)
    [alert] = store.list([site.id])
    assert alert.count == 2 and alert.rule_id == "WEB-SQLI"


def test_gap_over_30_minutes_starts_new_alert(db, site):
    store = AlertStore(db)
    store.upsert_merged(alerts_for([log("203.0.113.5", SQLI)]), site.id, now=T0.timestamp())
    later = alerts_for([log("203.0.113.5", SQLI + "x", at=T0 + timedelta(minutes=31))])
    assert store.upsert_merged(later, site.id, now=T0.timestamp()) == (1, 0)
    assert len(store.list([site.id])) == 2


def test_old_lines_do_not_merge_into_current_alert(db, site):
    store = AlertStore(db)
    store.upsert_merged(alerts_for([log("203.0.113.5", SQLI)]), site.id, now=T0.timestamp())
    replay = alerts_for([log("203.0.113.5", SQLI + "y", at=T0 - timedelta(days=3))])
    assert store.upsert_merged(replay, site.id, now=T0.timestamp()) == (1, 0)


def test_identical_upload_twice_does_not_double(db, site):
    store = AlertStore(db)
    batch = alerts_for([log("203.0.113.5", SQLI), log("198.51.100.23", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E")])
    assert store.upsert_merged(batch, site.id, now=T0.timestamp()) == (2, 0)
    assert store.upsert_merged(alerts_for([log("203.0.113.5", SQLI),
                                           log("198.51.100.23", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E")]),
                               site.id, now=T0.timestamp()) == (0, 0)
    assert sorted(a.count for a in store.list([site.id])) == [1, 1]


def test_campaign_merges_across_ips(db, site):
    store = AlertStore(db)
    one = alerts_for([log(f"198.51.100.{i}", "/wp-login.php", 404) for i in range(3)])
    two = alerts_for([log(f"203.0.113.{i}", "/wp-login.php", 404, at=T0 + timedelta(minutes=5)) for i in range(4)])
    store.upsert_merged(one, site.id, now=T0.timestamp())
    assert store.upsert_merged(two, site.id, now=T0.timestamp()) == (0, 1)
    [alert] = store.list([site.id])
    assert alert.rule_id == "WEB-CMS-PROBE" and alert.count == 7


def test_upload_api_does_not_double_on_reupload(tmp_path, monkeypatch, sign_in):
    import importlib

    from fastapi.testclient import TestClient

    monkeypatch.setenv("THREATLENS_DATA", str(tmp_path))
    monkeypatch.delenv("DATABASE_URL", raising=False)
    import threatlens.api as api
    import threatlens.config as config
    importlib.reload(config)
    importlib.reload(api)
    with TestClient(api.app) as client:
        sign_in(client)
        first = client.post("/api/ingest/sample").json()
        counts = sorted(a["count"] for a in client.get("/api/alerts").json())
        again = client.post("/api/ingest/sample").json()
        assert first["new_alerts"] > 0 and again["new_alerts"] == 0 and again["updated_alerts"] == 0
        assert sorted(a["count"] for a in client.get("/api/alerts").json()) == counts


# ---- task 2: the pipeline, the correlation window and the agent API ------------------------------

from threatlens.live import Pipeline  # noqa: E402
from threatlens.store import BaselineStore  # noqa: E402


@pytest.fixture
def pipeline(db):
    return Pipeline(db, AlertStore(db), Sites(db), BaselineStore(db))


LOGIN_FAIL = dict(path="/login", status=401, method="POST")


def test_brute_force_split_across_batches(pipeline, site):
    now = T0.timestamp()
    first = [log("203.0.113.9", at=T0 + timedelta(seconds=i), **LOGIN_FAIL) for i in range(3)]
    second = [log("203.0.113.9", at=T0 + timedelta(seconds=10 + i), **LOGIN_FAIL) for i in range(3)]
    third = [log("203.0.113.9", at=T0 + timedelta(seconds=20 + i), **LOGIN_FAIL) for i in range(2)]
    assert pipeline.process(site, first, "agent", now=now)["alerts_created"] == 0
    assert pipeline.process(site, second, "agent", now=now + 10)["alerts_created"] == 1
    result = pipeline.process(site, third, "agent", now=now + 20)
    assert (result["alerts_created"], result["alerts_updated"]) == (0, 1)
    [alert] = pipeline.store.list([site.id])
    assert alert.rule_id == "WEB-BRUTEFORCE" and alert.count == 8  # window lines are not counted twice
    nothing_new = pipeline.process(site, [log("198.51.100.1", "/")], "agent", now=now + 30)
    assert nothing_new["alerts_updated"] == 0 and pipeline.store.list([site.id])[0].count == 8


def test_brute_force_then_success_escalates(pipeline, site):
    now = T0.timestamp()
    fails = [log("203.0.113.9", at=T0 + timedelta(seconds=i), **LOGIN_FAIL) for i in range(5)]
    pipeline.process(site, fails, "agent", now=now)
    ok = [log("203.0.113.9", "/login", 302, at=T0 + timedelta(seconds=30), method="POST")]
    pipeline.process(site, ok, "agent", now=now + 30)
    [alert] = pipeline.store.list([site.id])
    assert alert.severity == "critical" and alert.count == 6


def test_window_pruned_after_15_minutes(pipeline, site, db):
    now = T0.timestamp()
    pipeline.process(site, [log("203.0.113.9", at=T0, **LOGIN_FAIL)] * 3, "agent", now=now)
    later = [log("203.0.113.9", at=T0 + timedelta(minutes=16, seconds=i), **LOGIN_FAIL) for i in range(3)]
    assert pipeline.process(site, later, "agent", now=now + 16 * 60)["alerts_created"] == 0
    assert db.fetchone("SELECT COUNT(*) FROM correlation_window WHERE site_id = ?", (site.id,))[0] == 3


def test_window_capped_per_site(pipeline, site, db, monkeypatch):
    import threatlens.live as live
    monkeypatch.setattr(live, "WINDOW_MAX_ROWS", 10)
    pipeline.process(site, [log("203.0.113.9", f"/x{i}", 500) for i in range(25)], "agent", now=T0.timestamp())
    assert db.fetchone("SELECT COUNT(*) FROM correlation_window WHERE site_id = ?", (site.id,))[0] == 10


def test_upload_does_not_use_the_window(pipeline, site, db):
    pipeline.process(site, [log("203.0.113.9", at=T0, **LOGIN_FAIL)] * 3, "upload", now=T0.timestamp())
    assert db.fetchone("SELECT COUNT(*) FROM correlation_window")[0] == 0


def test_parallel_batches_merge_into_one_alert(pipeline, site):
    import threading
    batch = [log("203.0.113.5", SQLI)]
    other = [log("203.0.113.5", SQLI + "z", at=T0 + timedelta(seconds=1))]
    barrier = threading.Barrier(2)

    def send(lines):
        barrier.wait()
        pipeline.process(site, lines, "agent", now=T0.timestamp())
    threads = [threading.Thread(target=send, args=(b,)) for b in (batch, other)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    [alert] = pipeline.store.list([site.id])
    assert alert.count == 2


# API

@pytest.fixture
def api(tmp_path, monkeypatch):
    import importlib
    env = {"THREATLENS_DATA": str(tmp_path), "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "admin-password-123",
           "RATE_LIMIT_PER_MIN": "10000", "INGEST_BATCHES_PER_MIN": "10000"}
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    for k in ("DATABASE_URL", "TRUST_PROXY", "DEMO_USERNAME", "DEMO_PASSWORD"):
        monkeypatch.delenv(k, raising=False)
    import threatlens.api as api_module
    import threatlens.config as config
    importlib.reload(config)
    importlib.reload(api_module)
    return api_module


@pytest.fixture
def agent(api):
    """A TestClient plus two sites of one owner and their keys."""
    from fastapi.testclient import TestClient
    with TestClient(api.app) as c:
        owner = api.state["accounts"].create_user("alice", "alice-password-1", "owner")
        a, key_a = api.state["sites"].create(owner.id, "Shop A")
        b, key_b = api.state["sites"].create(owner.id, "Shop B")
        yield c, (a, key_a), (b, key_b)


def bearer(key):
    return {"Authorization": f"Bearer {key}"}


def test_ingest_requires_a_valid_key(agent, api):
    client, (site, key), _ = agent
    body = {"lines": [log("203.0.113.5", SQLI)]}
    ok = client.post("/api/v1/ingest", json=body, headers=bearer(key))
    assert ok.status_code == 200 and ok.json()["alerts_created"] == 1
    api.state["sites"].revoke_key(site.id)
    answers = [client.post("/api/v1/ingest", json=body, headers=h)
               for h in ({}, bearer("tl_wrong"), {"Authorization": "Basic abc"}, bearer(key))]
    assert {r.status_code for r in answers} == {401} and len({r.text for r in answers}) == 1
    client.headers["X-Requested-With"] = "threatlens"
    client.post("/api/auth/login", json={"username": "admin", "password": "admin-password-123"})
    assert client.post("/api/v1/ingest", json=body).status_code == 401  # a session is not a site key


def test_key_only_writes_its_own_site(agent, api):
    client, (a, key_a), (b, _) = agent
    client.post("/api/v1/ingest", json={"lines": [log("203.0.113.5", SQLI)]}, headers=bearer(key_a))
    client.post("/api/v1/ingest", json={"lines": [log("203.0.113.5", SQLI + "q")], "site_id": b.id},
                headers=bearer(key_a))
    store = api.state["store"]
    assert len(store.list([b.id])) == 0 and store.list([a.id])[0].count == 2


def test_ingest_gzip_and_limits(agent, api, monkeypatch):
    import gzip
    import json
    client, (_, key), _ = agent
    raw = json.dumps({"lines": [log("203.0.113.5", SQLI)]}).encode()
    r = client.post("/api/v1/ingest", content=gzip.compress(raw),
                    headers={**bearer(key), "Content-Encoding": "gzip", "Content-Type": "application/json"})
    assert r.status_code == 200 and r.json()["accepted"] == 1
    too_many = client.post("/api/v1/ingest", json={"lines": ["x"] * 5001}, headers=bearer(key))
    assert too_many.status_code == 413
    big = client.post("/api/v1/ingest", content=b"{" + b" " * (1024 * 1024 + 1) + b"}",
                      headers={**bearer(key), "Content-Type": "application/json"})
    assert big.status_code == 413
    long_line = client.post("/api/v1/ingest", json={"lines": ["a" * 5000]}, headers=bearer(key))
    assert long_line.status_code == 200


def test_gzip_bomb_rejected(agent):
    import gzip
    import time as _time
    client, (_, key), _ = agent
    bomb = gzip.compress(b'{"lines": ["' + b"a" * (100 * 1024 * 1024) + b'"]}', compresslevel=9)
    assert len(bomb) < 1024 * 1024
    started = _time.monotonic()
    r = client.post("/api/v1/ingest", content=bomb,
                    headers={**bearer(key), "Content-Encoding": "gzip", "Content-Type": "application/json"})
    assert r.status_code == 413 and _time.monotonic() - started < 5


def test_bad_json_422(agent):
    client, (_, key), _ = agent
    for body in (b"not json", b'{"lines": "abc"}', b'{"lines": [1, 2]}', b'{"lines": [], "dropped": -1}', b"[]"):
        r = client.post("/api/v1/ingest", content=body, headers={**bearer(key), "Content-Type": "application/json"})
        assert r.status_code == 422, body


def test_ingest_updates_site_stats(agent, api):
    client, (site, key), _ = agent
    r = client.post("/api/v1/ingest", json={"lines": ["a", "b"], "dropped": 7, "agent": "threatlens-agent/1.0"},
                    headers=bearer(key))
    assert r.status_code == 200
    s = api.state["sites"].get(site.id)
    assert s.last_seen_at and s.lines_received == 2 and s.dropped_lines == 7 and s.agent_version == "threatlens-agent/1.0"


def test_ingest_rate_limited_per_site(agent, api, monkeypatch):
    client, (_, key_a), (_, key_b) = agent
    object.__setattr__(api.settings, "ingest_batches_per_min", 3)
    codes = [client.post("/api/v1/ingest", json={"lines": ["a"]}, headers=bearer(key_a)).status_code for _ in range(4)]
    assert codes == [200, 200, 200, 429]
    assert client.post("/api/v1/ingest", json={"lines": ["a"]}, headers=bearer(key_b)).status_code == 200


# ---- task 3: each site learns its own baseline ---------------------------------------------------

DAY = 86400


def normal(i: int, at: datetime = T0) -> str:
    return log(f"192.0.2.{i % 50}", f"/products?id={i % 40 + 1}&sort=price", at=at)


ODD = "/products?id=../../x%00&sort=price"  # no signature for this exact shape, but far outside the baseline


def learner(db, days=1, requests=30):
    return Pipeline(db, AlertStore(db), Sites(db), BaselineStore(db), learn_days=days, learn_min_requests=requests)


def test_new_site_learns_then_scores(db, site):
    p = learner(db)
    now = T0.timestamp()
    p.process(site, [normal(i) for i in range(40)], "agent", now=now)
    assert Sites(db).get(site.id).baseline_state == "learning"
    assert Sites(db).get(site.id).learning_started_at == int(now)
    p.process(site, [log("203.0.113.7", "/products?id=zz&sort=<b>")], "agent", now=now + 60)
    assert not [a for a in p.store.list([site.id]) if a.rule_id == "ML-BASELINE"]  # learning: no scoring
    p.process(site, [normal(i) for i in range(5)], "agent", now=now + DAY + 1)
    assert Sites(db).get(site.id).baseline_state == "active"
    assert BaselineStore(db).get(site.id).requests >= 45  # flushed on the switch
    p.process(site, [log("203.0.113.7", "/products?id=abcdefghijklmnop&sort=price")], "agent", now=now + DAY + 60)
    assert [a for a in p.store.list([site.id]) if a.rule_id == "ML-BASELINE"]


def test_learning_needs_both_time_and_volume(db, site):
    p = learner(db, days=1, requests=100)
    now = T0.timestamp()
    p.process(site, [normal(i) for i in range(150)], "agent", now=now)
    assert Sites(db).get(site.id).baseline_state == "learning"  # enough requests, not enough time
    other = Sites(db).create(Sites(db).get(site.id).owner_id, "Quiet shop")[0]
    p.process(other, [normal(i) for i in range(10)], "agent", now=now)
    p.process(other, [normal(i) for i in range(10)], "agent", now=now + 3 * DAY)
    assert Sites(db).get(other.id).baseline_state == "learning"  # enough time, not enough requests


def test_attacks_during_learning_are_not_learned(db, site):
    p = learner(db, requests=5)
    now = T0.timestamp()
    attacks = [log("203.0.113.5", SQLI), log("203.0.113.5", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E"),
               log("203.0.113.5", "/admin", 500)]
    p.process(site, [normal(i) for i in range(20)] + attacks, "agent", now=now)
    p.process(site, [normal(1)], "agent", now=now + DAY + 1)
    learned = BaselineStore(db).get(site.id)
    assert learned.requests == 21 and "/search" not in learned.paths and "/admin" not in learned.paths
    assert [a for a in p.store.list([site.id]) if a.rule_id == "WEB-SQLI"]  # signatures still alert while learning


def test_learning_flushes_at_most_once_a_minute(db, site):
    p = learner(db, days=30, requests=10**6)
    now = T0.timestamp()
    p.process(site, [normal(i) for i in range(10)], "agent", now=now)
    assert BaselineStore(db).get(site.id).requests == 10
    p.process(site, [normal(i) for i in range(10)], "agent", now=now + 30)
    assert BaselineStore(db).get(site.id).requests == 10  # not yet
    p.process(site, [normal(i) for i in range(10)], "agent", now=now + 61)
    assert BaselineStore(db).get(site.id).requests == 30


def test_relearn_resets(agent, api):
    client, (site, key), _ = agent
    api.state["pipeline"].learn_text(site.id, "\n".join(normal(i) for i in range(30)))
    api.state["sites"].set_baseline_state(site.id, "active", None)
    client.headers["X-Requested-With"] = "threatlens"
    client.post("/api/auth/login", json={"username": "alice", "password": "alice-password-1"})
    r = client.post(f"/api/sites/{site.id}/relearn")
    assert r.status_code == 200 and r.json()["baseline_state"] == "learning"
    s = api.state["sites"].get(site.id)
    assert s.baseline_state == "learning" and s.learning_started_at is None
    assert api.state["baselines"].get(site.id) is None
    assert client.get(f"/api/baseline?site_id={site.id}").json()["state"] == "learning"


def test_uploaded_baseline_is_active_at_once(agent, api):
    client, (site, _), _ = agent
    client.headers["X-Requested-With"] = "threatlens"
    client.post("/api/auth/login", json={"username": "alice", "password": "alice-password-1"})
    text = "\n".join(normal(i) for i in range(30)).encode()
    r = client.post(f"/api/baseline?site_id={site.id}", files={"file": ("normal.log", text)})
    assert r.status_code == 200 and r.json()["state"] == "active"
    assert api.state["sites"].get(site.id).baseline_state == "active"


def test_sites_list_shows_learning_progress(agent, api):
    client, (site, key), _ = agent
    client.post("/api/v1/ingest", json={"lines": [normal(i) for i in range(12)]}, headers=bearer(key))
    client.headers["X-Requested-With"] = "threatlens"
    client.post("/api/auth/login", json={"username": "alice", "password": "alice-password-1"})
    [row] = [s for s in client.get("/api/sites").json() if s["id"] == site.id]
    assert row["baseline_state"] == "learning" and row["learned_requests"] == 12


# ---- review fixes ---------------------------------------------------------------------------------

def test_late_single_failed_login_does_not_open_bruteforce(pipeline, site):
    now = T0.timestamp()
    pipeline.process(site, [log("203.0.113.9", at=T0 + timedelta(seconds=i), **LOGIN_FAIL) for i in range(5)],
                     "agent", now=now)
    pipeline.process(site, [log("203.0.113.9", at=T0 + timedelta(minutes=40), **LOGIN_FAIL)], "agent", now=now + 60)
    assert [a.count for a in pipeline.store.list([site.id])] == [5]


def test_replayed_bruteforce_keeps_its_full_count(pipeline, site):
    now = T0.timestamp()
    pipeline.process(site, [log("203.0.113.9", at=T0 + timedelta(seconds=i), **LOGIN_FAIL) for i in range(5)],
                     "agent", now=now)
    old = T0 - timedelta(days=2)
    pipeline.process(site, [log("203.0.113.9", at=old + timedelta(seconds=i), **LOGIN_FAIL) for i in range(3)],
                     "agent", now=now + 10)
    pipeline.process(site, [log("203.0.113.9", at=old + timedelta(seconds=10 + i), **LOGIN_FAIL) for i in range(3)],
                     "agent", now=now + 20)
    assert sorted(a.count for a in pipeline.store.list([site.id])) == [5, 6]


def test_baseline_size_is_capped():
    from threatlens.detect import baseline as bl
    b = bl.Baseline()
    for i in range(bl.MAX_PATHS + 50):
        b.learn(f"/product/{i}?a=1")
    for i in range(bl.MAX_PARAMS_PER_PATH + 50):
        b.learn(f"/search?p{i}=1")
    assert len(b.paths) == bl.MAX_PATHS and b.requests == bl.MAX_PATHS + 50 + bl.MAX_PARAMS_PER_PATH + 50
    assert all(len(p) <= bl.MAX_PARAMS_PER_PATH for p in b.params.values())


def test_upload_waiting_for_a_site_does_not_freeze_the_server(agent, api):
    import threading
    client, (site, _), _ = agent
    client.headers["X-Requested-With"] = "threatlens"
    client.post("/api/auth/login", json={"username": "admin", "password": "admin-password-123"})
    lock = api.state["pipeline"]._lock(site.id)
    lock.acquire()
    try:
        upload = threading.Thread(target=lambda: client.post(
            f"/api/ingest?site_id={site.id}", files={"file": ("a.log", log("203.0.113.5", SQLI).encode())}), daemon=True)
        upload.start()
        upload.join(1.5)
        health = threading.Thread(target=lambda: client.get("/api/health"), daemon=True)
        health.start()
        health.join(3)
        assert not health.is_alive(), "the event loop is blocked"
    finally:
        lock.release()
    upload.join(5)


def test_reset_baseline_restarts_learning(agent, api):
    client, (site, _), _ = agent
    client.headers["X-Requested-With"] = "threatlens"
    client.post("/api/auth/login", json={"username": "alice", "password": "alice-password-1"})
    client.post(f"/api/baseline?site_id={site.id}", files={"file": ("n.log", "\n".join(normal(i) for i in range(30)).encode())})
    r = client.delete(f"/api/baseline?site_id={site.id}")
    assert r.status_code == 200 and r.json()["state"] == "learning"
