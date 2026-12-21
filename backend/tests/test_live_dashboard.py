"""Live dashboard: the event bus, the store hook, the SSE stream and the needs-review flag."""
from __future__ import annotations

import asyncio
import importlib
import threading

import pytest

from threatlens.events import EventBus, TooManyStreams, event_stream
from threatlens.models import Alert

LOG = '203.0.113.5 - - [20/Dec/2026:10:00:00 +0000] "GET /p?id=1%27%20UNION%20SELECT%20pass%20FROM%20users-- HTTP/1.1" 200 1 "-" "x"'


def run(coro):
    return asyncio.run(coro)


def test_publish_reaches_matching_subscribers():
    async def main():
        bus = EventBus()
        a, admin = bus.subscribe({"A"}, "u1"), bus.subscribe(None, "admin")
        bus.publish("A", "alert.created", {"id": "1"})
        bus.publish("B", "alert.created", {"id": "2"})
        assert await a.get(0.2) == ("alert.created", {"id": "1"})
        assert await a.get(0.05) is None  # B's event never reaches A
        assert [await admin.get(0.2), await admin.get(0.2)] == [("alert.created", {"id": "1"}), ("alert.created", {"id": "2"})]
    run(main())


def test_publish_from_thread():
    async def main():
        bus = EventBus()
        sub = bus.subscribe({"A"}, "u1")
        t = threading.Thread(target=bus.publish, args=("A", "site.seen", {"site_id": "A"}))
        t.start()
        t.join()
        assert await sub.get(1) == ("site.seen", {"site_id": "A"})
    run(main())


def test_slow_subscriber_is_dropped(monkeypatch):
    import threatlens.events as events
    monkeypatch.setattr(events, "QUEUE_MAX", 5)

    async def main():
        bus = EventBus()
        sub = bus.subscribe({"A"}, "u1")
        for i in range(10):
            bus.publish("A", "alert.updated", {"i": i})
        await asyncio.sleep(0.05)
        assert sub.closed and bus.count() == 0
    run(main())


def test_stream_limits(monkeypatch):
    import threatlens.events as events
    monkeypatch.setattr(events, "MAX_TOTAL", 7)

    async def main():
        bus = EventBus()
        subs = [bus.subscribe(None, "u1") for _ in range(5)]
        with pytest.raises(TooManyStreams):
            bus.subscribe(None, "u1")
        subs[0].unsubscribe()
        bus.subscribe(None, "u1")
        bus.subscribe(None, "u2")
        bus.subscribe(None, "u3")
        with pytest.raises(TooManyStreams):
            bus.subscribe(None, "u4")
    run(main())


def test_stream_isolation_and_format():
    async def main():
        bus = EventBus()
        sub = bus.subscribe({"A"}, "u1")
        disconnected = asyncio.Event()

        async def check():
            return True

        async def is_disconnected():
            return disconnected.is_set()

        out = []

        async def consume():
            async for chunk in event_stream(sub, check, is_disconnected, ping_s=0.05):
                out.append(chunk)
        task = asyncio.create_task(consume())
        await asyncio.sleep(0.02)
        bus.publish("B", "alert.created", {"id": "secret-of-B"})
        bus.publish("A", "alert.created", {"id": "mine"})
        await asyncio.sleep(0.15)
        disconnected.set()
        await asyncio.wait_for(task, 1)
        text = "".join(out)
        assert "secret-of-B" not in text
        assert 'event: alert.created\ndata: {"id": "mine"}\n\n' in text and ": ping" in text
        assert bus.count() == 0  # unsubscribed on disconnect
    run(main())


def test_stream_ends_when_session_ends():
    async def main():
        bus = EventBus()
        sub = bus.subscribe({"A"}, "u1")
        valid = [True]

        async def check():
            return valid[0]

        async def connected():
            return False
        chunks = []

        async def consume():
            async for chunk in event_stream(sub, check, connected, ping_s=0.05):
                chunks.append(chunk)
        task = asyncio.create_task(consume())
        await asyncio.sleep(0.12)
        valid[0] = False
        await asyncio.wait_for(task, 1)  # ends by itself
        assert bus.count() == 0
    run(main())


def test_needs_review_flag():
    base = dict(id="x", title="t", owasp="A05", attack=[], severity="medium", src_ip="1.2.3.4", first_seen=None,
                last_seen=None, count=1, evidence=[], statuses=[200])
    assert Alert(rule_id="ML-BASELINE", **base).needs_review
    assert Alert(rule_id="WEB-ERROR-BURST", status="triaged", **base).needs_review
    assert not Alert(rule_id="ML-BASELINE", status="confirmed", **base).needs_review
    assert not Alert(rule_id="ML-BASELINE", status="false_positive", **base).needs_review
    assert not Alert(rule_id="WEB-SQLI", **base).needs_review
    assert Alert(rule_id="ML-BASELINE", **base).model_dump(mode="json")["needs_review"] is True


def test_store_hook_fires_after_commit(tmp_path):
    from threatlens.db import Database, migrate
    from threatlens.detect.owasp_rules import detect
    from threatlens.ingest.parser import parse_lines
    from threatlens.store import AlertStore
    db = Database(f"sqlite:///{tmp_path / 'h.db'}")
    migrate(db)
    store, seen = AlertStore(db), []

    def hook(kind, alert):
        row = db.fetchone("SELECT COUNT(*) FROM alerts WHERE id = ?", (alert.id,))
        seen.append((kind, alert.rule_id, row[0]))  # committed: visible from another connection
    store.on_change = hook
    alerts = detect(list(parse_lines([LOG])))
    store.upsert_merged(alerts, "default", now=0)
    store.upsert_merged(alerts, "default", now=0)  # identical: no change, no event
    store.upsert_merged(detect(list(parse_lines([LOG.replace("pass", "passwd")]))), "default", now=0)
    [alert] = store.list(["default"])
    alert.status = "confirmed"
    store.save(alert)
    assert seen == [("alert.created", "WEB-SQLI", 1), ("alert.updated", "WEB-SQLI", 1), ("alert.updated", "WEB-SQLI", 1)]
    db.close()


# ---- API --------------------------------------------------------------------------------------------

@pytest.fixture
def api(tmp_path, monkeypatch):
    env = {"THREATLENS_DATA": str(tmp_path), "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "admin-password-123",
           "RATE_LIMIT_PER_MIN": "10000"}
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
def client(api):
    from fastapi.testclient import TestClient
    with TestClient(api.app) as c:
        c.headers["X-Requested-With"] = "threatlens"
        yield c


def test_stream_requires_session_and_visible_site(client, api):
    assert client.get("/api/stream").status_code == 401
    owner = api.state["accounts"].create_user("alice", "alice-password-1", "owner")
    bob = api.state["accounts"].create_user("bob", "bob-password-12", "owner")
    bobs, _ = api.state["sites"].create(bob.id, "Bob shop")
    client.post("/api/auth/login", json={"username": "alice", "password": "alice-password-1"})
    assert client.get(f"/api/stream?site_id={bobs.id}").status_code == 404
    async def fill():
        for _ in range(5):
            api.state["bus"].subscribe(set(), owner.id)
    run(fill())
    assert client.get("/api/stream").status_code == 429  # per-user limit, checked before streaming


def test_ingest_and_decisions_publish(client, api):
    owner = api.state["accounts"].create_user("alice", "alice-password-1", "owner")
    site, key = api.state["sites"].create(owner.id, "Shop")

    async def main():
        sub = api.state["bus"].subscribe({site.id}, owner.id)
        r = await asyncio.to_thread(client.post, "/api/v1/ingest", json={"lines": [LOG]},
                                    headers={"Authorization": f"Bearer {key}"})
        assert r.status_code == 200
        events = [await sub.get(1), await sub.get(1)]
        kinds = sorted(e[0] for e in events)
        assert kinds == ["alert.created", "site.seen"]
        alert = next(e[1] for e in events if e[0] == "alert.created")
        assert alert["rule_id"] == "WEB-SQLI" and alert["site_id"] == site.id and alert["needs_review"] is False
        seen = next(e[1] for e in events if e[0] == "site.seen")
        assert seen["site_id"] == site.id and seen["lines_received"] == 1 and "key_hash" not in seen
        await asyncio.to_thread(client.post, "/api/auth/login", json={"username": "alice", "password": "alice-password-1"})
        await asyncio.to_thread(client.post, f"/api/alerts/{alert['id']}/decision", json={"decision": "confirmed"})
        kind, data = await sub.get(1)
        assert kind == "alert.updated" and data["status"] == "confirmed"
    run(main())
