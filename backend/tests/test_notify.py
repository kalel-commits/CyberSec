"""Alert routing: channels (validation, encryption), safe messages, the notifier's policy, limits and delivery."""
from __future__ import annotations

import json
import logging
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

import pytest

from threatlens.auth import Accounts, Sites
from threatlens.db import Database, migrate
from threatlens.models import Alert
from threatlens.notify import channels as ch
from threatlens.notify import messages
from threatlens.notify.notifier import DeliveryError, Notifier, send

DISCORD = "https://discord.com/api/webhooks/123456789012345678/AbCdEf-ghIJ_klmnopqrstuvwxyz0123456789"
SLACK = "https://hooks.slack.com/services/T0000/B0000/XXXXXXXXXXXXXXXXXXXXXXXX"
KEY = "test-secret-key-for-notifications"


def make_alert(**kw) -> Alert:
    base = dict(id="a1", rule_id="WEB-SQLI", title="SQL injection attempt", owasp="A05:2025 Injection",
                attack=["T1190"], severity="high", src_ip="203.0.113.5", first_seen=None, last_seen=None, count=3,
                evidence=['203.0.113.5 - - "GET /p?id=1 UNION SELECT" 200'], statuses=[200], site_id="s1")
    base.update(kw)
    return Alert(**base)


def settings(**kw):
    base = dict(notify_min_severity="high", public_url="https://tl.example", secret_key=KEY,
                notify_discord_webhook=None, notify_slack_webhook=None, notify_email_to=None,
                smtp_host=None, smtp_port=587, smtp_user=None, smtp_password=None, smtp_from=None)
    base.update(kw)
    return SimpleNamespace(**base)


# ---- channels -------------------------------------------------------------------------------------

@pytest.mark.parametrize("url", [
    DISCORD, "https://discordapp.com/api/webhooks/1/abc", "https://ptb.discord.com/api/webhooks/1/abc",
])
def test_discord_urls_accepted(url):
    assert ch.validate("discord", url).startswith("https://")


@pytest.mark.parametrize("kind,url", [
    ("discord", "http://discord.com/api/webhooks/1/abc"),
    ("discord", "https://discord.com@evil.example/api/webhooks/1/abc"),
    ("discord", "https://discord.com.evil.example/api/webhooks/1/abc"),
    ("discord", "https://discord.com:8443/api/webhooks/1/abc"),
    ("discord", "https://127.0.0.1/api/webhooks/1/abc"),
    ("discord", "https://discord.com/api/v9/users/@me"),
    ("discord", "https://user:pw@discord.com/api/webhooks/1/abc"),
    ("slack", "https://hooks.slack.com.evil.example/services/T/B/X"),
    ("slack", "https://hooks.slack.com/api/other"),
    ("slack", DISCORD),
    ("email", "a@b.com\r\nBcc: victim@example.com"),
    ("email", "not-an-address"),
    ("sms", "+15550100"),
])
def test_webhook_validation(kind, url):
    with pytest.raises(ValueError) as exc:
        ch.validate(kind, url)
    assert url not in str(exc.value)  # the error never echoes the secret back


def test_masks():
    assert ch.mask("discord", DISCORD) == "discord.com/api/webhooks/…6789"
    assert ch.mask("slack", SLACK) == "hooks.slack.com/services/…XXXX"
    assert ch.mask("email", "secops@example.com") == "s***@example.com"


@pytest.fixture
def db(tmp_path):
    database = Database(f"sqlite:///{tmp_path / 'n.db'}")
    migrate(database)
    yield database
    database.close()


@pytest.fixture
def owner(db):
    return Accounts(db).create_user("alice", "alice-password-1", "owner")


def test_channels_are_encrypted_and_masked(db, owner):
    store = ch.Channels(db, KEY)
    store.set(owner.id, "discord", DISCORD)
    store.set(owner.id, "email", "secops@example.com")
    raw = db.fetchall("SELECT secret FROM notify_channels")
    assert all(DISCORD not in r[0] and "secops" not in r[0] for r in raw)
    assert [c["kind"] for c in store.list(owner.id)] == ["discord", "email"]
    assert all("AbCdEf" not in json.dumps(c) for c in store.list(owner.id))
    assert store.targets(owner.id) == {"discord": DISCORD, "email": "secops@example.com"}
    assert ch.Channels(db, "another-key").targets(owner.id) == {}  # unreadable: skipped, not crashed
    store.delete(owner.id, "email")
    assert list(store.targets(owner.id)) == ["discord"]
    with pytest.raises(ValueError):
        ch.Channels(db, None).set(owner.id, "discord", DISCORD)


# ---- messages -------------------------------------------------------------------------------------

def test_attacker_text_is_neutralised():
    evil = '1.2.3.4 - - "GET /?q=@everyone ```\n**[click](https://evil.example)** <@&123> <!channel> ' + "A" * 300 + '" 200'
    alert = make_alert(evidence=[evil], src_ip="@here`x")
    body = messages.discord(alert, "Shop", "https://tl.example/?alert=a1")
    assert body["allowed_mentions"] == {"parse": []}
    text = body["content"]
    assert text.count("```") == 2  # exactly one code block: the evidence can't close it
    block = text.split("```")[1]
    assert "@everyone" in block and "evil.example" in block and "\n" not in block.strip("\n")
    assert len(block.strip("\n")) <= 120
    assert "`x" not in text.split("```")[0]  # backtick from the source IP removed outside the block too
    slack = messages.slack(alert, "Shop", None)["text"]
    assert "<!channel>" not in slack and "&lt;!channel&gt;" in slack and "<@&123>" not in slack


def test_slack_and_email_escaping():
    alert = make_alert(title="T & <b>")
    assert "T &amp; &lt;b&gt;" in messages.slack(alert, "S<x>", "https://tl.example/?alert=a1")["text"]
    subject, body = messages.email(alert, "Shop\r\nBcc: x@evil.example", "https://tl.example/?alert=a1")
    assert "\r" not in subject and "\n" not in subject and "HIGH" in subject
    assert "https://tl.example/?alert=a1" in body


# ---- notifier -------------------------------------------------------------------------------------

class Outbox:
    def __init__(self, fail: dict | None = None):
        self.sent: list[tuple[str, str, object]] = []
        self.fail = fail or {}
        self.calls = 0

    def __call__(self, kind, target, payload):
        self.calls += 1
        if kind in self.fail:
            raise self.fail[kind]
        self.sent.append((kind, target, payload))


@pytest.fixture
def world(db, owner):
    sites, channels = Sites(db), ch.Channels(db, KEY)
    site = sites.create(owner.id, "Shop")[0]
    channels.set(owner.id, "discord", DISCORD)
    return SimpleNamespace(db=db, sites=sites, channels=channels, site=site, owner=owner)


def notifier(world, outbox, clock=None, **kw):
    t = clock or [1000.0]
    return Notifier(world.db, world.sites, world.channels, Accounts(world.db), settings(**kw), deliver=outbox,
                    sleep=lambda s: None, clock=lambda: t[0]), t


def test_policy(world):
    out = Outbox()
    n, _ = notifier(world, out)
    sid = world.site.id
    assert n.should_notify(make_alert(site_id=sid), live=True)
    assert not n.should_notify(make_alert(site_id=sid), live=False)                      # an upload
    assert not n.should_notify(make_alert(site_id=sid, severity="medium"), live=True)    # below the minimum
    assert not n.should_notify(make_alert(site_id=sid, rule_id="ML-BASELINE", severity="critical"), live=True)
    assert not n.should_notify(make_alert(site_id=sid, rule_id="WEB-ERROR-BURST", severity="high"), live=True)
    demo = world.sites.create(world.owner.id, "Demo", is_demo=True)[0]
    assert not n.should_notify(make_alert(site_id=demo.id), live=True)
    n.offer(make_alert(site_id=sid), live=True)
    n.offer(make_alert(site_id=sid, count=5), live=True)                     # update, same severity: nothing new
    n.offer(make_alert(site_id=sid, severity="critical"), live=True)          # escalation: once more
    n.offer(make_alert(site_id=sid, severity="critical", count=9), live=True)
    n.run_once()
    assert [p["content"].split(" ")[0] for _, _, p in out.sent] == ["**HIGH**", "**CRITICAL**"]
    assert n.status("a1") == "sent"


def test_rate_limit_and_summary(world):
    out = Outbox()
    n, t = notifier(world, out)
    for i in range(50):
        n.offer(make_alert(id=f"a{i}", site_id=world.site.id), live=True)
    n.run_once()
    assert len(out.sent) == 10 and n.status("a20") == "suppressed"
    t[0] += 601
    n.run_once()
    assert len(out.sent) == 11 and "40 more alerts" in out.sent[-1][2]["content"]
    n.run_once()
    assert len(out.sent) == 11  # one summary only


def test_retries_then_failed_status(world):
    out = Outbox(fail={"discord": DeliveryError("HTTP 404")})
    n, _ = notifier(world, out)
    n.offer(make_alert(site_id=world.site.id), live=True)
    n.run_once()
    assert out.calls == 3 and n.status("a1") == "failed"


def test_offer_never_blocks(world, monkeypatch):
    import threatlens.notify.notifier as mod
    monkeypatch.setattr(mod, "QUEUE_MAX", 3)

    def slow(kind, target, payload):
        time.sleep(1)
    n, _ = notifier(world, slow)
    started = time.monotonic()
    for i in range(20):
        n.offer(make_alert(id=f"b{i}", site_id=world.site.id), live=True)
    assert time.monotonic() - started < 0.5
    assert n.status("b19") == "dropped"


def test_secrets_never_logged(world, caplog):
    caplog.set_level(logging.DEBUG)
    out = Outbox(fail={"discord": RuntimeError(f"connection to {DISCORD} failed")})
    n, _ = notifier(world, out)
    n.offer(make_alert(site_id=world.site.id), live=True)
    n.run_once()
    assert "AbCdEf" not in caplog.text and "webhooks/1234" not in caplog.text
    assert n.status("a1") == "failed"


def test_admin_env_defaults(db):
    accounts, sites = Accounts(db), Sites(db)
    admin = accounts.create_user("root", "admin-password-123", "admin")
    owner = accounts.create_user("bob", "bob-password-123", "owner")
    mine, theirs = sites.create(admin.id, "Admin shop")[0], sites.create(owner.id, "Bob shop")[0]
    out = Outbox()
    n = Notifier(db, sites, ch.Channels(db, KEY), accounts, settings(notify_slack_webhook=SLACK), deliver=out,
                 sleep=lambda s: None, clock=lambda: 0.0)
    n.offer(make_alert(id="x1", site_id=mine.id), live=True)
    n.offer(make_alert(id="x2", site_id=theirs.id), live=True)  # the admin's env webhook is not the owner's
    n.run_once()
    assert [(k, t) for k, t, _ in out.sent] == [("slack", SLACK)]


# ---- real delivery --------------------------------------------------------------------------------

def serve(status: int, body: bytes = b"", headers: dict | None = None):
    got = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            got["body"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(status)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass
    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.handle_request, daemon=True).start()
    return server, got


def test_send_posts_json_and_reports_safely():
    server, got = serve(204)
    url = f"http://127.0.0.1:{server.server_port}/api/webhooks/1/secret-token"
    send("discord", url, {"content": "hi"}, settings())
    assert got["body"] == {"content": "hi"}
    server.server_close()
    server, _ = serve(429, b'{"retry_after": 2.5}', {"Content-Type": "application/json"})
    url = f"http://127.0.0.1:{server.server_port}/api/webhooks/1/secret-token"
    with pytest.raises(DeliveryError) as exc:
        send("discord", url, {"content": "hi"}, settings())
    assert exc.value.retry_after == 2.5 and "secret-token" not in str(exc.value)
    server.server_close()
    server, _ = serve(302, b"", {"Location": "http://169.254.169.254/"})
    with pytest.raises(DeliveryError) as exc:
        send("slack", f"http://127.0.0.1:{server.server_port}/services/x", {"text": "hi"}, settings())
    assert "redirect" in str(exc.value).lower()
    server.server_close()


# ---- API --------------------------------------------------------------------------------------------

@pytest.fixture
def api(tmp_path, monkeypatch):
    import importlib
    env = {"THREATLENS_DATA": str(tmp_path), "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "admin-password-123",
           "RATE_LIMIT_PER_MIN": "10000", "SECRET_KEY": KEY, "PUBLIC_URL": "https://tl.example",
           "DEMO_USERNAME": "demo", "DEMO_PASSWORD": "demo"}
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    for k in ("DATABASE_URL", "TRUST_PROXY", "SMTP_HOST", "SMTP_FROM", "NOTIFY_DISCORD_WEBHOOK", "NOTIFY_SLACK_WEBHOOK"):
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


def login(client, user, password):
    assert client.post("/api/auth/login", json={"username": user, "password": password}).status_code == 200


def test_notify_routes(client, api):
    api.state["accounts"].create_user("alice", "alice-password-1", "owner")
    api.state["accounts"].create_user("bob", "bob-password-123", "owner")
    assert client.get("/api/notify").status_code == 401
    login(client, "alice", "alice-password-1")
    assert client.put("/api/notify/discord", json={"target": "https://evil.example/x"}).status_code == 400
    r = client.put("/api/notify/discord", json={"target": DISCORD})
    assert r.status_code == 200 and "AbCdEf" not in r.text
    body = client.get("/api/notify").json()
    assert body["channels"] == [{"kind": "discord", "masked": "discord.com/api/webhooks/…6789",
                                 "created_at": body["channels"][0]["created_at"]}]
    assert body["secret_key_set"] is True and body["email_available"] is False and "env_defaults" not in body
    assert client.put("/api/notify/email", json={"target": "a@example.com"}).status_code == 400  # no SMTP here
    client.post("/api/auth/logout")
    login(client, "bob", "bob-password-123")
    assert client.get("/api/notify").json()["channels"] == []  # channels are per owner
    client.post("/api/auth/logout")
    login(client, "demo", "demo")
    assert client.get("/api/notify").status_code == 403
    assert client.put("/api/notify/discord", json={"target": DISCORD}).status_code == 403
    client.post("/api/auth/logout")
    login(client, "alice", "alice-password-1")
    assert client.delete("/api/notify/discord").status_code == 200
    assert client.get("/api/notify").json()["channels"] == []


def test_test_endpoint_safe_error(client, api, monkeypatch):
    api.state["accounts"].create_user("alice", "alice-password-1", "owner")
    login(client, "alice", "alice-password-1")
    assert client.post("/api/notify/discord/test").status_code == 404
    client.put("/api/notify/discord", json={"target": DISCORD})
    sent = []
    monkeypatch.setattr(api.state["notifier"], "deliver", lambda kind, target, payload: sent.append((kind, payload)))
    assert client.post("/api/notify/discord/test").json() == {"ok": True}
    assert "test" in sent[0][1]["content"].lower()

    def boom(kind, target, payload):
        raise RuntimeError(f"cannot reach {target}")
    monkeypatch.setattr(api.state["notifier"], "deliver", boom)
    r = client.post("/api/notify/discord/test")
    assert r.json()["ok"] is False and "AbCdEf" not in r.text


def test_alert_shows_notify_status(client, api, monkeypatch):
    owner = api.state["accounts"].create_user("alice", "alice-password-1", "owner")
    site, key = api.state["sites"].create(owner.id, "Shop")
    api.state["channels"].set(owner.id, "discord", DISCORD)
    sent = []
    monkeypatch.setattr(api.state["notifier"], "deliver", lambda kind, target, payload: sent.append(payload))
    line = '203.0.113.5 - - [21/Dec/2026:10:00:00 +0000] "GET /p?id=1%27%20UNION%20SELECT%20pass%20FROM%20users-- HTTP/1.1" 200 1 "-" "x"'
    client.post("/api/v1/ingest", json={"lines": [line]}, headers={"Authorization": f"Bearer {key}"})
    for _ in range(50):
        if sent:
            break
        time.sleep(0.1)
    login(client, "alice", "alice-password-1")
    [alert] = client.get(f"/api/alerts?site_id={site.id}").json()
    detail = client.get(f"/api/alerts/{alert['id']}").json()
    assert detail["notify"] == "sent" and f"https://tl.example/?alert={alert['id']}" in sent[0]["content"]


# ---- review fixes ---------------------------------------------------------------------------------

def test_updates_of_an_alert_are_not_requeued(world):
    n, _ = notifier(world, Outbox())
    for i in range(100):  # an ongoing attack: the same alert updated on every batch
        n.offer(make_alert(site_id=world.site.id, count=i + 1), live=True)
    assert n.queue.qsize() == 1
    n.offer(make_alert(site_id=world.site.id, severity="critical"), live=True)  # escalation still goes
    assert n.queue.qsize() == 2


def test_permanent_errors_not_retried(world):
    out = Outbox(fail={"discord": DeliveryError("HTTP 404", permanent=True)})
    n, _ = notifier(world, out)
    n.offer(make_alert(site_id=world.site.id), live=True)
    n.run_once()
    assert out.calls == 1 and n.status("a1") == "failed"


def test_long_retry_after_does_not_hold_the_worker(world):
    out = Outbox(fail={"discord": DeliveryError("HTTP 429", retry_after=60)})
    slept = []
    n = Notifier(world.db, world.sites, world.channels, Accounts(world.db), settings(), deliver=out,
                 sleep=slept.append, clock=lambda: 1000.0)
    n.offer(make_alert(site_id=world.site.id), live=True)
    n.run_once()
    assert out.calls == 1 and slept == []


def test_send_marks_4xx_permanent_but_not_429():
    server, _ = serve(404)
    with pytest.raises(DeliveryError) as exc:
        send("discord", f"http://127.0.0.1:{server.server_port}/api/webhooks/1/t", {"content": "x"}, settings())
    assert exc.value.permanent
    server.server_close()
    server, _ = serve(429, b'{"retry_after": 1}', {"Content-Type": "application/json"})
    with pytest.raises(DeliveryError) as exc:
        send("discord", f"http://127.0.0.1:{server.server_port}/api/webhooks/1/t", {"content": "x"}, settings())
    assert not exc.value.permanent
    server.server_close()


def test_queue_full_warns_once(world, monkeypatch, caplog):
    import threatlens.notify.notifier as mod
    monkeypatch.setattr(mod, "QUEUE_MAX", 1)
    n, _ = notifier(world, Outbox())
    caplog.set_level(logging.WARNING)
    for i in range(20):
        n.offer(make_alert(id=f"c{i}", site_id=world.site.id), live=True)
    assert caplog.text.count("queue full") == 1


def test_source_ip_that_is_not_an_ip_is_not_rendered():
    alert = make_alert(src_ip="[Reset-password](https://evil.example/login)")
    for text in (messages.discord(alert, "Shop", None)["content"], messages.slack(alert, "Shop", None)["text"],
                 messages.email(alert, "Shop", None)[1]):
        assert "evil.example" not in text and "not an IP address" in text
    assert "from 2001:db8::1" in messages.discord(make_alert(src_ip="2001:db8::1"), "Shop", None)["content"]


def test_test_endpoint_is_rate_limited(client, api, monkeypatch):
    api.state["accounts"].create_user("alice", "alice-password-1", "owner")
    login(client, "alice", "alice-password-1")
    client.put("/api/notify/discord", json={"target": DISCORD})
    monkeypatch.setattr(api.state["notifier"], "deliver", lambda kind, target, payload: None)
    codes = [client.post("/api/notify/discord/test").status_code for _ in range(7)]
    assert codes[:5] == [200] * 5 and codes[5] == 429
