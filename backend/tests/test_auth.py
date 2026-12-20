"""Accounts, sessions, sites, keys and customer isolation."""
from __future__ import annotations

import os
import sqlite3
from contextlib import closing

import pytest
from fastapi import HTTPException

from threatlens.auth import Access, Accounts, Sites, hash_password, verify_password
from threatlens.db import Database, migrate
from threatlens.models import Alert
from threatlens.store import AlertStore, scoped_alert_id

TABLES = ("correlation_window", "sessions", "sites", "users", "alerts", "baselines", "schema_version")


@pytest.fixture(params=["sqlite", "postgres"])
def db(request, tmp_path):
    if request.param == "sqlite":
        database = Database(f"sqlite:///{tmp_path / 'auth.db'}")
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
def accounts(db):
    return Accounts(db)


def test_password_hash_roundtrip():
    stored = hash_password("correct horse battery")
    assert verify_password("correct horse battery", stored)
    assert not verify_password("wrong horse battery", stored)
    assert not verify_password("x", "garbage")
    assert hash_password("correct horse battery") != stored  # salted


def test_create_user_rules(accounts):
    with pytest.raises(ValueError):
        accounts.create_user("owner1", "elevenchars", "owner")
    assert accounts.create_user("demo", "demo", "demo").role == "demo"
    with pytest.raises(ValueError):
        accounts.create_user("a b", "a-long-password-1", "owner")
    accounts.create_user("alice", "a-long-password-1", "owner")
    with pytest.raises(ValueError):
        accounts.create_user("alice", "a-long-password-2", "owner")
    with pytest.raises(ValueError):
        accounts.create_user("bob", "a-long-password-1", "root")


def test_authenticate(accounts):
    accounts.create_user("alice", "a-long-password-1", "owner")
    assert accounts.authenticate("alice", "a-long-password-1").username == "alice"
    assert accounts.authenticate("alice", "a-long-password-2") is None
    assert accounts.authenticate("nobody", "a-long-password-1") is None


def test_session_lifecycle(accounts, db):
    user = accounts.create_user("alice", "a-long-password-1", "owner")
    token = accounts.create_session(user.id, hours=12)
    assert db.fetchone("SELECT token_hash FROM sessions")[0] != token
    assert accounts.user_for_session(token).username == "alice"
    accounts.delete_session(token)
    assert accounts.user_for_session(token) is None
    expired = accounts.create_session(user.id, hours=0)
    assert accounts.user_for_session(expired) is None
    assert accounts.user_for_session("not-a-token") is None


def test_disabled_user_session_rejected(accounts):
    user = accounts.create_user("alice", "a-long-password-1", "owner")
    token = accounts.create_session(user.id, hours=12)
    accounts.set_disabled(user.id, True)
    assert accounts.user_for_session(token) is None
    assert accounts.authenticate("alice", "a-long-password-1") is None


def make_alert(alert_id: str = "abc123") -> Alert:
    return Alert(id=alert_id, rule_id="WEB-SQLI", title="SQL injection attempt", owasp="A05:2025 Injection",
                 attack=["T1190"], severity="high", src_ip="203.0.113.5", first_seen=None, last_seen=None,
                 count=1, evidence=["x"], statuses=[200])


@pytest.fixture
def world(db):
    """An admin, two customers each with a site, a demo user and a demo site."""
    accounts, sites = Accounts(db), Sites(db)
    admin = accounts.create_user("admin", "admin-password-1", "admin")
    a = accounts.create_user("alice", "alice-password-1", "owner")
    b = accounts.create_user("bob", "bob-password-123", "owner")
    demo = accounts.create_user("demo", "demo", "demo")
    site_a, _ = sites.create(a.id, "Alice shop")
    site_b, _ = sites.create(b.id, "Bob shop")
    site_demo, _ = sites.create(admin.id, "Demo shop", is_demo=True)
    return {"sites": sites, "admin": admin, "a": a, "b": b, "demo": demo,
            "site_a": site_a, "site_b": site_b, "site_demo": site_demo}


def test_site_key_shown_once_and_hashed(db):
    owner = Accounts(db).create_user("alice", "alice-password-1", "owner")
    sites = Sites(db)
    site, key = sites.create(owner.id, "  Alice shop  ")
    assert key.startswith("tl_") and site.name == "Alice shop" and site.key_prefix == key[:7]
    assert all(key not in str(row) for row in db.fetchall("SELECT * FROM sites"))
    assert sites.site_for_key(key).id == site.id
    assert sites.site_for_key("tl_wrong") is None and sites.site_for_key("") is None
    with pytest.raises(ValueError):
        sites.create(owner.id, "   ")


def test_rotate_and_revoke(db):
    owner = Accounts(db).create_user("alice", "alice-password-1", "owner")
    sites = Sites(db)
    site, old = sites.create(owner.id, "Alice shop")
    new = sites.rotate_key(site.id)
    assert sites.site_for_key(old) is None and sites.site_for_key(new).id == site.id
    sites.revoke_key(site.id)
    assert sites.site_for_key(new) is None and sites.get(site.id).key_prefix is None


def test_access_isolation(world):
    sites = world["sites"]
    alice, bob, admin, demo = (Access(world[k], sites) for k in ("a", "b", "admin", "demo"))
    assert not alice.can_see(world["site_b"].id)
    with pytest.raises(HTTPException) as e:
        alice.site(world["site_b"].id)
    assert e.value.status_code == 404
    assert alice.writable(world["site_a"].id).id == world["site_a"].id
    assert {s.id for s in admin.visible()} >= {world["site_a"].id, world["site_b"].id, world["site_demo"].id}
    assert [s.id for s in demo.visible()] == [world["site_demo"].id]
    with pytest.raises(HTTPException) as e:
        demo.writable(world["site_demo"].id)
    assert e.value.status_code == 403
    with pytest.raises(HTTPException) as e:
        alice.writable(world["site_demo"].id)  # not hers: invisible, so 404
    assert e.value.status_code == 404


def test_manual_site_get_or_create(world):
    sites = world["sites"]
    first = sites.manual_site(world["a"].id)
    assert first.name == "Manual upload" and sites.manual_site(world["a"].id).id == first.id


def test_alerts_scoped_by_site(world, db):
    store = AlertStore(db)
    a_id, b_id = world["site_a"].id, world["site_b"].id
    assert store.upsert_many([make_alert()], a_id) == 1
    assert store.upsert_many([make_alert()], b_id) == 1  # same detection, other customer: its own row
    in_a = store.list([a_id])
    assert len(in_a) == 1 and in_a[0].id == scoped_alert_id(a_id, "abc123") and in_a[0].site_id == a_id
    assert store.get(in_a[0].id, [a_id]).site_id == a_id
    assert scoped_alert_id(a_id, "abc123") != scoped_alert_id(b_id, "abc123")
    assert store.get(scoped_alert_id(b_id, "abc123"), [a_id]) is None
    assert store.site_of(scoped_alert_id(b_id, "abc123")) == b_id
    store.clear(a_id)
    assert store.list([a_id]) == [] and len(store.list([b_id])) == 1
    assert store.list([]) == []


def test_stage1_alerts_land_in_default_site(tmp_path):
    path = tmp_path / "old.db"
    with closing(sqlite3.connect(path)) as c, c:  # a database from before accounts existed
        c.execute("CREATE TABLE alerts (id TEXT PRIMARY KEY, data TEXT NOT NULL)")
        c.execute("INSERT INTO alerts VALUES (?, ?)", ("old1", make_alert("old1").model_dump_json()))
    db = Database(f"sqlite:///{path}")
    migrate(db)
    assert [(a.id, a.site_id) for a in AlertStore(db).list(["default"])] == [("old1", "default")]
    assert scoped_alert_id("default", "old1") == "old1"


# ---- the API --------------------------------------------------------------------------------------

H = {"X-Requested-With": "threatlens"}
ADMIN = ("admin", "admin-password-123")


@pytest.fixture
def api(tmp_path, monkeypatch):
    import importlib

    env = {"THREATLENS_DATA": str(tmp_path), "ADMIN_USERNAME": ADMIN[0], "ADMIN_PASSWORD": ADMIN[1],
           "DEMO_USERNAME": "demo", "DEMO_PASSWORD": "demo", "DEMO_LOGIN_HINT": "1", "LLM_PROVIDER": "offline",
           "RATE_LIMIT_PER_MIN": "10000", "TRIAGE_RATE_LIMIT_PER_MIN": "10000"}
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    for k in ("DATABASE_URL", "TRUST_PROXY"):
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
        yield c


def login(client, username, password):
    return client.post("/api/auth/login", json={"username": username, "password": password}, headers=H)


def test_dashboard_requires_login(client):
    for path in ("/api/alerts", "/api/metrics", "/api/kb/search?q=x", "/api/sites", "/api/baseline", "/api/auth/me"):
        assert client.get(path).status_code == 401, path
    health = client.get("/api/health")
    assert health.status_code == 200 and "baseline" not in health.json()


def test_login_logout(client):
    r = login(client, *ADMIN)
    assert r.status_code == 200 and r.json() == {"username": "admin", "role": "admin"}
    cookie = r.headers["set-cookie"].lower()
    assert "tl_session=" in cookie and "httponly" in cookie and "samesite=strict" in cookie
    assert client.get("/api/auth/me").json()["username"] == "admin"
    assert client.post("/api/auth/logout", headers=H).status_code == 200
    assert client.get("/api/auth/me").status_code == 401


def test_login_unknown_user_same_response(client):
    unknown = login(client, "nobody", "whatever-password")
    wrong = login(client, "admin", "wrong-password-1")
    assert unknown.status_code == wrong.status_code == 401
    assert unknown.json() == wrong.json() == {"detail": "Wrong username or password"}


@pytest.fixture
def from_ip(api, monkeypatch):
    """Lets a test choose the caller's IP with an X-Test-IP header."""
    monkeypatch.setattr(api, "client_ip", lambda request, trust_proxy=None: request.headers.get("x-test-ip", "198.51.100.1"))
    return lambda ip: {**H, "X-Test-IP": ip}


def test_login_rate_limited(client, from_ip):
    attacker, owner = from_ip("203.0.113.66"), from_ip("192.0.2.10")
    for _ in range(10):
        r = client.post("/api/auth/login", json={"username": "admin", "password": "wrong-password-1"}, headers=attacker)
        assert r.status_code == 401
    r = client.post("/api/auth/login", json={"username": "admin", "password": ADMIN[1]}, headers=attacker)
    assert r.status_code == 429  # the guessing IP is blocked, even with the right password


def test_attacker_cannot_lock_out_the_real_admin(client, from_ip):
    """10 bad guesses for a username must not stop its owner signing in from a clean IP."""
    for i in range(12):
        client.post("/api/auth/login", json={"username": "ADMIN ", "password": "x"}, headers=from_ip(f"203.0.113.{i}"))
    r = client.post("/api/auth/login", json={"username": "admin", "password": ADMIN[1]}, headers=from_ip("192.0.2.10"))
    assert r.status_code == 200
    # ...but once a username is under attack, a fresh IP gets one wrong guess, not ten
    fresh = from_ip("203.0.113.200")
    assert client.post("/api/auth/login", json={"username": "admin", "password": "x"}, headers=fresh).status_code == 401
    assert client.post("/api/auth/login", json={"username": "admin", "password": ADMIN[1]}, headers=fresh).status_code == 429


def test_scrypt_runs_at_most_two_at_once(monkeypatch):
    """Each scrypt call takes ~16 MB: a burst of logins must not exhaust a 512 MB instance."""
    import threading
    import time
    from concurrent.futures import ThreadPoolExecutor

    from threatlens.auth import passwords

    running, peak, lock = 0, 0, threading.Lock()
    real = passwords.hashlib.scrypt

    def tracking(*args, **kwargs):
        nonlocal running, peak
        with lock:
            running += 1
            peak = max(peak, running)
        time.sleep(0.05)
        try:
            return real(*args, **kwargs)
        finally:
            with lock:
                running -= 1

    monkeypatch.setattr(passwords.hashlib, "scrypt", tracking)
    stored = passwords.hash_password("correct horse battery")
    with ThreadPoolExecutor(12) as pool:
        list(pool.map(lambda _: passwords.verify_password("wrong", stored), range(12)))
    assert peak <= 2


def test_forwarded_for_reads_every_header_line(api):
    from starlette.requests import Request

    req = Request({"type": "http", "client": ("10.0.0.1", 1),
                   "headers": [(b"x-forwarded-for", b"6.6.6.6"), (b"x-forwarded-for", b"1.1.1.1, 2.2.2.2")]})
    assert api.client_ip(req, trust_proxy=True) == "2.2.2.2"


def test_dockerfile_does_not_trust_forwarded_headers_blindly():
    """uvicorn --forwarded-allow-ips='*' would put the client-chosen first X-Forwarded-For hop in request.client."""
    from pathlib import Path

    dockerfile = (Path(__file__).resolve().parents[2] / "Dockerfile").read_text(encoding="utf-8")
    assert "forwarded-allow-ips='*'" not in dockerfile and "--proxy-headers" not in dockerfile


def test_demo_triage_has_a_global_budget(client, api, from_ip):
    login(client, "demo", "demo")
    alert_id = client.get("/api/alerts").json()[0]["id"]
    codes = [client.post(f"/api/alerts/{alert_id}/triage", headers=from_ip(f"203.0.113.{i}")).status_code
             for i in range(api.settings.demo_triage_per_hour + 1)]
    assert codes[:-1] == [200] * api.settings.demo_triage_per_hour and codes[-1] == 429


def test_unsafe_request_needs_header(client):
    login(client, *ADMIN)
    assert client.delete("/api/alerts?site_id=default").status_code == 403
    assert client.delete("/api/alerts?site_id=default", headers=H).status_code == 200


def test_client_ip_uses_last_forwarded_hop(api):
    from starlette.requests import Request

    def request(xff):
        return Request({"type": "http", "headers": [(b"x-forwarded-for", xff.encode())], "client": ("10.0.0.1", 1)})

    assert api.client_ip(request("1.1.1.1, 2.2.2.2"), trust_proxy=False) == "10.0.0.1"
    assert api.client_ip(request("1.1.1.1, 2.2.2.2"), trust_proxy=True) == "2.2.2.2"
    assert api.client_ip(request(""), trust_proxy=True) == "10.0.0.1"


def test_owner_isolation_over_api(client):
    login(client, *ADMIN)
    for name in ("alice", "bob"):
        r = client.post("/api/users", json={"username": name, "password": f"{name}-password-123", "role": "owner"}, headers=H)
        assert r.status_code == 200, r.text
    login(client, "alice", "alice-password-123")
    created = client.post("/api/sites", json={"name": "Alice shop"}, headers=H).json()
    site_id = created["site"]["id"]
    assert created["key"].startswith("tl_")
    assert client.post(f"/api/ingest/sample?site_id={site_id}", headers=H).json()["new_alerts"] > 0
    alice_alerts = client.get("/api/alerts").json()
    assert alice_alerts
    alert_id = alice_alerts[0]["id"]
    login(client, "bob", "bob-password-123")
    assert client.get("/api/alerts").json() == []
    assert client.get(f"/api/alerts?site_id={site_id}").status_code == 404
    assert client.get(f"/api/alerts/{alert_id}").status_code == 404
    assert client.post(f"/api/alerts/{alert_id}/decision", json={"decision": "confirmed"}, headers=H).status_code == 404
    assert client.post(f"/api/sites/{site_id}/rotate-key", headers=H).status_code == 404
    assert site_id not in [s["id"] for s in client.get("/api/sites").json()]
    login(client, "alice", "alice-password-123")
    assert client.post(f"/api/alerts/{alert_id}/decision", json={"decision": "confirmed"}, headers=H).json()["status"] == "confirmed"
    assert client.post(f"/api/sites/{site_id}/rotate-key", headers=H).json()["key"].startswith("tl_")


def test_demo_user_limits(client):
    assert client.get("/api/auth/config").json() == {"demo": {"username": "demo", "password": "demo"}}
    login(client, "demo", "demo")
    sites = client.get("/api/sites").json()
    assert len(sites) == 1 and sites[0]["is_demo"] and sites[0]["writable"] is False
    alerts = client.get("/api/alerts").json()
    assert alerts  # seeded at start-up
    assert client.post(f"/api/alerts/{alerts[0]['id']}/triage", headers=H).status_code == 200
    assert client.post(f"/api/alerts/{alerts[0]['id']}/decision", json={"decision": "false_positive"}, headers=H).status_code == 200
    assert client.post("/api/ingest/sample", headers=H).status_code == 403
    assert client.post(f"/api/ingest/sample?site_id={sites[0]['id']}", headers=H).status_code == 403
    assert client.post("/api/sites", json={"name": "x"}, headers=H).status_code == 403
    assert client.get("/api/users").status_code == 403
    assert client.delete(f"/api/alerts?site_id={sites[0]['id']}", headers=H).status_code == 403


def test_site_key_cannot_open_dashboard(client):
    login(client, *ADMIN)
    key = client.post("/api/sites", json={"name": "Shop"}, headers=H).json()["key"]
    client.post("/api/auth/logout", headers=H)
    assert client.get("/api/alerts", headers={"Authorization": f"Bearer {key}"}).status_code == 401


def test_admin_cannot_disable_self(client):
    login(client, *ADMIN)
    me = [u for u in client.get("/api/users").json() if u["username"] == "admin"][0]
    assert "password_hash" not in me
    assert client.post(f"/api/users/{me['id']}/disable", headers=H).status_code == 400


def test_bootstrap_is_idempotent(api, db):
    from fastapi.testclient import TestClient

    with TestClient(api.app):
        pass
    with TestClient(api.app) as c:  # second start-up with the same env
        accounts = Accounts(api.state["db"])
        assert [u.username for u in accounts.list()].count("admin") == 1
        admin = accounts.by_username("admin")
        accounts.set_password(admin.id, "changed-password-1")
    with TestClient(api.app) as c:  # env still holds the old password: it must not overwrite the change
        assert login(c, "admin", "changed-password-1").status_code == 200
        assert login(c, *ADMIN).status_code == 401
        assert len(Sites(api.state["db"]).demo()) == 1


def test_demo_changes_reset_on_restart(api):
    from fastapi.testclient import TestClient

    with TestClient(api.app) as c:
        login(c, "demo", "demo")
        alert_id = c.get("/api/alerts").json()[0]["id"]
        c.post(f"/api/alerts/{alert_id}/decision", json={"decision": "false_positive"}, headers=H)
    with TestClient(api.app) as c:
        login(c, "demo", "demo")
        assert {a["status"] for a in c.get("/api/alerts").json()} == {"new"}


def test_demo_session_survives_restart(api):
    from fastapi.testclient import TestClient

    with TestClient(api.app) as c:
        login(c, "demo", "demo")
        cookie = c.cookies.get("tl_session")
    with TestClient(api.app) as c:
        c.cookies.set("tl_session", cookie)
        assert c.get("/api/auth/me").status_code == 200


def test_admin_env_naming_an_owner_gets_nothing(api, tmp_path):
    from fastapi.testclient import TestClient

    db = Database(f"sqlite:///{tmp_path / 'threatlens.db'}")
    migrate(db)
    Accounts(db).create_user("admin", "an-owner-password", "owner")  # ADMIN_USERNAME already taken by a customer
    db.close()
    with TestClient(api.app):
        sites = Sites(api.state["db"])
        assert sites.get("default").owner_id is None
        assert all(s.owner_id is None for s in sites.demo())


def test_admin_cli_creates_owner(api, monkeypatch, tmp_path):
    from threatlens import admin

    monkeypatch.setenv("THREATLENS_NEW_PASSWORD", "cli-password-123")
    assert admin.main(["create-user", "carol", "--role", "owner"]) == 0
    db = Database(f"sqlite:///{tmp_path / 'threatlens.db'}")
    assert Accounts(db).authenticate("carol", "cli-password-123").role == "owner"
    db.close()
