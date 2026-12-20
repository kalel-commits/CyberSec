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

TABLES = ("sessions", "sites", "users", "alerts", "baselines", "schema_version")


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
    assert len(in_a) == 1 and in_a[0].id == scoped_alert_id(a_id, "abc123")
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
    assert [a.id for a in AlertStore(db).list(["default"])] == ["old1"]
    assert scoped_alert_id("default", "old1") == "old1"
