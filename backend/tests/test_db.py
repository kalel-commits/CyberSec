"""Database layer: engine, migrations and stores, on SQLite always and on Postgres when TEST_DATABASE_URL is set.

TEST_DATABASE_URL must point at a throwaway database: these tests drop its tables.
"""
from __future__ import annotations

import os
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

import pytest

from threatlens.detect.baseline import Baseline
from threatlens.models import Alert
from threatlens.store import AlertStore, BaselineStore, import_legacy_baseline
from threatlens.db import MIGRATIONS, Database, DatabaseError, database_url, migrate, normalize_postgres_url, redact_url

TABLES = ("correlation_window", "sessions", "sites", "users", "alerts", "baselines", "schema_version", "t", "x")


@pytest.fixture(params=["sqlite", "postgres"])
def db(request, tmp_path):
    if request.param == "sqlite":
        database = Database(f"sqlite:///{tmp_path / 't.db'}")
    else:
        url = os.getenv("TEST_DATABASE_URL")
        if not url:
            pytest.skip("TEST_DATABASE_URL not set")
        database = Database(url)
        for table in TABLES:
            database.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
    yield database
    database.close()


def test_roundtrip_and_placeholders(db):
    db.execute("CREATE TABLE t (id TEXT PRIMARY KEY, n INTEGER NOT NULL)")
    assert db.execute("INSERT INTO t (id, n) VALUES (?, ?)", ("a", 1)) == 1
    db.execute("INSERT INTO t (id, n) VALUES (?, ?) ON CONFLICT (id) DO UPDATE SET n = excluded.n", ("a", 5))
    assert db.fetchone("SELECT n FROM t WHERE id = ?", ("a",)) == (5,)
    assert db.fetchall("SELECT id FROM t") == [("a",)]


def test_transaction_rolls_back_on_error(db):
    db.execute("CREATE TABLE t (id TEXT PRIMARY KEY, n INTEGER NOT NULL)")
    with pytest.raises(ZeroDivisionError):
        with db.transaction() as tx:
            tx.execute("INSERT INTO t (id, n) VALUES (?, ?)", ("a", 1))
            1 / 0
    assert db.fetchall("SELECT id FROM t") == []


def test_ping(db):
    assert db.ping() is True


def test_normalize_postgres_url():
    assert normalize_postgres_url("postgres://u:p@ep-x.neon.tech/db") == "postgresql://u:p@ep-x.neon.tech/db?sslmode=require"
    assert normalize_postgres_url("postgresql://u:p@localhost:5432/db") == "postgresql://u:p@localhost:5432/db"
    assert normalize_postgres_url("postgresql://u:p@h/db?sslmode=verify-full") == "postgresql://u:p@h/db?sslmode=verify-full"


def test_redact_url():
    assert redact_url("postgresql://user:s3cret@h:5432/db") == "postgresql://user:***@h:5432/db"
    assert redact_url("sqlite:///C:/x/t.db") == "sqlite:///C:/x/t.db"


def test_connect_error_hides_password():
    with pytest.raises(DatabaseError) as e:
        Database("postgresql://user:s3cret@127.0.0.1:1/db")  # nothing listens on port 1
    assert "s3cret" not in str(e.value) and "***" in str(e.value)


def test_database_url_defaults_to_sqlite(tmp_path):
    s = SimpleNamespace(database_url="", data_dir=tmp_path)
    assert database_url(s) == f"sqlite:///{tmp_path / 'threatlens.db'}"


def test_migrate_from_empty_and_is_idempotent(db):
    assert migrate(db) == len(MIGRATIONS)
    assert migrate(db) == len(MIGRATIONS)
    assert db.fetchall("SELECT version FROM schema_version ORDER BY version") == [(v,) for v, _, _ in MIGRATIONS]


def test_failed_migration_rolls_back(db):
    bad = MIGRATIONS + [(99, "bad", ["CREATE TABLE x (id TEXT)", "THIS IS NOT SQL"])]
    with pytest.raises(Exception):
        migrate(db, bad)
    assert db.fetchone("SELECT MAX(version) FROM schema_version") == (len(MIGRATIONS),)
    with pytest.raises(Exception):
        db.fetchall("SELECT * FROM x")


def test_legacy_sqlite_file_upgrades_and_keeps_alerts(tmp_path):
    path = tmp_path / "threatlens.db"
    with closing(sqlite3.connect(path)) as c, c:  # the layout from before migrations existed
        c.execute("CREATE TABLE alerts (id TEXT PRIMARY KEY, data TEXT NOT NULL)")
        c.execute("INSERT INTO alerts VALUES ('a1', '{}')")
    db = Database(f"sqlite:///{path}")
    assert migrate(db) == len(MIGRATIONS)
    assert db.fetchall("SELECT id FROM alerts") == [("a1",)]


def test_concurrent_migrate_applies_once(db):
    if db.dialect != "postgres":
        pytest.skip("the advisory lock is Postgres-only")
    url = os.environ["TEST_DATABASE_URL"]

    def start(_):
        other = Database(url)
        try:
            return migrate(other)
        finally:
            other.close()

    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(start, range(4)))
    assert results == [len(MIGRATIONS)] * 4
    assert db.fetchone("SELECT COUNT(*) FROM schema_version") == (len(MIGRATIONS),)


def make_alert(alert_id: str) -> Alert:
    return Alert(id=alert_id, rule_id="WEB-SQLI", title="SQL injection attempt", owasp="A05:2025 Injection",
                 attack=["T1190"], severity="high", src_ip="203.0.113.5", first_seen=None, last_seen=None,
                 count=1, evidence=["x"], statuses=[200])


def learned_baseline() -> Baseline:
    b = Baseline()
    for i in range(25):
        b.learn(f"/p?id={i}")
    return b


def test_alert_store_keeps_analyst_state(db):
    migrate(db)
    store = AlertStore(db)
    a = make_alert("x1")
    assert store.upsert_many([a], "default") == 1
    a.status = "confirmed"
    store.save(a)
    assert store.upsert_many([make_alert("x1")], "default") == 0
    assert store.get("x1", ["default"]).status == "confirmed"
    assert [x.id for x in store.list(["default"])] == ["x1"]
    store.clear("default")
    assert store.list(["default"]) == []


def test_baseline_store_roundtrip(db):
    migrate(db)
    bs = BaselineStore(db)
    assert bs.get() is None
    b = learned_baseline()
    bs.save(b)
    assert bs.get().to_dict() == b.to_dict()
    bs.save(learned_baseline())  # second save replaces, doesn't fail on the primary key
    bs.delete()
    assert bs.get() is None


def test_legacy_baseline_imported_once(tmp_path, db):
    migrate(db)
    bs = BaselineStore(db)
    b = learned_baseline()
    b.save(tmp_path / "baseline.json")
    assert import_legacy_baseline(tmp_path / "baseline.json", bs) is True
    assert (tmp_path / "baseline.json.imported").exists() and not (tmp_path / "baseline.json").exists()
    assert bs.get().to_dict() == b.to_dict()
    assert import_legacy_baseline(tmp_path / "baseline.json", bs) is False


def test_corrupt_legacy_baseline_skipped(tmp_path, db):
    migrate(db)
    (tmp_path / "baseline.json").write_text("{not json")
    assert import_legacy_baseline(tmp_path / "baseline.json", BaselineStore(db)) is False
    assert (tmp_path / "baseline.json").exists()


def test_api_baseline_survives_restart(tmp_path, monkeypatch, sign_in):
    import importlib

    from fastapi.testclient import TestClient

    monkeypatch.setenv("THREATLENS_DATA", str(tmp_path))
    monkeypatch.delenv("DATABASE_URL", raising=False)
    import threatlens.api as api
    import threatlens.config as config
    importlib.reload(config)
    importlib.reload(api)
    normal = (Path(__file__).resolve().parents[2] / "data" / "samples" / "normal_traffic.log").read_text(encoding="utf-8")
    with TestClient(api.app) as client:
        sign_in(client)
        first = client.post("/api/baseline", files={"file": ("n.log", normal)}).json()
        assert first["learned"] is True
    with TestClient(api.app) as client:  # a new start-up reads it back from the database
        sign_in(client)
        again = client.get("/api/baseline").json()
        assert again["learned"] is True and again["paths"] == first["paths"]
        assert client.get("/api/health").json()["database"] == {"backend": "sqlite", "ok": True}


# ---- fixes from the final review ----------------------------------------------------------------

def test_dropped_connection_is_replaced(db):
    """Neon closes idle connections when it scales to zero; the next request must not fail."""
    if db.dialect != "postgres":
        pytest.skip("pooled connections are Postgres-only")
    assert db.ping()
    with db._pool.connection() as conn:  # the pooled connection's server-side process
        pid = conn.info.backend_pid
    killer = Database(os.environ["TEST_DATABASE_URL"])
    killer.execute("SELECT pg_terminate_backend(?)", (pid,))
    killer.close()
    assert db.fetchone("SELECT 1") == (1,)


def test_ping_gives_up_quickly_when_no_connection_is_free():
    url = os.getenv("TEST_DATABASE_URL")
    if not url:
        pytest.skip("TEST_DATABASE_URL not set")
    import threading
    import time

    db = Database(url, pool_max=1)
    held, release = threading.Event(), threading.Event()

    def hold():
        with db.transaction():
            held.set()
            release.wait(60)

    t = threading.Thread(target=hold)
    t.start()
    held.wait(10)
    start = time.monotonic()
    try:
        assert db.ping() is False
        assert time.monotonic() - start < 6
    finally:
        release.set()
        t.join()
        db.close()


@pytest.mark.parametrize("dsn", ["host=ep-x.neon.tech user=u password=S3cret dbname=db",
                                 "postgresql://u:pa/S3cret@h/db"])
def test_redact_never_echoes_a_password(dsn):
    assert "S3cret" not in redact_url(dsn)


def test_unsupported_dsn_error_hides_password():
    with pytest.raises(DatabaseError) as e:
        Database("host=ep-x.neon.tech user=u password=S3cret dbname=db")
    assert "S3cret" not in str(e.value)


@pytest.mark.parametrize("content", ["null", "[]", '{"version": 1, "requests": 1, "paths": []}'])
def test_wrong_shape_legacy_baseline_skipped(tmp_path, db, content):
    migrate(db)
    (tmp_path / "baseline.json").write_text(content)
    assert import_legacy_baseline(tmp_path / "baseline.json", BaselineStore(db)) is False


def test_wrong_shape_stored_baseline_ignored(db):
    migrate(db)
    db.execute("INSERT INTO baselines (site_id, data, updated_at) VALUES (?, ?, ?)",
               ("default", '{"version": 1, "requests": 1, "paths": []}', "x"))
    assert BaselineStore(db).get() is None


def test_health_reports_database_down(tmp_path, monkeypatch):
    import importlib

    from fastapi.testclient import TestClient

    monkeypatch.setenv("THREATLENS_DATA", str(tmp_path))
    monkeypatch.delenv("DATABASE_URL", raising=False)
    import threatlens.api as api
    import threatlens.config as config
    importlib.reload(config)
    importlib.reload(api)
    with TestClient(api.app) as client:
        monkeypatch.setattr(api.state["db"], "ping", lambda: False)
        r = client.get("/api/health")
        assert r.status_code == 503
        assert r.json()["status"] == "degraded" and r.json()["database"]["ok"] is False
