"""Database layer: engine, migrations and stores, on SQLite always and on Postgres when TEST_DATABASE_URL is set.

TEST_DATABASE_URL must point at a throwaway database: these tests drop its tables.
"""
from __future__ import annotations

import os
from types import SimpleNamespace

import pytest

from threatlens.db import Database, DatabaseError, database_url, normalize_postgres_url, redact_url

TABLES = ("alerts", "baselines", "schema_version", "t", "x")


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
