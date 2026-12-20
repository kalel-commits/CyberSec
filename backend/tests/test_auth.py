"""Accounts, sessions, sites, keys and customer isolation."""
from __future__ import annotations

import pytest

from threatlens.auth import Accounts, hash_password, verify_password
from threatlens.db import Database, migrate


@pytest.fixture
def db(tmp_path):
    database = Database(f"sqlite:///{tmp_path / 'auth.db'}")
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
