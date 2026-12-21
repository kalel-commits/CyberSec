"""Users and login sessions. Session tokens are stored only as SHA-256 hashes."""
from __future__ import annotations

import hashlib
import re
import secrets
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal

from ..db import Database
from .passwords import DUMMY_HASH, hash_password, verify_password

Role = Literal["admin", "owner", "demo"]
ROLES = ("admin", "owner", "demo")
USERNAME = re.compile(r"^[A-Za-z0-9_.-]{3,40}$")
MIN_PASSWORD = {"admin": 12, "owner": 12, "demo": 1}  # the demo password is public by design


@dataclass(frozen=True)
class User:
    id: str
    username: str
    role: Role
    disabled: bool


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def check_password_rules(password: str, role: str) -> None:
    if role not in ROLES:
        raise ValueError(f"Role must be one of {', '.join(ROLES)}")
    if len(password) < MIN_PASSWORD[role]:
        raise ValueError(f"Password must be at least {MIN_PASSWORD[role]} characters")
    if len(password) > 256:
        raise ValueError("Password must be at most 256 characters")


class Accounts:
    def __init__(self, db: Database):
        self.db = db

    _COLUMNS = "id, username, role, disabled"

    @staticmethod
    def _user(row: tuple | None) -> User | None:
        return User(row[0], row[1], row[2], bool(row[3])) if row else None

    def create_user(self, username: str, password: str, role: str) -> User:
        if not USERNAME.match(username):
            raise ValueError("Username must be 3-40 letters, digits, '.', '_' or '-'")
        check_password_rules(password, role)
        if self.db.fetchone("SELECT 1 FROM users WHERE lower(username) = lower(?)", (username,)) is not None:
            raise ValueError("That username is taken")  # also "Alice" next to "alice": they'd look the same
        user_id = uuid.uuid4().hex
        self.db.execute("INSERT INTO users (id, username, role, password_hash, disabled, created_at) VALUES (?, ?, ?, ?, 0, ?)",
                        (user_id, username, role, hash_password(password), _now_iso()))
        return User(user_id, username, role, False)  # type: ignore[arg-type]

    def get(self, user_id: str) -> User | None:
        return self._user(self.db.fetchone(f"SELECT {self._COLUMNS} FROM users WHERE id = ?", (user_id,)))

    def by_username(self, username: str) -> User | None:
        return self._user(self.db.fetchone(f"SELECT {self._COLUMNS} FROM users WHERE username = ?", (username,)))

    def list(self) -> list[User]:
        return [self._user(r) for r in self.db.fetchall(f"SELECT {self._COLUMNS} FROM users ORDER BY username")]

    def authenticate(self, username: str, password: str) -> User | None:
        row = self.db.fetchone(f"SELECT {self._COLUMNS}, password_hash FROM users WHERE username = ?", (username[:64],))
        ok = verify_password(password[:256], row[4] if row else DUMMY_HASH)  # always pay the scrypt cost
        if not row or not ok or row[3]:
            return None
        return self._user(row[:4])

    def set_password(self, user_id: str, password: str) -> None:
        user = self.get(user_id)
        if user is None:
            raise ValueError("No such user")
        check_password_rules(password, user.role)
        with self.db.transaction() as tx:
            tx.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(password), user_id))
            tx.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))  # sign out everywhere

    def set_disabled(self, user_id: str, disabled: bool) -> None:
        with self.db.transaction() as tx:
            tx.execute("UPDATE users SET disabled = ? WHERE id = ?", (int(disabled), user_id))
            if disabled:
                tx.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))

    def create_session(self, user_id: str, hours: int) -> str:
        token = secrets.token_urlsafe(32)
        self.db.execute("INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
                        (_token_hash(token), user_id, int(time.time()) + hours * 3600, _now_iso()))
        return token

    def user_for_session(self, token: str) -> User | None:
        if not token or len(token) > 100:
            return None
        row = self.db.fetchone(
            "SELECT u.id, u.username, u.role, u.disabled FROM sessions s JOIN users u ON u.id = s.user_id "
            "WHERE s.token_hash = ? AND s.expires_at > ?", (_token_hash(token), int(time.time())))
        user = self._user(row)
        return None if user is None or user.disabled else user

    def delete_session(self, token: str) -> None:
        self.db.execute("DELETE FROM sessions WHERE token_hash = ?", (_token_hash(token),))

    def purge_expired_sessions(self) -> int:
        return self.db.execute("DELETE FROM sessions WHERE expires_at <= ?", (int(time.time()),))
