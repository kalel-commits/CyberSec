"""Monitored sites, their agent keys, and the one helper that decides which sites a user may see.

Every route that reads or writes customer data goes through `Access`, so isolation lives in one place.
"""
from __future__ import annotations

import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

from fastapi import HTTPException

from ..db import Database
from .accounts import User

KEY_PREFIX = "tl_"
MANUAL_SITE_NAME = "Manual upload"


@dataclass(frozen=True)
class Site:
    id: str
    owner_id: str | None
    name: str
    is_demo: bool
    key_prefix: str | None
    created_at: str
    last_seen_at: str | None
    lines_received: int
    agent_version: str | None = None
    dropped_lines: int = 0
    baseline_state: str = "learning"
    learning_started_at: int | None = None


def _key_hash(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _new_key() -> str:
    return KEY_PREFIX + secrets.token_urlsafe(32)


class Sites:
    _COLUMNS = ("id, owner_id, name, is_demo, key_prefix, created_at, last_seen_at, lines_received, agent_version, "
                "dropped_lines, baseline_state, learning_started_at")

    def __init__(self, db: Database):
        self.db = db

    @staticmethod
    def _site(row: tuple | None) -> Site | None:
        if row is None:
            return None
        return Site(row[0], row[1], row[2], bool(row[3]), row[4], str(row[5]), row[6], int(row[7]), row[8],
                    int(row[9]), row[10], None if row[11] is None else int(row[11]))

    def _many(self, where: str = "", params: tuple = ()) -> list[Site]:
        rows = self.db.fetchall(f"SELECT {self._COLUMNS} FROM sites {where} ORDER BY name, created_at", params)
        return [self._site(r) for r in rows]

    def create(self, owner_id: str, name: str, is_demo: bool = False) -> tuple[Site, str]:
        name = name.strip()
        if not 1 <= len(name) <= 60:
            raise ValueError("Site name must be 1-60 characters")
        site_id, key = uuid.uuid4().hex, _new_key()
        self.db.execute(
            "INSERT INTO sites (id, owner_id, name, is_demo, key_hash, key_prefix, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (site_id, owner_id, name, int(is_demo), _key_hash(key), key[:7],
             datetime.now(timezone.utc).isoformat(timespec="seconds")))
        return self.get(site_id), key

    def get(self, site_id: str) -> Site | None:
        return self._site(self.db.fetchone(f"SELECT {self._COLUMNS} FROM sites WHERE id = ?", (site_id,)))

    def for_owner(self, owner_id: str) -> list[Site]:
        return self._many("WHERE owner_id = ?", (owner_id,))

    def all(self) -> list[Site]:
        return self._many()

    def demo(self) -> list[Site]:
        return self._many("WHERE is_demo = 1")

    def rotate_key(self, site_id: str) -> str:
        key = _new_key()
        self.db.execute("UPDATE sites SET key_hash = ?, key_prefix = ? WHERE id = ?", (_key_hash(key), key[:7], site_id))
        return key

    def record_contact(self, site_id: str, lines: int, dropped: int, agent: str | None) -> None:
        """The agent sent a batch: when, how many lines, how many it had to drop, which version."""
        self.db.execute(
            "UPDATE sites SET last_seen_at = ?, lines_received = lines_received + ?, dropped_lines = dropped_lines + ?, "
            "agent_version = COALESCE(?, agent_version) WHERE id = ?",
            (datetime.now(timezone.utc).isoformat(timespec="seconds"), lines, dropped, agent, site_id))

    def set_baseline_state(self, site_id: str, state: str, learning_started_at: int | None) -> None:
        if state not in ("learning", "active"):
            raise ValueError("baseline state must be 'learning' or 'active'")
        self.db.execute("UPDATE sites SET baseline_state = ?, learning_started_at = ? WHERE id = ?",
                        (state, learning_started_at, site_id))

    def revoke_key(self, site_id: str) -> None:
        self.db.execute("UPDATE sites SET key_hash = NULL, key_prefix = NULL WHERE id = ?", (site_id,))

    def site_for_key(self, key: str) -> Site | None:
        if not key or not key.startswith(KEY_PREFIX) or len(key) > 100:
            return None
        return self._site(self.db.fetchone(f"SELECT {self._COLUMNS} FROM sites WHERE key_hash = ?", (_key_hash(key),)))

    def find_manual(self, owner_id: str) -> Site | None:
        """The owner's manual-upload site, if it exists (never creates it)."""
        return next((s for s in self.for_owner(owner_id) if s.name == MANUAL_SITE_NAME and not s.is_demo), None)

    def manual_site(self, owner_id: str) -> Site:
        """The owner's site for hand-uploaded logs, created on first use. It has no agent key."""
        for site in self.for_owner(owner_id):
            if site.name == MANUAL_SITE_NAME and not site.is_demo:
                return site
        site, _ = self.create(owner_id, MANUAL_SITE_NAME)
        self.revoke_key(site.id)
        return self.get(site.id)

    def assign_default(self, owner_id: str) -> None:
        """Give the stage-1 'default' site (alerts from before accounts) to the first admin."""
        self.db.execute("UPDATE sites SET owner_id = ? WHERE id = 'default' AND owner_id IS NULL", (owner_id,))


class Access:
    """What one signed-in user may see and change. Other customers' sites look like they don't exist (404)."""

    def __init__(self, user: User, sites: Sites):
        self.user, self.sites = user, sites

    def visible(self) -> list[Site]:
        if self.user.role == "admin":
            return self.sites.all()
        if self.user.role == "demo":
            return self.sites.demo()
        return self.sites.for_owner(self.user.id)

    def visible_ids(self) -> list[str]:
        return [s.id for s in self.visible()]

    def can_see(self, site_id: str) -> bool:
        site = self.sites.get(site_id)
        if site is None:
            return False
        if self.user.role == "admin":
            return True
        if self.user.role == "demo":
            return site.is_demo
        return site.owner_id == self.user.id

    def site(self, site_id: str) -> Site:
        if not self.can_see(site_id):
            raise HTTPException(404, "Site not found")
        return self.sites.get(site_id)

    def writable(self, site_id: str) -> Site:
        site = self.site(site_id)
        if self.user.role == "demo" or (site.is_demo and self.user.role != "admin"):
            raise HTTPException(403, "Not allowed for this account")
        return site
