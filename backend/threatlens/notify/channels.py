"""Where an owner's notifications go. Targets are secrets (a webhook URL is all it takes to post to a
channel), so they are validated strictly, stored encrypted, and only ever shown masked."""
from __future__ import annotations

import base64
import hashlib
import logging
import re
import urllib.parse
from datetime import datetime, timezone

from cryptography.fernet import Fernet, InvalidToken

from ..db import Database

log = logging.getLogger(__name__)

KINDS = ("discord", "slack", "email")
_DISCORD_HOSTS = {"discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com"}
_DISCORD_PATH = re.compile(r"^/api/webhooks/\d{1,25}/[A-Za-z0-9_-]{1,100}/?$")
_SLACK_PATH = re.compile(r"^/services/[A-Za-z0-9]{1,40}/[A-Za-z0-9]{1,40}/[A-Za-z0-9]{1,80}$")
_EMAIL = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24}$")


def validate(kind: str, target: str) -> str:
    """The normalised target, or ValueError with a message that never repeats the target (it is a secret).
    Webhooks must point at Discord's or Slack's own hosts: anything else could make the server call an
    internal address (SSRF)."""
    target = (target or "").strip()
    if kind == "email":
        if len(target) > 254 or not _EMAIL.match(target):
            raise ValueError("Not a valid email address")
        return target
    if kind not in ("discord", "slack"):
        raise ValueError("Unknown channel kind")
    parts = urllib.parse.urlsplit(target)
    host, ok_hosts, path_re = parts.hostname or "", (_DISCORD_HOSTS if kind == "discord" else {"hooks.slack.com"}), \
        (_DISCORD_PATH if kind == "discord" else _SLACK_PATH)
    try:
        port = parts.port
    except ValueError:
        port = -1
    if (parts.scheme != "https" or parts.username or parts.password or port is not None or host not in ok_hosts
            or "@" in parts.netloc or not path_re.match(parts.path) or parts.query or parts.fragment):
        name = "a Discord webhook URL (https://discord.com/api/webhooks/…)" if kind == "discord" \
            else "a Slack incoming-webhook URL (https://hooks.slack.com/services/…)"
        raise ValueError(f"Expected {name}")
    return f"https://{host}{parts.path.rstrip('/')}"


def mask(kind: str, target: str) -> str:
    if kind == "email":
        user, _, domain = target.partition("@")
        return f"{user[:1]}***@{domain}"
    parts = urllib.parse.urlsplit(target)
    prefix = "/api/webhooks/" if kind == "discord" else "/services/"
    return f"{parts.hostname}{prefix}…{target[-4:]}"


def _fernet(secret_key: str) -> Fernet:
    digest = hashlib.sha256(b"threatlens-notify-channels:" + secret_key.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


class Channels:
    def __init__(self, db: Database, secret_key: str | None):
        self.db = db
        self._fernet = _fernet(secret_key) if secret_key else None

    def set(self, owner_id: str, kind: str, target: str) -> None:
        if self._fernet is None:
            raise ValueError("Set SECRET_KEY on the server to store notification channels (they are encrypted)")
        target = validate(kind, target)
        secret = self._fernet.encrypt(target.encode("utf-8")).decode("ascii")
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self.db.transaction() as tx:
            tx.execute("DELETE FROM notify_channels WHERE owner_id = ? AND kind = ?", (owner_id, kind))
            tx.execute("INSERT INTO notify_channels (owner_id, kind, secret, created_at) VALUES (?, ?, ?, ?)",
                       (owner_id, kind, secret, now))

    def delete(self, owner_id: str, kind: str) -> None:
        self.db.execute("DELETE FROM notify_channels WHERE owner_id = ? AND kind = ?", (owner_id, kind))

    def targets(self, owner_id: str) -> dict[str, str]:
        """Decrypted targets by kind. One that can't be decrypted (SECRET_KEY changed) is skipped."""
        if self._fernet is None:
            return {}
        out = {}
        for kind, secret in self.db.fetchall(
                "SELECT kind, secret FROM notify_channels WHERE owner_id = ? ORDER BY kind", (owner_id,)):
            try:
                out[kind] = self._fernet.decrypt(secret.encode("ascii")).decode("utf-8")
            except (InvalidToken, ValueError):
                log.warning("A stored %s channel can't be decrypted (was SECRET_KEY changed?); set it again", kind)
        return out

    def list(self, owner_id: str) -> list[dict]:
        created = dict(self.db.fetchall(
            "SELECT kind, created_at FROM notify_channels WHERE owner_id = ?", (owner_id,)))
        return [{"kind": k, "masked": mask(k, t), "created_at": created.get(k)} for k, t in self.targets(owner_id).items()]
