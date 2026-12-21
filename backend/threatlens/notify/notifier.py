"""Decides which alerts reach a person, and delivers them from a background thread.

Policy (from the real-world test: signature rules were right 24/24, the baseline and error-burst rules about
half the time): only signature-rule alerts at or above NOTIFY_MIN_SEVERITY, only from the live agent (uploads
are history), never for demo sites; on creation and when the severity rises, not on every update. At most
10 messages per site per 10 minutes, then one summary. Every outcome is a row in `notifications`.

Nothing here may slow ingest: `offer` only puts the alert on a bounded queue. Nothing here may leak a
webhook URL: errors are reduced to a safe description before they are logged.
"""
from __future__ import annotations

import json
import logging
import queue
import smtplib
import ssl
import threading
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from email.message import EmailMessage

from ..auth import Accounts, Sites
from ..db import Database
from ..models import REVIEW_RULES, SEVERITY_RANK, Alert
from . import messages
from .channels import Channels

log = logging.getLogger(__name__)

QUEUE_MAX = 1000
RATE_WINDOW_S = 600
RATE_MAX = 10
ATTEMPTS = 3
TIMEOUT_S = 10
MAX_RETRY_WAIT_S = 10   # a longer Retry-After would hold the one worker every owner shares: give up instead
OFFERED_MAX = 20_000    # alert ids remembered by `offer`; forgetting only costs one database check
WARN_EVERY_S = 60


class DeliveryError(Exception):
    """A failed delivery, described without the target (str() is safe to log and show)."""

    def __init__(self, message: str, retry_after: float | None = None, permanent: bool = False):
        super().__init__(message)
        self.retry_after = retry_after
        self.permanent = permanent  # retrying can't help (a deleted webhook): don't, it only angers the service


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


_opener = urllib.request.build_opener(_NoRedirects)


def send(kind: str, target: str, payload, settings) -> None:
    """Deliver one message. Raises DeliveryError."""
    if kind == "email":
        _send_email(target, payload, settings)
        return
    request = urllib.request.Request(target, data=json.dumps(payload).encode("utf-8"), method="POST",
                                     headers={"Content-Type": "application/json", "User-Agent": "ThreatLens"})
    try:
        with _opener.open(request, timeout=TIMEOUT_S) as response:
            response.read(1024)
    except urllib.error.HTTPError as exc:
        if 300 <= exc.code < 400:
            raise DeliveryError(f"HTTP {exc.code}: refused to follow a redirect") from None
        retry_after = None
        if exc.code == 429:
            try:
                retry_after = float(json.loads(exc.read(4096) or b"{}").get("retry_after"))
            except (ValueError, TypeError, AttributeError):
                try:
                    retry_after = float(exc.headers.get("Retry-After", ""))
                except ValueError:
                    retry_after = None
        raise DeliveryError(f"HTTP {exc.code}", retry_after, permanent=400 <= exc.code < 500 and exc.code != 429) from None
    except (urllib.error.URLError, OSError, ValueError):
        raise DeliveryError("network error (the service could not be reached)") from None


def _send_email(to: str, payload, settings) -> None:
    if not settings.smtp_host or not settings.smtp_from:
        raise DeliveryError("email is not configured on this server")
    subject, body = payload
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = settings.smtp_from, to, subject
    msg.set_content(body)
    try:
        if int(settings.smtp_port) == 465:
            server = smtplib.SMTP_SSL(settings.smtp_host, 465, timeout=TIMEOUT_S, context=ssl.create_default_context())
        else:
            server = smtplib.SMTP(settings.smtp_host, int(settings.smtp_port), timeout=TIMEOUT_S)
            server.starttls(context=ssl.create_default_context())
        with server:
            if settings.smtp_user:
                server.login(settings.smtp_user, settings.smtp_password or "")
            server.send_message(msg)
    except smtplib.SMTPAuthenticationError:
        raise DeliveryError("the mail server refused the login") from None
    except (smtplib.SMTPException, OSError, ValueError):
        raise DeliveryError("the mail server could not be reached or refused the message") from None


def safe_error(exc: Exception) -> str:
    return str(exc) if isinstance(exc, DeliveryError) else f"unexpected {type(exc).__name__}"


class Notifier:
    def __init__(self, db: Database, sites: Sites, channels: Channels, accounts: Accounts, settings,
                 deliver=None, sleep=time.sleep, clock=time.time):
        self.db, self.sites, self.channels, self.accounts, self.settings = db, sites, channels, accounts, settings
        self.deliver = deliver or (lambda kind, target, payload: send(kind, target, payload, settings))
        self.sleep, self.clock = sleep, clock
        self.queue: queue.Queue = queue.Queue(maxsize=QUEUE_MAX)
        self._windows: dict[str, dict] = {}  # site id -> {"start", "count", "suppressed"}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._offered: dict[str, int] = {}  # alert id -> highest severity rank queued
        self._offer_lock = threading.Lock()
        self._last_full_warning = float("-inf")

    # ---- policy ---------------------------------------------------------------------------------------

    def should_notify(self, alert: Alert, live: bool) -> bool:
        if not live or alert.rule_id in REVIEW_RULES or not alert.site_id:
            return False
        minimum = SEVERITY_RANK.get(self.settings.notify_min_severity, SEVERITY_RANK["high"])
        if SEVERITY_RANK[alert.severity] < minimum:
            return False
        site = self.sites.get(alert.site_id)
        return site is not None and not site.is_demo

    def offer(self, alert: Alert, live: bool) -> None:
        """From the ingest path: cheap, never blocks."""
        if not self.should_notify(alert, live):
            return
        rank = SEVERITY_RANK[alert.severity]
        with self._offer_lock:
            if self._offered.get(alert.id, -1) >= rank:
                return  # an update of an alert already queued at this severity: nothing new to say
            try:
                self.queue.put_nowait(alert)
            except queue.Full:
                full = True
            else:
                full = False
                if len(self._offered) >= OFFERED_MAX:
                    self._offered.clear()
                self._offered[alert.id] = rank
            now = time.monotonic()
            warn = full and now - self._last_full_warning >= WARN_EVERY_S
            if warn:
                self._last_full_warning = now
        if full:
            if warn:
                log.warning("Notification queue full; alerts are not being sent (more may follow)")
            self._record(alert, None, "dropped")

    # ---- bookkeeping ----------------------------------------------------------------------------------

    def _record(self, alert: Alert, kind: str | None, status: str) -> None:
        self.db.execute(
            "INSERT INTO notifications (id, alert_id, site_id, kind, severity, status, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (uuid.uuid4().hex, alert.id, alert.site_id or "", kind, alert.severity, status,
             datetime.now(timezone.utc).isoformat(timespec="seconds")))

    def _notified_rank(self, alert_id: str) -> int:
        rows = self.db.fetchall("SELECT severity FROM notifications WHERE alert_id = ? AND status <> 'dropped'",
                                (alert_id,))
        return max((SEVERITY_RANK.get(r[0], -1) for r in rows), default=-1)

    def status(self, alert_id: str) -> str | None:
        found = {r[0] for r in self.db.fetchall("SELECT status FROM notifications WHERE alert_id = ?", (alert_id,))}
        for s in ("failed", "sent", "suppressed", "dropped"):
            if s in found:
                return s
        return None

    def targets(self, site_id: str) -> tuple[str, dict[str, str]]:
        """(site name, {kind: target}). An admin's own sites fall back to the env channels for unset kinds."""
        site = self.sites.get(site_id)
        if site is None or site.owner_id is None:
            return "", {}
        found = self.channels.targets(site.owner_id)
        owner = self.accounts.get(site.owner_id)
        if owner is not None and owner.role == "admin":
            s = self.settings
            env = {"discord": s.notify_discord_webhook, "slack": s.notify_slack_webhook,
                   "email": s.notify_email_to if s.smtp_host and s.smtp_from else None}
            for kind, target in env.items():
                if target and kind not in found:
                    found[kind] = target
        return site.name, found

    def _link(self, alert_id: str | None = None) -> str | None:
        base = (self.settings.public_url or "").rstrip("/")
        if not base:
            return None
        return f"{base}/?alert={alert_id}" if alert_id else base + "/"

    # ---- delivery -------------------------------------------------------------------------------------

    def _deliver(self, kind: str, target: str, payload) -> str | None:
        """None if delivered, else a safe description of the last failure."""
        error = None
        for attempt in range(ATTEMPTS):
            try:
                self.deliver(kind, target, payload)
                return None
            except Exception as exc:  # noqa: BLE001 - any failure is retried, then recorded
                error = safe_error(exc)
                wait = getattr(exc, "retry_after", None) or 2 ** attempt
                if getattr(exc, "permanent", False) or wait > MAX_RETRY_WAIT_S or attempt == ATTEMPTS - 1:
                    break
                self.sleep(float(wait))
        return error

    def _handle(self, alert: Alert) -> None:
        if SEVERITY_RANK[alert.severity] <= self._notified_rank(alert.id):
            return  # already told at this severity or higher
        site_name, targets = self.targets(alert.site_id or "")
        if not targets:
            return
        now = self.clock()
        window = self._windows.get(alert.site_id or "")
        if window is None or now - window["start"] >= RATE_WINDOW_S:
            if window and window["suppressed"]:
                self._send_summary(alert.site_id or "", window["suppressed"])
            window = self._windows[alert.site_id or ""] = {"start": now, "count": 0, "suppressed": 0}
        if window["count"] >= RATE_MAX:
            window["suppressed"] += 1
            self._record(alert, None, "suppressed")
            return
        window["count"] += 1
        link = self._link(alert.id)
        for kind, target in targets.items():
            payload = {"discord": messages.discord, "slack": messages.slack, "email": messages.email}[kind](
                alert, site_name, link)
            error = self._deliver(kind, target, payload)
            if error:
                log.warning("Could not send the %s notification for an alert on site %s: %s", kind, alert.site_id, error)
            self._record(alert, kind, "failed" if error else "sent")

    def _send_summary(self, site_id: str, more: int) -> None:
        site_name, targets = self.targets(site_id)
        for kind, target in targets.items():
            error = self._deliver(kind, target, messages.summary(kind, site_name, more, self._link()))
            if error:
                log.warning("Could not send the %s summary for site %s: %s", kind, site_id, error)

    def _due_summaries(self) -> None:
        now = self.clock()
        for site_id, window in list(self._windows.items()):
            if window["suppressed"] and now - window["start"] >= RATE_WINDOW_S:
                self._send_summary(site_id, window["suppressed"])
                self._windows[site_id] = {"start": now, "count": 1, "suppressed": 0}

    def run_once(self, wait: float = 0.0) -> None:
        """Handle everything queued (waiting up to `wait` seconds for the first item), then due summaries."""
        try:
            item = self.queue.get(timeout=wait) if wait else self.queue.get_nowait()
        except queue.Empty:
            item = None
        while item is not None:
            try:
                self._handle(item)
            except Exception:  # noqa: BLE001 - one bad alert must not stop notifications
                log.exception("Notification for an alert failed unexpectedly")
            try:
                item = self.queue.get_nowait()
            except queue.Empty:
                item = None
        self._due_summaries()

    def start(self) -> None:
        def loop():
            while not self._stop.is_set():
                try:
                    self.run_once(wait=1.0)
                except Exception:  # noqa: BLE001
                    log.exception("Notifier loop error; continuing")
        self._thread = threading.Thread(target=loop, name="threatlens-notifier", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
