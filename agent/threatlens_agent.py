#!/usr/bin/env python3
"""ThreatLens log agent: follows web server access logs and ships new lines to ThreatLens.

Standard library only (Python 3.9+), one file. Copy it to the server and run:

    THREATLENS_KEY=tl_... python3 threatlens_agent.py --url https://your-threatlens --file /var/log/nginx/access.log

What it guarantees:
- Starts at the end of each file (``--from-start`` to send what is already there).
- Survives log rotation (rename, including lines still written to the renamed file, or copytruncate) and
  restarts: its position is saved at start-up and after every successful send, so lines are neither lost nor
  sent twice.
- The log file is the buffer: at most ``--buffer`` lines are held in memory, and while ThreatLens is unreachable
  the rest simply waits in the file. It backs off up to 60 s (or as long as ThreatLens asks).
- Never sends half-written lines, never stops on bad bytes, never follows redirects (the key would go with them).
- Masks passwords, tokens, keys, emails and card numbers before anything leaves the server.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import logging
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from typing import Callable, Deque, Dict, List, Optional, Tuple

VERSION = "1.1.0"
AGENT = f"threatlens-agent/{VERSION}"
MAX_LINE_CHARS = 2000
READ_CHUNK = 1 << 20          # at most this many bytes per file per cycle
MAX_BATCH_LINES = 5000        # the server's limit per request
MAX_BATCH_BYTES = 900_000     # raw JSON per request, so even incompressible lines stay under the 1 MiB limit
OLD_FILE_QUIET_S = 30         # a renamed log is read until it has been quiet this long
FINGERPRINT_BYTES = 128       # start of the file, to notice it was truncated and refilled between reads
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}

log = logging.getLogger("threatlens_agent")

# Same rules as backend/threatlens/guard/redact.py (a test keeps them identical).
_RULES = [
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), "[REDACTED_JWT]"),
    ("aws-key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    ("bearer", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{12,}"), "Bearer [REDACTED]"),
    # A parameter whose name ends in a secret word (new_password, user[password], refreshToken, X-Amz-Signature),
    # also inside a URL-encoded URL (?next=%2Flogin%3Fpassword%3D...).
    ("secret-param", re.compile(
        r"(?i)(?:(?<![A-Za-z0-9_.\-\[\]])|(?<=%3[fF])|(?<=%26))"
        r"([A-Za-z0-9_.\-\[]*?(?:password|passwd|pwd|pass|secret|token|api[_-]?key|apikey|auth|session(?:id)?"
        r"|signature|credentials?)\]?)(=|%3[dD])((?:(?!%26)[^&\s\"'])+)"),
     r"\1\2[REDACTED]"),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    ("card", re.compile(r"\b(?:\d[ -]?){13,16}\b"), "[REDACTED_CARD]"),
]


def redact_line(line: str) -> str:
    for _, pattern, replacement in _RULES:
        line = pattern.sub(replacement, line)
    return line


def _file_id(st: os.stat_result) -> str:
    return f"{st.st_dev}:{st.st_ino}"


def _fingerprint(path: str, length: int) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read(length)).hexdigest()[:16]


Line = Tuple[str, str, int]  # text, file id, byte offset just after it


class FileFollower:
    """Reads complete new lines from one log file, following it across rotation and truncation.

    No file handle is kept between reads (a held handle would block rotation on Windows). After a rename the
    old file is found again by its identity among its siblings and read until it has been quiet for 30 s, since
    the web server keeps writing to it until it reopens its logs. The current file's first bytes are
    fingerprinted, so a truncate-and-refill between two reads is noticed even when the file grew past the offset.
    """

    def __init__(self, path: str, saved: Optional[dict] = None, from_start: bool = False):
        self.path = path
        self.file_id: Optional[str] = None
        self.offset = 0
        self.fp: Optional[Tuple[int, str]] = None   # (length, hash) of the current file's start
        self.old: Optional[dict] = None             # {"id", "offset", "path", "quiet_since"}
        self._skip_rest = False                     # inside a line longer than a whole read: drop its tail
        try:
            st = os.stat(path)
        except OSError:
            st = None
        if saved:
            if st is not None and _file_id(st) == saved["id"]:
                self.file_id, self.offset = saved["id"], int(saved["offset"])
                if saved.get("fp"):
                    self.fp = (int(saved["fp"][0]), saved["fp"][1])
                if saved.get("old"):
                    self.old = {"id": saved["old"]["id"], "offset": int(saved["old"]["offset"]), "quiet_since": None}
            else:  # rotated while the agent was stopped: finish the saved file, then the new one from its start
                self.old = {"id": saved["id"], "offset": int(saved["offset"]), "quiet_since": None}
                self.file_id = _file_id(st) if st is not None else None
        elif st is not None:
            self.file_id, self.offset = _file_id(st), (0 if from_start else st.st_size)
        if self.file_id is not None and self.fp is None:
            self._take_fingerprint()

    def position(self) -> dict:
        pos = {"id": self.file_id, "offset": self.offset, "fp": list(self.fp) if self.fp else None}
        if self.old:
            pos["old"] = {"id": self.old["id"], "offset": self.old["offset"]}
        return pos

    def _take_fingerprint(self) -> None:
        try:
            size = os.stat(self.path).st_size
            length = min(size, FINGERPRINT_BYTES)
            self.fp = (length, _fingerprint(self.path, length)) if length else None
        except OSError:
            self.fp = None

    def _find_by_id(self, file_id: str) -> Optional[str]:
        folder, base = os.path.split(os.path.abspath(self.path))
        try:
            names = [n for n in os.listdir(folder) if n.startswith(base) and n != base]
        except OSError:
            return None
        for name in names:
            candidate = os.path.join(folder, name)
            try:
                if _file_id(os.stat(candidate)) == file_id:
                    return candidate
            except OSError:
                continue
        return None

    def _read(self, path: str, offset: int, file_id: str, max_bytes: int, max_lines: int) -> Tuple[List[Line], int]:
        """Up to `max_lines` complete lines from `path` at `offset`, and the offset after the last one consumed."""
        with open(path, "rb") as f:
            f.seek(offset)
            data = f.read(max_bytes)
        out: List[Line] = []
        pos = 0
        if self._skip_rest:  # the tail of a giant line already sent (cut): skip to its end
            nl = data.find(b"\n")
            if nl < 0:
                return [], offset + len(data)
            pos, self._skip_rest = nl + 1, False
        while len(out) < max_lines:
            nl = data.find(b"\n", pos)
            if nl < 0:
                break
            text = data[pos:nl].rstrip(b"\r").decode("utf-8", errors="replace")
            pos = nl + 1
            if text:
                out.append((text, file_id, offset + pos))
        if not out and pos == 0 and len(data) == max_bytes and max_lines > 0:
            # one line longer than a whole read: send its start (it is cut anyway), skip the rest
            out.append((data[: MAX_LINE_CHARS * 4].decode("utf-8", errors="replace"), file_id, offset + len(data)))
            pos, self._skip_rest = len(data), True
        return out, offset + pos

    def read_lines(self, now: float, max_bytes: int = READ_CHUNK, max_lines: int = 10 ** 9) -> List[Line]:
        lines: List[Line] = []
        try:
            st: Optional[os.stat_result] = os.stat(self.path)
        except OSError:
            st = None  # between rename and re-create
        if st is not None:
            current = _file_id(st)
            if self.file_id is None:
                self.file_id, self.offset, self.fp = current, 0, None
            elif current != self.file_id:
                self.old = {"id": self.file_id, "offset": self.offset, "quiet_since": None}
                self.file_id, self.offset, self.fp, self._skip_rest = current, 0, None, False
            elif st.st_size < self.offset or (self.fp and self.fp[1] != self._safe_fp(self.fp[0])):
                self.offset, self.fp, self._skip_rest = 0, None, False  # truncated in place (copytruncate)
        if self.old is not None:
            lines.extend(self._drain_old(now, max_bytes, max_lines))
        if st is None or len(lines) >= max_lines:
            return lines
        try:
            new, self.offset = self._read(self.path, self.offset, self.file_id, max_bytes, max_lines - len(lines))
        except OSError:
            return lines
        if self.fp is None or self.fp[0] < FINGERPRINT_BYTES:
            self._take_fingerprint()
        return lines + new

    def _safe_fp(self, length: int) -> Optional[str]:
        try:
            return _fingerprint(self.path, length)
        except OSError:
            return None

    def _drain_old(self, now: float, max_bytes: int, max_lines: int) -> List[Line]:
        old = self.old
        assert old is not None
        path = old.get("path")
        if not path or not os.path.exists(path):
            path = old["path"] = self._find_by_id(old["id"])
        if path is None:  # moved away or compressed: nothing more to read
            self.old = None
            return []
        try:
            got, old["offset"] = self._read(path, old["offset"], old["id"], max_bytes, max_lines)
        except OSError:
            got = []
        if got:
            old["quiet_since"] = None
        elif old["quiet_since"] is None:
            old["quiet_since"] = now
        elif now - old["quiet_since"] >= OLD_FILE_QUIET_S:
            self.old = None
        return got


Sender = Callable[[dict], int]


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the key to another address (perhaps over plain http) and drop the POST body."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


class HttpSender:
    """POSTs a batch as gzip JSON with the site key. Returns the HTTP status, or 0 if ThreatLens wasn't reached
    or the answer didn't come from ThreatLens. After a 429, `retry_after` holds the seconds asked for."""

    def __init__(self, url: str, key: str, timeout: float = 30):
        url = url.rstrip("/")
        self.url = url if url.endswith("/api/v1/ingest") else url + "/api/v1/ingest"
        self.key, self.timeout = key, timeout
        self.retry_after: Optional[float] = None
        self.location: Optional[str] = None
        self._opener = urllib.request.build_opener(_NoRedirects)

    def __call__(self, body: dict) -> int:
        self.retry_after = self.location = None
        request = urllib.request.Request(
            self.url, data=gzip.compress(json.dumps(body).encode("utf-8")), method="POST",
            headers={"Authorization": f"Bearer {self.key}", "Content-Type": "application/json",
                     "Content-Encoding": "gzip", "User-Agent": AGENT})
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                status, answer = response.status, response.read(65536)
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                try:
                    self.retry_after = max(1.0, min(300.0, float(exc.headers.get("Retry-After", ""))))
                except ValueError:
                    pass
            self.location = exc.headers.get("Location") if 300 <= exc.code < 400 else None
            return exc.code
        except (urllib.error.URLError, OSError, ValueError) as exc:
            log.warning("ThreatLens not reachable: %s", getattr(exc, "reason", exc))
            return 0
        try:
            ok = isinstance(json.loads(answer), dict) and "accepted" in json.loads(answer)
        except ValueError:
            ok = False
        if not ok:
            log.warning("The address answered, but not as ThreatLens does: check --url")
            return 0
        return status


class Agent:
    def __init__(self, files: List[str], sender: Sender, state_path: str, from_start: bool = False,
                 batch_lines: int = 500, interval: float = 5.0, heartbeat: float = 60.0, buffer_max: int = 10000):
        self.sender, self.state_path = sender, state_path
        self.batch_lines, self.interval, self.heartbeat = batch_lines, interval, heartbeat
        self.buffer: Deque[Tuple[str, str, str, int]] = deque()  # (line, path, file id, end offset)
        self.buffer_max = buffer_max
        self.dropped = 0          # lines ThreatLens refused for good (reported with the next batch)
        self.dropped_total = 0
        self.failures = 0
        self.backoff_until = 0.0
        self._said: set = set()   # error messages already logged once
        self._last_send = float("-inf")
        self._last_contact: Optional[float] = None
        self._state_warned = False
        saved = self._load_state()
        self.followers: List[FileFollower] = []
        seen = set()
        for path in files:
            real = os.path.realpath(path)
            if real in seen:
                continue  # the same file twice (or a link to it) would send every line twice
            seen.add(real)
            self.followers.append(FileFollower(path, saved.get(path), from_start=from_start))
        # Committed positions: of the last line ThreatLens accepted per file, or where we started. Saved now,
        # so a restart before the first successful send still starts here, not at the (later) end.
        self.positions: Dict[str, dict] = {f.path: saved.get(f.path) or f.position() for f in self.followers}
        self._save_state()

    # ---- state --------------------------------------------------------------------------------------

    def _load_state(self) -> Dict[str, dict]:
        try:
            with open(self.state_path, encoding="utf-8") as f:
                files = json.load(f).get("files", {})
            return {p: v for p, v in files.items() if isinstance(v, dict) and v.get("id") and "offset" in v}
        except (OSError, ValueError, AttributeError):
            return {}

    def _save_state(self) -> None:
        tmp = self.state_path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"version": 2, "files": self.positions}, f)
            os.replace(tmp, self.state_path)
            self._state_warned = False
        except OSError as exc:
            if not self._state_warned:
                log.warning("Could not save position to %s: %s", self.state_path, exc)
                self._state_warned = True

    def _commit(self, batch: List[Tuple[str, str, str, int]]) -> None:
        followers = {f.path: f for f in self.followers}
        for _, path, file_id, end in batch:
            pos = self.positions.get(path) or {}
            if pos.get("id") == file_id:
                pos["offset"] = end
            elif (pos.get("old") or {}).get("id") == file_id:
                pos["old"]["offset"] = end
            else:  # first accepted line of a file that replaced the previous one
                pos = {"id": file_id, "offset": end, "old": {"id": pos["id"], "offset": pos["offset"]}
                       if pos.get("id") else None}
            follower = followers.get(path)
            if follower and follower.file_id == pos["id"]:
                pos["fp"] = list(follower.fp) if follower.fp else None
            self.positions[path] = pos
        for path, pos in self.positions.items():  # forget an old file once it is fully read and sent
            old, follower = pos.get("old"), followers.get(path)
            if old and (follower is None or follower.old is None or follower.old["id"] != old["id"]) \
                    and not any(b[2] == old["id"] for b in self.buffer):
                pos["old"] = None
        self._save_state()

    # ---- one cycle ----------------------------------------------------------------------------------

    def _read(self, now: float) -> int:
        """Fill the buffer from the files, never past `buffer_max`: the rest waits in the files."""
        added = 0
        for follower in self.followers:
            room = self.buffer_max - len(self.buffer)
            if room <= 0:
                break
            for text, file_id, end in follower.read_lines(now, max_lines=room):
                self.buffer.append((redact_line(text)[:MAX_LINE_CHARS], follower.path, file_id, end))
                added += 1
        return added

    def step(self, now: float) -> None:
        first = self._last_contact is None
        if first:
            self._last_contact = now
        self._read(now)
        if first and not self.buffer:
            self._last_send = now  # nothing waiting at start: new lines wait for the interval as usual
        if now < self.backoff_until:
            return
        while len(self.buffer) >= self.batch_lines:
            if not self._send(now):
                return
        if self.buffer and now - self._last_send >= self.interval:
            self._send(now)
        elif not self.buffer and now - self._last_contact >= self.heartbeat:
            self._send(now)

    def flush(self, now: float) -> bool:
        """Send everything the files hold now (for --once). True if all of it was accepted."""
        while True:
            added = self._read(now)
            while self.buffer:
                if not self._send(now):
                    return False
            if added == 0:
                return self.dropped_total == 0

    def _take(self) -> int:
        n, size = 0, 100
        for line, *_ in self.buffer:
            size += len(line.encode("utf-8", errors="replace")) + 4
            if n >= MAX_BATCH_LINES or (n and size > MAX_BATCH_BYTES):
                break
            n += 1
        return n

    def _say_once(self, message: str, *args) -> None:
        if message not in self._said:
            log.error(message, *args)
            self._said.add(message)

    def _send(self, now: float) -> bool:
        n = self._take()
        batch = [self.buffer[i] for i in range(n)]
        body = {"lines": [b[0] for b in batch], "dropped": self.dropped, "agent": AGENT}
        status = self.sender(body)
        if 200 <= status < 300 or status in (400, 413, 422):
            if not 200 <= status < 300:  # the server will never take this batch: skip it rather than stall
                log.error("ThreatLens refused a batch of %d lines (HTTP %d); skipped", n, status)
            for _ in range(n):
                self.buffer.popleft()
            self._commit(batch)
            if 200 <= status < 300:
                self.dropped = 0
            else:
                self.dropped += n
                self.dropped_total += n
            self.failures, self._last_send, self._last_contact = 0, now, now
            return True
        if status in (401, 403):
            self._say_once("ThreatLens key rejected (HTTP %d): check THREATLENS_KEY; retrying every 60 s", status)
            self.backoff_until = now + 60
            return False
        if 300 <= status < 400:
            self._say_once("ThreatLens answered with a redirect (HTTP %d to %s): set --url to the final https "
                           "address; retrying every 60 s", status, getattr(self.sender, "location", None) or "?")
            self.backoff_until = now + 60
            return False
        self.failures += 1
        wait = min(60.0, 2.0 ** (self.failures - 1))
        if status == 429 and getattr(self.sender, "retry_after", None):
            wait = float(self.sender.retry_after)  # type: ignore[attr-defined]
        self.backoff_until = now + wait
        return False

    def run(self, poll: float = 0.5) -> None:
        while True:
            try:
                self.step(time.monotonic())
            except Exception:  # one bad cycle must never stop the agent
                log.exception("Agent cycle failed; continuing")
            time.sleep(poll)


def check_url(url: str, allow_http: bool) -> Optional[str]:
    """None if the URL is acceptable, else why not."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https" and parts.hostname:
        return None
    if parts.scheme == "http" and parts.hostname:
        if parts.hostname in LOCAL_HOSTS or allow_http:
            return None
        return ("Use an https:// URL: the site key must not travel in clear text "
                "(--allow-http only on a private network, such as the docker-compose demo).")
    return "The URL must start with https://"


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Ship web server access logs to ThreatLens.")
    p.add_argument("--url", default=os.getenv("THREATLENS_URL"), help="ThreatLens address (or THREATLENS_URL)")
    p.add_argument("--key", default=os.getenv("THREATLENS_KEY"), help="site key (prefer the THREATLENS_KEY env)")
    p.add_argument("--file", action="append", required=True, help="access log to follow (repeatable)")
    p.add_argument("--state", default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                    "threatlens-agent.state.json"))
    p.add_argument("--from-start", action="store_true", help="also send what the files already contain")
    p.add_argument("--once", action="store_true", help="send what is there now, then exit")
    p.add_argument("--allow-http", action="store_true", help="allow http:// to a non-local host")
    p.add_argument("--buffer", type=int, default=10000, help="most lines held in memory (the rest wait in the file)")
    p.add_argument("-v", "--verbose", action="store_true")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    if not args.url or not args.key:
        print("Set --url and THREATLENS_KEY (or --key).", file=sys.stderr)
        return 2
    problem = check_url(args.url, args.allow_http)
    if problem:
        print(problem, file=sys.stderr)
        return 2
    agent = Agent(args.file, HttpSender(args.url, args.key), args.state, from_start=args.from_start,
                  buffer_max=args.buffer)
    log.info("%s sending %s to %s", AGENT, ", ".join(args.file), args.url)  # never any part of the key
    if args.once:
        return 0 if agent.flush(time.monotonic()) else 1
    try:
        agent.run()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
