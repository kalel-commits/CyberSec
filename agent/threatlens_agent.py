#!/usr/bin/env python3
"""ThreatLens log agent: follows web server access logs and ships new lines to ThreatLens.

Standard library only (Python 3.9+), one file. Copy it to the server and run:

    THREATLENS_KEY=tl_... python3 threatlens_agent.py --url https://your-threatlens --file /var/log/nginx/access.log

What it guarantees:
- Starts at the end of each file (``--from-start`` to send what is already there).
- Survives log rotation (rename or copytruncate) and restarts: its position is saved after every successful send,
  so lines are neither lost nor sent twice.
- Never sends half-written lines, never stops on bad bytes, never holds more than ``--buffer`` lines in memory
  (the oldest are dropped and the count is reported), backs off up to 60 s when ThreatLens is unreachable.
- Masks passwords, tokens, keys, emails and card numbers before anything leaves the server.
"""
from __future__ import annotations

import argparse
import gzip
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

VERSION = "1.0.0"
AGENT = f"threatlens-agent/{VERSION}"
MAX_LINE_CHARS = 2000
READ_CHUNK = 1 << 20          # at most this many bytes per file per cycle
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}

log = logging.getLogger("threatlens_agent")

# Same rules as backend/threatlens/guard/redact.py (a test keeps them identical).
_RULES = [
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), "[REDACTED_JWT]"),
    ("aws-key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    ("bearer", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{12,}"), "Bearer [REDACTED]"),
    ("secret-param", re.compile(
        r"(?i)\b(password|passwd|pwd|pass|secret|token|api[_-]?key|apikey|access[_-]?token|auth|session(id)?|client[_-]?secret)=([^&\s\"']+)"),
     r"\1=[REDACTED]"),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    ("card", re.compile(r"\b(?:\d[ -]?){13,16}\b"), "[REDACTED_CARD]"),
]


def redact_line(line: str) -> str:
    for _, pattern, replacement in _RULES:
        line = pattern.sub(replacement, line)
    return line


def _file_id(st: os.stat_result) -> str:
    return f"{st.st_dev}:{st.st_ino}"


class FileFollower:
    """Reads complete new lines from one log file, following it across rotation and truncation.

    No file handle is kept between reads (a held handle would block rotation on Windows). After a rename-style
    rotation the old file is found again by its identity among its siblings, and its unread end is read first.
    """

    def __init__(self, path: str, offset: Optional[int] = None, file_id: Optional[str] = None,
                 from_start: bool = False):
        self.path = path
        self.offset, self.file_id = offset, file_id
        if file_id is None:
            try:
                st = os.stat(path)
                self.file_id, self.offset = _file_id(st), (0 if from_start else st.st_size)
            except OSError:
                self.file_id, self.offset = None, 0  # appears later: read it from its start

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

    def _read(self, path: str, offset: int, file_id: str, max_bytes: int) -> Tuple[List[Tuple[str, str, int]], int]:
        """Complete lines from `path` at `offset`, each with (text, file id, end offset); and the new offset."""
        with open(path, "rb") as f:
            f.seek(offset)
            data = f.read(max_bytes)
        end = data.rfind(b"\n")
        if end < 0:
            if len(data) < max_bytes:
                return [], offset  # a half-written line: wait for its newline
            end = len(data) - 1  # one giant line with no newline in sight: take it (it is cut anyway)
        out, pos = [], offset
        for raw in data[: end + 1].split(b"\n")[:-1] if data[end:end + 1] == b"\n" else [data[: end + 1]]:
            pos += len(raw) + 1
            text = raw.rstrip(b"\r").decode("utf-8", errors="replace")
            if text:
                out.append((text, file_id, pos))
        return out, offset + end + 1

    def read_lines(self, max_bytes: int = READ_CHUNK) -> List[Tuple[str, str, int]]:
        try:
            st = os.stat(self.path)
        except OSError:
            return []  # between rename and re-create: try again next cycle
        current = _file_id(st)
        lines: List[Tuple[str, str, int]] = []
        if self.file_id is not None and current != self.file_id:
            old = self._find_by_id(self.file_id)
            if old is not None:  # rotated by rename: finish the old file first
                try:
                    rest, _ = self._read(old, self.offset or 0, self.file_id, max_bytes)
                    lines.extend(rest)
                except OSError:
                    pass
            self.file_id, self.offset = current, 0
        elif self.file_id is None:
            self.file_id, self.offset = current, 0
        elif st.st_size < (self.offset or 0):
            self.offset = 0  # truncated in place (copytruncate)
        try:
            new, self.offset = self._read(self.path, self.offset or 0, current, max_bytes)
        except OSError:
            return lines
        return lines + new


Sender = Callable[[dict], int]


class HttpSender:
    """POSTs a batch as gzip JSON with the site key. Returns the HTTP status, or 0 if the server wasn't reached."""

    def __init__(self, url: str, key: str, timeout: float = 30):
        url = url.rstrip("/")
        self.url = url if url.endswith("/api/v1/ingest") else url + "/api/v1/ingest"
        self.key, self.timeout = key, timeout

    def __call__(self, body: dict) -> int:
        request = urllib.request.Request(
            self.url, data=gzip.compress(json.dumps(body).encode("utf-8")), method="POST",
            headers={"Authorization": f"Bearer {self.key}", "Content-Type": "application/json",
                     "Content-Encoding": "gzip", "User-Agent": AGENT})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return response.status
        except urllib.error.HTTPError as exc:
            return exc.code
        except (urllib.error.URLError, OSError, ValueError) as exc:
            log.warning("ThreatLens not reachable: %s", getattr(exc, "reason", exc))
            return 0


class Agent:
    def __init__(self, files: List[str], sender: Sender, state_path: str, from_start: bool = False,
                 batch_lines: int = 500, interval: float = 5.0, heartbeat: float = 60.0, buffer_max: int = 10000):
        self.sender, self.state_path = sender, state_path
        self.batch_lines, self.interval, self.heartbeat = batch_lines, interval, heartbeat
        self.buffer: Deque[Tuple[str, str, str, int]] = deque()  # (line, path, file id, end offset)
        self.buffer_max = buffer_max
        self.dropped = 0
        self.failures = 0
        self.backoff_until = 0.0
        self._key_rejected_logged = False
        self._last_send = float("-inf")
        self._last_contact: Optional[float] = None
        self.positions: Dict[str, dict] = self._load_state()
        self.followers = []
        for path in files:
            saved = self.positions.get(path)
            if saved:
                self.followers.append(FileFollower(path, int(saved["offset"]), saved["id"]))
            else:
                self.followers.append(FileFollower(path, from_start=from_start))

    # ---- state --------------------------------------------------------------------------------------

    def _load_state(self) -> Dict[str, dict]:
        try:
            with open(self.state_path, encoding="utf-8") as f:
                files = json.load(f).get("files", {})
            return {p: v for p, v in files.items() if isinstance(v, dict) and "id" in v and "offset" in v}
        except (OSError, ValueError, AttributeError):
            return {}

    def _save_state(self) -> None:
        tmp = self.state_path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"version": 1, "files": self.positions}, f)
            os.replace(tmp, self.state_path)
        except OSError as exc:
            log.warning("Could not save position to %s: %s", self.state_path, exc)

    # ---- one cycle ----------------------------------------------------------------------------------

    def step(self, now: float) -> None:
        if self._last_contact is None:
            self._last_contact = now
        for follower in self.followers:
            for text, file_id, end in follower.read_lines():
                self.buffer.append((redact_line(text)[:MAX_LINE_CHARS], follower.path, file_id, end))
        while len(self.buffer) > self.buffer_max:
            self.buffer.popleft()
            self.dropped += 1
        if now < self.backoff_until:
            return
        while len(self.buffer) >= self.batch_lines:
            if not self._send(now, self.batch_lines):
                return
        if self.buffer and now - self._last_send >= self.interval:
            self._send(now, len(self.buffer))
        elif not self.buffer and now - self._last_contact >= self.heartbeat:
            self._send(now, 0)

    def flush(self, now: float) -> bool:
        """Read what is there and send all of it now (for --once). True if everything was sent."""
        self.step(now)
        while self.buffer and now >= self.backoff_until:
            if not self._send(now, min(self.batch_lines, len(self.buffer))):
                return False
        return not self.buffer

    def _send(self, now: float, n: int) -> bool:
        batch = [self.buffer[i] for i in range(n)]
        body = {"lines": [b[0] for b in batch], "dropped": self.dropped, "agent": AGENT}
        status = self.sender(body)
        if 200 <= status < 300 or status in (400, 413, 422):
            if not 200 <= status < 300:  # the server will never take this batch: skip it rather than stall
                log.error("ThreatLens refused a batch of %d lines (HTTP %d); skipped", n, status)
            for _ in range(n):
                self.buffer.popleft()
            for _, path, file_id, end in batch:
                self.positions[path] = {"id": file_id, "offset": end}
            self._save_state()
            self.dropped = 0 if 200 <= status < 300 else self.dropped + n
            self.failures, self._last_send, self._last_contact = 0, now, now
            return True
        if status in (401, 403):
            if not self._key_rejected_logged:
                log.error("ThreatLens key rejected (HTTP %d): check THREATLENS_KEY; retrying every 60 s", status)
                self._key_rejected_logged = True
            self.backoff_until = now + 60
            return False
        self.failures += 1
        self.backoff_until = now + min(60.0, 2.0 ** (self.failures - 1))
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
    p.add_argument("--buffer", type=int, default=10000, help="most lines kept in memory while ThreatLens is down")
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
    log.info("%s sending %s to %s with key %s...", AGENT, ", ".join(args.file), args.url, args.key[:7])
    if args.once:
        return 0 if agent.flush(time.monotonic()) else 1
    try:
        agent.run()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
