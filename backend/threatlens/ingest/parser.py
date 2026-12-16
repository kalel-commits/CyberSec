"""Parse web server access logs (Apache/Nginx combined format)."""
from __future__ import annotations

import html
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable, Iterator
from urllib.parse import unquote_plus

# 203.0.113.7 - - [16/Dec/2026:10:00:01 +0000] "GET /path?q=1 HTTP/1.1" 200 512 "ref" "ua"
_COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+)(?: (?P<proto>[^"]*))?" '
    r'(?P<status>\d{3}) (?P<size>\d+|-)'
    r'(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)")?'
)
_TIME_FMT = "%d/%b/%Y:%H:%M:%S %z"


@dataclass(frozen=True)
class LogEvent:
    line_no: int
    raw: str
    ip: str
    time: datetime | None
    method: str
    path: str
    status: int
    size: int
    referer: str
    user_agent: str

    @property
    def decoded_path(self) -> str:
        # HTML entities too: "javascript&colon;" is how XSS slips past naive filters.
        return html.unescape(decode(self.path))

    @property
    def inspect_text(self) -> str:
        """Everything an attacker controls, decoded, for pattern matching."""
        return " ".join((self.decoded_path, decode(self.referer), decode(self.user_agent)))


def decode(value: str, rounds: int = 4) -> str:
    """URL-decode until stable (max `rounds`) so multi-encoded payloads (%252e, %%35%63) are caught."""
    for _ in range(rounds):
        decoded = unquote_plus(value)
        if decoded == value:
            break
        value = decoded
    return value


def parse_line(line: str, line_no: int = 0) -> LogEvent | None:
    match = _COMBINED.match(line.strip())
    if not match:
        return None
    g = match.groupdict()
    try:
        ts = datetime.strptime(g["time"], _TIME_FMT)
    except ValueError:
        ts = None
    return LogEvent(
        line_no=line_no,
        raw=line.rstrip("\n"),
        ip=g["ip"],
        time=ts,
        method=g["method"],
        path=g["path"],
        status=int(g["status"]),
        size=0 if g["size"] == "-" else int(g["size"]),
        referer=(g.get("referer") or "").replace('\\"', '"'),
        user_agent=(g.get("ua") or "").replace('\\"', '"'),
    )


def parse_lines(lines: Iterable[str]) -> Iterator[LogEvent]:
    for i, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        event = parse_line(line, i)
        if event is not None:
            yield event
