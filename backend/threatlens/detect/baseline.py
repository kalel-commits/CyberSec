"""Learned behavioural baseline: what each parameter of a site normally looks like.

Anomaly detection in the style of Kruegel & Vigna (2003): learn, from normal traffic only, the character
classes, length and (for small sets) the exact values of every (path, parameter) pair. A request whose
values break that profile is flagged. It needs no attack examples, so it catches malformed values and
tampering that no signature describes; the price is that it must first learn the site's normal traffic.

Stored as plain JSON (never pickle), so loading a baseline can't execute code.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl

from ..ingest.parser import decode

MIN_OBSERVATIONS = 20   # a parameter seen fewer times is not judged: too little evidence of "normal"
ENUM_MAX_VALUES = 10    # distinct values kept per parameter (informational; a new value alone is not flagged:
                        # on real logs it caught ~1% more CSIC attacks but raised false alarms, e.g. Apache ?C=S&O=A)
LENGTH_FACTOR = 1.5     # longer than 1.5x the longest normal value (and > 8 chars) is anomalous
# Size caps: live traffic (random paths, /product/<id> URLs) must not grow a baseline without limit. Paths and
# parameters past a cap are simply not learned, which means not judged: never a false alarm.
MAX_PATHS = 5000
MAX_PARAMS_PER_PATH = 100
MAX_PARAMS_TOTAL = 20000
MAX_NAME = 40           # parameter names are attacker-controlled: shown truncated
# A parameter the baseline hasn't seen is normal on real sites (share links, utm_*, fbclid, crawler sort links),
# so it is flagged only when the NAME itself is malformed, e.g. "-d allow_url_include=On" (PHP-CGI, CVE-2012-1823).
WELL_FORMED_NAME = re.compile(r"^[A-Za-z0-9_.\-\[\]]{1,40}$")


def char_class(ch: str) -> str:
    if ch.isdigit():
        return "9"
    if ch.isalpha():
        return "a" if ch.isascii() else "u"
    return ch  # every symbol is its own class: ' ( ) < > ; are exactly what matters


def split_request(path_with_query: str, body: str = "") -> tuple[str, list[tuple[str, str]]]:
    path, _, query = path_with_query.partition("?")
    source = query + ("&" + body if body else "")
    source = source.replace("&amp;", "&")  # links HTML-escaped by email clients and CMSs
    return path, [(k, decode(v)) for k, v in parse_qsl(source, keep_blank_values=True)]


@dataclass
class ParamStats:
    count: int = 0
    classes: set[str] = field(default_factory=set)
    max_len: int = 0
    values: set[str] | None = field(default_factory=set)  # kept only while small (enum candidates)

    def add(self, value: str) -> None:
        self.count += 1
        self.classes |= {char_class(c) for c in value}
        self.max_len = max(self.max_len, len(value))
        if self.values is not None:
            self.values.add(value)
            if len(self.values) > ENUM_MAX_VALUES:
                self.values = None  # free-form parameter, stop tracking values


class Baseline:
    def __init__(self) -> None:
        self.paths: dict[str, int] = {}
        self.params: dict[str, dict[str, ParamStats]] = {}
        self.requests = 0
        self.learned_at: str | None = None
        self._param_count = 0

    # ---- learning -------------------------------------------------------------------------
    def learn(self, path_with_query: str, body: str = "") -> None:
        path, params = split_request(path_with_query, body)
        self.requests += 1
        if path not in self.paths and len(self.paths) >= MAX_PATHS:
            return
        self.paths[path] = self.paths.get(path, 0) + 1
        per_path = self.params.setdefault(path, {})
        for name, value in params:
            stats = per_path.get(name)
            if stats is None:
                if len(per_path) >= MAX_PARAMS_PER_PATH or self._param_count >= MAX_PARAMS_TOTAL:
                    continue
                stats = per_path[name] = ParamStats()
                self._param_count += 1
            stats.add(value)
        self.learned_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

    # ---- checking -------------------------------------------------------------------------
    def check(self, path_with_query: str, body: str = "") -> list[str]:
        """Reasons the request falls outside the baseline; empty if it fits (or isn't judged)."""
        path, params = split_request(path_with_query, body)
        if self.paths.get(path, 0) < MIN_OBSERVATIONS:
            return []  # unknown or rarely seen page: not enough evidence (new pages are normal)
        known = self.params.get(path, {})
        reasons: list[str] = []
        for name, value in params:
            shown = name[:MAX_NAME]
            stats = known.get(name)
            if stats is None:
                if not WELL_FORMED_NAME.match(name):
                    reasons.append(f"parameter name '{shown}' is malformed (new parameter with unusual characters)")
                continue
            if stats.count < MIN_OBSERVATIONS:
                continue
            new = sorted({char_class(c) for c in value} - stats.classes)
            if new:
                kinds = " ".join("letters" if c == "a" else "digits" if c == "9" else
                                 "non-ASCII letters" if c == "u" else repr(c) for c in new)
                reasons.append(f"parameter '{shown}': characters never seen in normal traffic: {kinds}")
            if len(value) > max(8, stats.max_len * LENGTH_FACTOR):
                reasons.append(f"parameter '{shown}': much longer than normal (normal maximum {stats.max_len} character{'s' if stats.max_len != 1 else ''})")
        return reasons

    # ---- persistence ----------------------------------------------------------------------
    def summary(self) -> dict:
        return {"requests": self.requests, "paths": len(self.paths),
                "parameters": sum(len(p) for p in self.params.values()),
                "judged_parameters": sum(s.count >= MIN_OBSERVATIONS for p in self.params.values() for s in p.values()),
                "learned_at": self.learned_at}

    def to_dict(self) -> dict:
        return {
            "version": 1, "requests": self.requests, "learned_at": self.learned_at, "paths": self.paths,
            "params": {path: {name: {"count": s.count, "classes": sorted(s.classes), "max_len": s.max_len,
                                     "values": sorted(s.values) if s.values is not None else None}
                              for name, s in ps.items()} for path, ps in self.params.items()},
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Baseline":
        if data.get("version") != 1:
            raise ValueError("unsupported baseline version")
        b = cls()
        b.requests, b.learned_at = int(data["requests"]), data.get("learned_at")
        b.paths = {str(k): int(v) for k, v in data["paths"].items()}
        for path, ps in data["params"].items():
            b.params[path] = {
                name: ParamStats(int(s["count"]), set(s["classes"]), int(s["max_len"]),
                                 set(s["values"]) if s["values"] is not None else None)
                for name, s in ps.items()}
        b._param_count = sum(len(ps) for ps in b.params.values())
        return b

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.to_dict()), encoding="utf-8")
        tmp.replace(path)

    @classmethod
    def load(cls, path: Path) -> "Baseline | None":
        if not path.exists():
            return None
        return cls.from_dict(json.loads(path.read_text(encoding="utf-8")))
