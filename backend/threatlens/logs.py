"""Structured logs: one JSON object per line on stdout (LOG_JSON=1), which hosts like Render keep and search.
Messages never carry secrets or raw log lines; that is the callers' rule, this only shapes the output."""
from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry = {"time": datetime.fromtimestamp(record.created, timezone.utc).isoformat(timespec="milliseconds"),
                 "level": record.levelname, "logger": record.name, "message": record.getMessage()}
        if record.exc_info:
            entry["exc"] = self.formatException(record.exc_info)
        return json.dumps(entry, ensure_ascii=False)  # newlines are escaped: always one line


def configure(json_logs: bool) -> None:
    """Send ThreatLens's and uvicorn's logs to stdout as JSON. Without it, uvicorn's own format is kept."""
    if not json_logs:
        return
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(logging.INFO)
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        logger = logging.getLogger(name)
        logger.handlers = [handler]
        logger.propagate = False
