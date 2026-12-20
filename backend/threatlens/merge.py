"""How a new detection updates an alert that is still open (the same attack continuing)."""
from __future__ import annotations

from datetime import datetime

from .models import SEVERITY_RANK, Alert

REOPEN_NOTE = "Reopened: fired again after being marked a false positive"
MERGE_WINDOW_S = 30 * 60   # a detection within 30 minutes of the alert's last event continues it
MAX_SOURCES = 50           # detection ids remembered per alert, so re-uploading the same log is a no-op
MAX_DETAILS = 12


def to_epoch(iso: str | None, default: float) -> int:
    if not iso:
        return int(default)
    try:
        return int(datetime.fromisoformat(iso).timestamp())
    except ValueError:
        return int(default)


def merge_alert(old: Alert, new: Alert, max_evidence: int = 8) -> Alert:
    """`old` updated with `new`: counts add, newest evidence kept, severity only goes up, analyst status kept
    (except that a false positive firing again is reopened)."""
    higher = SEVERITY_RANK[new.severity] > SEVERITY_RANK[old.severity]
    details = old.details + [d for d in new.details if d not in old.details]
    status = old.status
    if status == "false_positive":
        status = "new"
        if REOPEN_NOTE not in details:
            details.append(REOPEN_NOTE)
    findings = {f.check: f for f in old.guard_findings + new.guard_findings}
    times = [t for t in (old.first_seen, new.first_seen) if t]
    last = [t for t in (old.last_seen, new.last_seen) if t]
    return old.model_copy(update={
        "title": new.title if higher else old.title,
        "severity": new.severity if higher else old.severity,
        "attack": old.attack + [a for a in new.attack if a not in old.attack],
        "count": old.count + new.count,
        "first_seen": min(times, key=lambda t: to_epoch(t, 0)) if times else None,
        "last_seen": max(last, key=lambda t: to_epoch(t, 0)) if last else None,
        "evidence": (old.evidence + new.evidence)[-max_evidence:],
        "statuses": sorted(set(old.statuses) | set(new.statuses)),
        "details": details[-MAX_DETAILS:],
        "guard_findings": list(findings.values()),
        "status": status,
        "sources": (old.sources + [new.id])[-MAX_SOURCES:],
    })
