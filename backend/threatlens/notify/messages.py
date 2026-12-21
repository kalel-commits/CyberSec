"""Notification texts. Evidence is attacker-controlled: it is cut, flattened to one line and put in a code
block it can't close; Discord mentions are disabled outright and Slack's control characters escaped, so a log
line saying "@everyone" or "<!channel>" pings nobody."""
from __future__ import annotations

import ipaddress
import re

from ..models import SILENT_RULE, Alert

EVIDENCE_CHARS = 120
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _flat(text: str, limit: int) -> str:
    return _CONTROL.sub(" ", text).replace("`", "ˋ")[:limit]


def _evidence(alert: Alert) -> str:
    return _flat(alert.evidence[0], EVIDENCE_CHARS) if alert.evidence else ""


def _facts(alert: Alert) -> str:
    if alert.rule_id == SILENT_RULE:
        return f"{_flat(alert.owasp, 80)} · last contact {_flat(alert.last_seen or 'unknown', 40)}"
    requests = f"{alert.count} request{'s' if alert.count != 1 else ''}"
    return f"{_flat(alert.owasp, 80)} · from {_source(alert.src_ip)} · {requests}"


def _source(ip: str) -> str:
    """The log's client field is attacker-controlled when it comes from X-Forwarded-For: show it only if it is an
    IP address, so "[Reset password](https://evil.example)" can't become a link outside the code block."""
    try:
        return str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        return "(not an IP address)"


def _slack_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def discord(alert: Alert, site_name: str, link: str | None) -> dict:
    text = (f"**{alert.severity.upper()}** {_flat(alert.title, 120)} on {_flat(site_name, 60)}\n{_facts(alert)}\n"
            f"```\n{_evidence(alert)}\n```" + (f"\n{link}" if link else ""))
    return {"username": "ThreatLens", "content": text, "allowed_mentions": {"parse": []}}


def slack(alert: Alert, site_name: str, link: str | None) -> dict:
    text = (f"*{alert.severity.upper()}* {_slack_escape(_flat(alert.title, 120))} on "
            f"{_slack_escape(_flat(site_name, 60))}\n{_slack_escape(_facts(alert))}\n"
            f"```{_slack_escape(_evidence(alert))}```" + (f"\n{_slack_escape(link)}" if link else ""))
    return {"text": text}


def email(alert: Alert, site_name: str, link: str | None) -> tuple[str, str]:
    subject = _flat(f"[ThreatLens] {alert.severity.upper()}: {alert.title} on {site_name}", 200)
    body = (f"{alert.severity.upper()}: {alert.title}\nSite: {_flat(site_name, 60)}\n{_facts(alert)}\n\n"
            f"First request (as logged, cut to {EVIDENCE_CHARS} characters):\n    {_evidence(alert)}\n"
            + (f"\nOpen the alert: {link}\n" if link else ""))
    return subject, body


def summary(kind: str, site_name: str, more: int, link: str | None):
    text = f"{more} more alert{'s' if more != 1 else ''} on {_flat(site_name, 60)} in the last 10 minutes " \
           f"(not sent one by one, to keep this channel readable)."
    if kind == "discord":
        return {"username": "ThreatLens", "content": text + (f"\n{link}" if link else ""),
                "allowed_mentions": {"parse": []}}
    if kind == "slack":
        return {"text": _slack_escape(text) + (f"\n{_slack_escape(link)}" if link else "")}
    return _flat(f"[ThreatLens] {more} more alerts on {site_name}", 200), text + (f"\n\n{link}\n" if link else "\n")


def test(kind: str, site_owner: str):
    text = f"ThreatLens test message for {_flat(site_owner, 40)}: this channel will receive alerts for real attacks."
    if kind == "discord":
        return {"username": "ThreatLens", "content": text, "allowed_mentions": {"parse": []}}
    if kind == "slack":
        return {"text": _slack_escape(text)}
    return "[ThreatLens] Test message", text + "\n"
