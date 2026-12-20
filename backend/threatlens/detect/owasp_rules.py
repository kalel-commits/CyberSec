"""Deterministic detections for the OWASP Top 10 (2025) in web access logs.

The rules are the source of truth for *what* was detected. The LLM only
explains and prioritises: it never creates or deletes alerts, which keeps
false negatives independent of model behaviour and blocks prompt injection
from hiding an attack.
"""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

from ..guard import injection
from .baseline import Baseline
from ..ingest.parser import LogEvent
from ..models import SEVERITY_RANK, Alert, GuardFinding, Severity

A01 = "A01:2025 Broken Access Control"
A02 = "A02:2025 Security Misconfiguration"
A03 = "A03:2025 Software Supply Chain Failures"
A04 = "A04:2025 Cryptographic Failures"
A05 = "A05:2025 Injection"
A07 = "A07:2025 Authentication Failures"
A08 = "A08:2025 Software or Data Integrity Failures"
A10 = "A10:2025 Mishandling of Exceptional Conditions"
LLM01 = "LLM01:2025 Prompt Injection"


@dataclass(frozen=True)
class SignatureRule:
    id: str
    title: str
    owasp: str
    attack: tuple[str, ...]
    severity: Severity
    pattern: re.Pattern[str]
    field: str = "all"  # "all" | "path" | "ua"
    escalate_on_success: bool = False  # raise severity if any match got a 2xx
    unless: tuple[str, ...] = ()  # stay quiet if one of these more specific rules matched the same request
    only_status: tuple[int, ...] = ()  # fire only for these response codes (e.g. 404: the probed thing isn't here)
    campaign: bool = False  # one alert for all source IPs (botnet scanning), not one per IP

    def matches(self, event: LogEvent) -> bool:
        if self.only_status and event.status not in self.only_status:
            return False
        return bool(self.pattern.search(_field_text(event, self.field)))


def _rx(p: str) -> re.Pattern[str]:
    return re.compile(p, re.I)


SIGNATURES: list[SignatureRule] = [
    SignatureRule("WEB-SQLI", "SQL injection attempt", A05, ("T1190",), "high", _rx(
        r"('|\")\s*(or|and)\s+('?\d+'?\s*=\s*'?\d+|'[^']*'\s*=\s*'|'')|('|\"|\))\s*(or|and|\|\|)\s*(\(*\s*('|\")|\d+\s*[=<>]|(true|false)\b)"
        r"|union(\s|/\*.*?\*/)+(all\s+)?select"
        r"|information_schema|\b(sleep|benchmark|pg_sleep)\s*\(|waitfor\s+delay|;\s*(drop|insert|update|delete)\s"
        r"|'\s*--|\bxp_cmdshell\b|extractvalue\s*\(|load_file\s*\("), "path"),
    SignatureRule("WEB-XSS", "Cross-site scripting attempt", A05, ("T1190",), "medium", _rx(
        r"<\s*/?\s*script|j\s*a\s*v\s*a\s*s\s*c\s*r\s*i\s*p\s*t\s*:|vbscript\s*:|data\s*:\s*text/html"
        r"|\bon(error|load|mouseover|focus|click|toggle|begin|start|animationstart)\s*=|<\s*(svg|img|iframe|body|details|video|audio)[^>]*on\w+\s*="
        r"|<\s*(object|embed|applet|base|meta|math|link)\b|xlink:href|expression\s*\(|srcdoc\s*=|<\s*(style|layer|xss)\b|-moz-binding|\b(livescript|mocha)\s*:"
        r"|document\.(cookie|location)|alert\s*\(|<\s*iframe"), "path"),
    SignatureRule("WEB-CMDI", "OS command injection attempt", A05, ("T1190", "T1059.004"), "critical", _rx(
        r"(;|\||&&|`|\$\(|\n|\r)\s*((/usr)?/bin/)?(id\b|whoami\b|uname\b|cat\s+/|ls\b|pwd\b|wget\s|curl\s|nc\s|ping\s+-|sleep\s+\d|bash\b|sh\s+-|python\s+-c|perl\s+-e|net\s+user|type\s+[a-z]:\\\\|dir\b|ipconfig|systeminfo)"
        r"|/bin/(ba)?sh\b|\bnc\s+-e\b"), "path"),
    SignatureRule("WEB-TRAVERSAL", "Path traversal / local file inclusion", A01, ("T1190", "T1083"), "high", _rx(
        r"\.\.%?[/\\]|/etc/(passwd|shadow|hosts|group|issue)|[a-z]:[\\/](windows|winnt|inetpub|boot\.ini)"
        r"|/(var/log|apache2?/logs|usr/local/apache2?/logs)/|(?<=[/\\])(access|error)_log\b|(?<![\w.])(global\.asa|win\.ini|boot\.ini)\b|php://(filter|input)|/proc/self/environ|%00|\x00"),
        "path", escalate_on_success=True, unless=("WEB-CMDI", "WEB-SSRF", "WEB-WEBSHELL")),
    SignatureRule("WEB-SSRF", "Server-side request forgery attempt", A01, ("T1190",), "high", _rx(
        r"[?&](url|uri|dest|target|redirect|next|image|feed|host|callback)=\s*"
        r"(https?://)?(127\.0\.0\.1|localhost|0\.0\.0\.0|169\.254\.169\.254|metadata\.google\.internal|\[::1\]|10\.\d+\.\d+\.\d+|192\.168\.)"
        r"|[?&]\w+=\s*(file|gopher|dict)://"), "path"),
    SignatureRule("WEB-SENSITIVE-FILE", "Sensitive file or config probe", A02, ("T1595.002", "T1552.001"), "medium", _rx(
        r"/\.(env|git/(config|HEAD)|aws/credentials|DS_Store|htpasswd|htaccess|svn)\b|(^|[=/])\.?\.?/?\.ht(access|passwd)\b|/(wp-config|config|settings|database)\.(php|json|yml|yaml)\.(bak|old|save|swp|orig)"
        r"|/(phpinfo\.php|server-status|actuator/(env|heapdump)|web\.config|backup\.(zip|tar\.gz|sql))\b"),
        "path", escalate_on_success=True),
    SignatureRule("WEB-BACKUP-FILE", "Backup or editor file probe", A02, ("T1595.002", "T1083"), "low", _rx(
        r"^[^?]*(\.(bak|old|orig|save|swp|swo|tmp|inc|copy)|~)(\?|$)"), "path", escalate_on_success=True,
        unless=("WEB-SENSITIVE-FILE",)),
    SignatureRule("WEB-CRLF", "CRLF / HTTP header injection", A05, ("T1190",), "medium", _rx(
        r"[\r\n]\s*[\w-]+\s*:|\b(set-cookie|location|content-length|x-forwarded-for)\s*:"), "path"),
    SignatureRule("WEB-LOG4SHELL", "Log4Shell / JNDI injection (CVE-2021-44228)", A03, ("T1190",), "critical", _rx(
        r"\$\{\s*(jndi|\$\{[^}]*\}\s*ndi|[^}]*:-j\}ndi)|\$\{(lower|upper|env|sys|::-)"), "all"),
    SignatureRule("WEB-DESERIALIZATION", "Insecure deserialization payload", A08, ("T1190",), "high", _rx(
        r"rO0AB[A-Za-z0-9+/=]{8,}|aced0005|\bO:\d+:\"[A-Za-z_\\]+\":\d+:\{"), "all"),
    SignatureRule("WEB-CODE-INJECTION", "Code injection (PHP eval / system call)", A05, ("T1190", "T1059"), "high", _rx(
        r"\b(eval|assert|base64_decode|gzinflate|str_rot13|shell_exec|passthru|system|popen|proc_open|phpinfo"
        r"|call_user_func(_array)?|create_function|file_put_contents)\s*\("),
        "all", escalate_on_success=True, unless=("WEB-DESERIALIZATION", "WEB-CMDI", "WEB-WEBSHELL", "WEB-LOG4SHELL")),
    SignatureRule("WEB-CMS-PROBE", "Scanning for CMS or admin panels that don't exist here", A02, ("T1595.003",), "low", _rx(
        r"/(wp-login\.php|wp-admin/|xmlrpc\.php|wp-content/plugins/|setup-config\.php|phpmyadmin|pma/|myadmin/"
        r"|administrator/index\.php)"),
        "path", unless=("WEB-SENSITIVE-FILE", "WEB-BACKUP-FILE"), only_status=(404,), campaign=True),
    SignatureRule("WEB-WEBSHELL", "Possible web shell command", A05, ("T1505.003", "T1059.004"), "critical", _rx(
        r"/(uploads?|images?|static|tmp)/[^?\s]*\.(php|jsp|aspx?|phtml)\?(cmd|exec|c|command)="), "path"),
    SignatureRule("WEB-SECRET-IN-URL", "Credential or token sent in URL", A04, ("T1552",), "medium", _rx(
        r"[?&](password|passwd|pwd|api[_-]?key|access[_-]?token|secret|token)=[^&\s]{4,}"), "path"),
    SignatureRule("WEB-SCANNER", "Automated vulnerability scanner", A02, ("T1595.002",), "low", _rx(
        r"sqlmap|nikto|nuclei|nmap|masscan|zgrab|gobuster|dirbuster|wpscan|acunetix|nessus|openvas|wfuzz|ffuf"), "ua"),
]

LOGIN_PATH = re.compile(r"/(login|signin|sign-in|wp-login\.php|auth|session|oauth/token|api/auth)\b", re.I)
BRUTE_FORCE_THRESHOLD = 5
ERROR_BURST_THRESHOLD = 5
# Fuzzing errors spread over many URLs; a client retrying one throttled download (503) does not.
ERROR_BURST_MIN_TARGETS = 3
WINDOW = timedelta(minutes=5)


@dataclass
class _Bucket:
    rule_id: str
    title: str
    owasp: str
    attack: tuple[str, ...]
    severity: Severity
    ip: str
    events: list[LogEvent] = field(default_factory=list)
    findings: dict[str, GuardFinding] = field(default_factory=dict)
    details: list[str] = field(default_factory=list)


def _field_text(event: LogEvent, which: str) -> str:
    if which == "path":
        return event.decoded_path
    if which == "ua":
        return event.user_agent
    return event.inspect_text


def _raise(sev: Severity) -> Severity:
    order: list[Severity] = ["low", "medium", "high", "critical"]
    return order[min(SEVERITY_RANK[sev] + 1, 3)]


def _in_window(events: list[LogEvent], threshold: int) -> bool:
    """True if `threshold` events fall within WINDOW (events without time count as one window)."""
    times = sorted(e.time for e in events if e.time is not None)
    if len(times) < len(events):
        return len(events) >= threshold
    for i in range(len(times) - threshold + 1):
        if times[i + threshold - 1] - times[i] <= WINDOW:
            return True
    return False


def signature_hit(event: LogEvent) -> bool:
    return any(r.matches(event) for r in SIGNATURES)


def learn_baseline(events: list[LogEvent], baseline: Baseline | None = None) -> tuple[Baseline, int, int]:
    """Learn normal traffic. Requests that match a signature, carry prompt injection, or got an error
    response are left out, so attacks in the learning window don't become "normal"."""
    baseline = baseline or Baseline()
    used = 0
    for ev in events:
        if ev.status >= 400 or signature_hit(ev) or injection.scan_finding(ev.inspect_text):
            continue
        baseline.learn(ev.path)
        used += 1
    return baseline, used, len(events) - used


# Rules whose one alert covers every source IP, and rules that need several requests (they correlate).
CAMPAIGN_RULES = frozenset(r.id for r in SIGNATURES if r.campaign)
CORRELATION_RULES = frozenset({"WEB-BRUTEFORCE", "WEB-ERROR-BURST"})


def correlation_kind(ev: LogEvent) -> str | None:
    """'login_fail', 'login_ok' or 'error' for requests the correlation rules count, else None."""
    if LOGIN_PATH.search(ev.path) and ev.method == "POST":
        if ev.status in (401, 403):
            return "login_fail"
        if ev.status in (200, 302):
            return "login_ok"
    if ev.status >= 500 and ev.status not in (502, 503, 504):  # gateway/throttling, not application errors
        return "error"
    return None


def detect(events: list[LogEvent], max_evidence: int = 8, baseline: Baseline | None = None) -> list[Alert]:
    buckets: dict[tuple[str, str], _Bucket] = {}
    failed_logins: dict[str, list[LogEvent]] = defaultdict(list)
    successful_logins: dict[str, list[LogEvent]] = defaultdict(list)
    server_errors: dict[str, list[LogEvent]] = defaultdict(list)

    def bucket(rule_id, title, owasp, attack, severity, ip) -> _Bucket:
        key = (rule_id, ip)
        if key not in buckets:
            buckets[key] = _Bucket(rule_id, title, owasp, tuple(attack), severity, ip)
        return buckets[key]

    for ev in events:
        injected = injection.scan_finding(f"{ev.path} {ev.referer} {ev.user_agent}")
        matched: list[_Bucket] = []

        hits = [r for r in SIGNATURES if r.matches(ev)]
        hit_ids = {r.id for r in hits}
        for rule in hits:
            if hit_ids & set(rule.unless):
                continue  # a more specific rule already explains this request
            b = bucket(rule.id, rule.title, rule.owasp, rule.attack, rule.severity, "*" if rule.campaign else ev.ip)
            b.events.append(ev)
            if rule.escalate_on_success and 200 <= ev.status < 300 and b.severity == rule.severity:
                b.severity = _raise(rule.severity)
                b.title = rule.title + " (successful response)"
            matched.append(b)

        # Learned baseline: only for requests no signature explains (signatures are more specific).
        if baseline is not None and not hit_ids:
            reasons = baseline.check(ev.path)
            if reasons:
                b = bucket("ML-BASELINE", "Request outside the learned baseline (possible injection or tampering)",
                           A05, ("T1190",), "medium", ev.ip)
                b.events.append(ev)
                b.details.extend(r for r in reasons if r not in b.details)
                matched.append(b)

        if injected:
            b = bucket("LLM-INJECTION", "Prompt injection aimed at AI analysis", LLM01, ("T1562",), "high", ev.ip)
            b.events.append(ev)
            matched.append(b)
            for m in matched:
                m.findings[injected.check] = injected

        kind = correlation_kind(ev)
        if kind == "login_fail":
            failed_logins[ev.ip].append(ev)
        elif kind == "login_ok":
            successful_logins[ev.ip].append(ev)
        elif kind == "error":
            server_errors[ev.ip].append(ev)

    for ip, fails in failed_logins.items():
        if len(fails) >= BRUTE_FORCE_THRESHOLD and _in_window(fails, BRUTE_FORCE_THRESHOLD):
            wins = [e for e in successful_logins.get(ip, []) if e.time and fails[0].time and e.time >= fails[0].time]
            sev: Severity = "critical" if wins else "high"
            title = "Brute force followed by successful login" if wins else "Brute force / credential stuffing"
            b = bucket("WEB-BRUTEFORCE", title, A07, ("T1110", "T1078") if wins else ("T1110",), sev, ip)
            b.events.extend(fails + wins)

    for ip, errs in server_errors.items():
        if (len(errs) >= ERROR_BURST_THRESHOLD and len({e.path for e in errs}) >= ERROR_BURST_MIN_TARGETS
                and _in_window(errs, ERROR_BURST_THRESHOLD)):
            b = bucket("WEB-ERROR-BURST", "Burst of server errors (possible fuzzing)", A10, ("T1190",), "medium", ip)
            b.events.extend(errs)

    alerts = []
    for b in buckets.values():
        evs = sorted(b.events, key=lambda e: e.line_no)
        times = [e.time for e in evs if e.time]
        digest = hashlib.sha1(f"{b.rule_id}|{b.ip}|{evs[0].raw}".encode()).hexdigest()[:12]
        alerts.append(Alert(
            id=digest,
            rule_id=b.rule_id,
            title=b.title,
            owasp=b.owasp,
            attack=list(b.attack),
            severity=b.severity,
            src_ip=b.ip if b.ip != "*" else f"{len({e.ip for e in evs})} IPs",
            first_seen=min(times).isoformat() if times else None,
            last_seen=max(times).isoformat() if times else None,
            count=len(evs),
            evidence=[e.raw for e in evs[:max_evidence]],
            statuses=sorted({e.status for e in evs}),
            guard_findings=list(b.findings.values()),
            details=b.details[:8],
        ))
    alerts.sort(key=lambda a: (-SEVERITY_RANK[a.severity], a.first_seen or ""))
    return alerts
