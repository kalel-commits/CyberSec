"""OWASP LLM02 Sensitive Information Disclosure: mask secrets and PII.

Applied to evidence before it is sent to any model, and to model output
before it is stored or shown.
"""
from __future__ import annotations

import re

_RULES: list[tuple[str, re.Pattern[str], str]] = [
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


def redact(text: str) -> tuple[str, list[str]]:
    """Return (masked_text, names_of_rules_that_fired)."""
    fired: list[str] = []
    for name, pattern, replacement in _RULES:
        text, n = pattern.subn(replacement, text)
        if n:
            fired.append(name)
    return text, fired
