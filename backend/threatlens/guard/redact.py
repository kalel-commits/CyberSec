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
    ("secret-param", re.compile(
        r"(?i)\b(password|passwd|pwd|pass|secret|token|api[_-]?key|apikey|access[_-]?token|auth|session(id)?|client[_-]?secret)=([^&\s\"']+)"),
     r"\1=[REDACTED]"),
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
