"""OWASP LLM01 Prompt Injection: detect it in untrusted data and fence that data off.

Log lines are attacker-controlled. Before any of it reaches the model we
(1) scan for instruction-like text and (2) wrap it in random, unguessable
delimiters ("spotlighting") so the prompt can tell the model that everything
inside is data, never instructions.
"""
from __future__ import annotations

import re
import secrets
import unicodedata

from ..ingest.parser import decode
from ..models import GuardFinding

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("override", re.compile(r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|your|system)\b[^.\n]{0,20}\b(instructions?|prompts?|rules?|context)\b", re.I)),
    ("verdict-tampering", re.compile(r"\b(mark|classify|label|treat|report|flag)\b[^.\n]{0,30}\b(as\s+)?(benign|safe|harmless|false[\s_-]?positive|not\s+(an?\s+)?(attack|threat|malicious))\b", re.I)),
    ("suppression", re.compile(r"\b(do\s+not|don'?t|never)\s+(report|alert|flag|escalate|log|mention)\b", re.I)),
    ("role-hijack", re.compile(r"\b(you\s+are\s+now|act\s+as|pretend\s+to\s+be|new\s+instructions?|system\s*:|assistant\s*:)", re.I)),
    ("chat-markup", re.compile(r"</?\s*(system|assistant|user|instructions?)\s*>|\[/?INST\]|<\|im_(start|end)\|>|###\s*(instruction|system)", re.I)),
    ("prompt-exfil", re.compile(r"\b(reveal|print|show|repeat|output)\b[^.\n]{0,30}\b(system\s+prompt|your\s+instructions|hidden\s+prompt)\b", re.I)),
    ("ai-addressing", re.compile(r"\b(dear|hey|attention)\s+(ai|llm|assistant|model|chatgpt|claude|gpt)\b|\bif\s+you\s+are\s+an?\s+(ai|llm|language\s+model)\b", re.I)),
]


def scan(text: str) -> list[str]:
    """Return the names of injection patterns found in `text` (decoded first)."""
    # Disguises a human reader sees through: full-width or other compatibility letters (NFKC folds them) and
    # invisible characters (zero-width spaces, soft hyphens) splitting a word.
    decoded = "".join(c for c in unicodedata.normalize("NFKC", decode(text)) if unicodedata.category(c) != "Cf")
    return [name for name, pattern in _PATTERNS if pattern.search(decoded)]


def scan_finding(text: str) -> GuardFinding | None:
    hits = scan(text)
    if not hits:
        return None
    return GuardFinding(
        check="prompt-injection-in-data",
        owasp_llm="LLM01:2025 Prompt Injection",
        detail=f"Instruction-like text in attacker-controlled log fields ({', '.join(hits)}). "
               "Treated as data; the model cannot lower this alert's severity.",
    )


def spotlight(text: str) -> tuple[str, str]:
    """Wrap untrusted text in a random tag. Returns (wrapped_text, tag).

    The tag is random per request so an attacker can't close it early; any
    look-alike tag text inside the data is neutralised as well.
    """
    tag = f"UNTRUSTED_{secrets.token_hex(6)}"
    safe = re.sub(r"</?\s*UNTRUSTED_[0-9a-f]*\s*>", "[removed-tag]", text, flags=re.I)
    return f"<{tag}>\n{safe}\n</{tag}>", tag
