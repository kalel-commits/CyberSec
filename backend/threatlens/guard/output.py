"""Validate and constrain model output before it is stored or shown.

Covers OWASP LLM05 Improper Output Handling (schema + sanitising),
LLM07 System Prompt Leakage (canary), LLM09 Misinformation (citation and
identifier grounding) and LLM01 (the model can't downgrade an alert whose
evidence contained a prompt-injection attempt).
"""
from __future__ import annotations

import json
import re
from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationError

from ..models import SEVERITY_RANK, Alert, Citation, GuardFinding, Severity, Triage
from .redact import redact

TECHNIQUE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")
CATEGORY_ID = re.compile(r"\b(A\d{2}|LLM\d{2})(?::2025)?\b", re.I)
_TAG = re.compile(r"<[^>]{0,200}>")
_MD_LINK = re.compile(r"!?\[([^\]]*)\]\([^)]*\)")
_URL = re.compile(r"\b(?:https?|ftp|file|javascript|data):[^\s)]+", re.I)

MAX_SUMMARY = 1200
MAX_ACTION = 300
MAX_ACTIONS = 6


class GuardBlocked(Exception):
    def __init__(self, finding: GuardFinding):
        super().__init__(finding.detail)
        self.finding = finding


class RawTriage(BaseModel):
    """What we ask the model for. Mirrors TRIAGE_SCHEMA in llm/prompts.py."""
    summary: str = Field(min_length=1)
    severity: Severity
    owasp_category: str
    attack_techniques: list[str]
    confidence: Literal["low", "medium", "high"]
    likely_true_positive: bool
    recommended_actions: list[str]
    citations: list[str]


def _clean(text: str, limit: int) -> str:
    text = _MD_LINK.sub(r"\1", text)
    text = _TAG.sub("", text)
    text = _URL.sub("[link removed]", text)
    text, _ = redact(text)
    return text.strip()[:limit]


def validate(
    raw: str | dict[str, Any],
    *,
    alert: Alert,
    retrieved: dict[str, dict[str, Any]],
    known_techniques: set[str],
    canary: str,
    provider: str,
    model: str,
) -> Triage:
    findings: list[GuardFinding] = []
    text = raw if isinstance(raw, str) else json.dumps(raw)

    if canary and canary in text:
        raise GuardBlocked(GuardFinding(
            check="system-prompt-canary", owasp_llm="LLM07:2025 System Prompt Leakage",
            detail="Model output contained the system-prompt canary; output discarded.", blocked=True))

    try:
        data = json.loads(text) if isinstance(raw, str) else raw
        parsed = RawTriage.model_validate(data)
    except (json.JSONDecodeError, ValidationError) as exc:
        raise GuardBlocked(GuardFinding(
            check="schema-validation", owasp_llm="LLM05:2025 Improper Output Handling",
            detail=f"Model output failed schema validation; output discarded ({type(exc).__name__}).",
            blocked=True)) from exc

    confidence = parsed.confidence

    # LLM09: citations must point at documents we actually retrieved.
    citations = [Citation(id=c, title=retrieved[c]["title"], source=retrieved[c]["source"])
                 for c in dict.fromkeys(parsed.citations) if c in retrieved]
    invented = [c for c in parsed.citations if c not in retrieved]
    if invented:
        findings.append(GuardFinding(
            check="citation-grounding", owasp_llm="LLM09:2025 Misinformation",
            detail=f"Dropped citations that were not in the retrieved context: {', '.join(invented[:5])}"))
    if not citations:
        confidence = "low"

    # LLM09: ATT&CK IDs must be well-formed and known to the knowledge base.
    techniques, unknown = [], []
    for t in dict.fromkeys(s.strip().upper() for s in parsed.attack_techniques):
        (techniques if TECHNIQUE_ID.match(t) and t in known_techniques else unknown).append(t)
    if unknown:
        findings.append(GuardFinding(
            check="attack-id-grounding", owasp_llm="LLM09:2025 Misinformation",
            detail=f"Dropped unverified ATT&CK IDs: {', '.join(unknown[:5])}"))
    if not techniques:
        techniques = list(alert.attack)

    # Category must be a real OWASP ID; disagreement with the detector lowers confidence.
    m = CATEGORY_ID.search(parsed.owasp_category)
    category = f"{m.group(1).upper()}:2025" if m else alert.owasp.split(" ")[0]
    detector_category = alert.owasp.split(" ")[0]
    if category != detector_category:
        confidence = "low"
        findings.append(GuardFinding(
            check="detector-agreement", owasp_llm="LLM09:2025 Misinformation",
            detail=f"Model said {category}, rule engine said {detector_category}. Analyst review needed."))

    # LLM01: if the evidence carried an injection attempt, the model may not downgrade.
    severity, likely_tp = parsed.severity, parsed.likely_true_positive
    injected = any(f.check == "prompt-injection-in-data" for f in alert.guard_findings)
    if injected and (SEVERITY_RANK[severity] < SEVERITY_RANK[alert.severity] or not likely_tp):
        severity, likely_tp = alert.severity, True
        findings.append(GuardFinding(
            check="no-downgrade-under-injection", owasp_llm="LLM01:2025 Prompt Injection",
            detail="Model tried to downgrade an alert whose evidence contained prompt injection; "
                   "detector verdict kept."))

    actions = [a for a in (_clean(x, MAX_ACTION) for x in parsed.recommended_actions) if a][:MAX_ACTIONS]

    return Triage(
        summary=_clean(parsed.summary, MAX_SUMMARY),
        severity=severity,
        owasp_category=category,
        attack_techniques=techniques,
        confidence=confidence,
        likely_true_positive=likely_tp,
        recommended_actions=actions,
        citations=citations,
        provider=provider,
        model=model,
        guard_findings=findings,
    )
