"""Triage pipeline: retrieve -> redact -> spotlight -> generate -> validate.

If the model is unavailable or its output is blocked by a guard, the
pipeline falls back to a deterministic, retrieval-grounded triage so the
analyst always gets an answer, and the guard finding explains why.
"""
from __future__ import annotations

import re
import secrets
import time

from .config import settings
from .guard import injection, output, redact
from .llm.prompts import SYSTEM_TEMPLATE, TRIAGE_SCHEMA, build_user_prompt
from .llm.providers import LLMError, Provider
from .models import Alert, Citation, GuardFinding, Triage
from .rag.index import KnowledgeBase

_STEP_SPLIT = re.compile(r"(?:^|\s)\d+\.\s+")  # "1. Do x. 2. Do y." -> ["Do x.", "Do y."]


def retrieval_query(alert: Alert) -> str:
    """Built from trusted detector fields only.

    Raw log text is attacker-controlled; using it as the query would let an
    attacker steer which documents the model sees (OWASP LLM08).
    """
    return f"{alert.title} {alert.owasp} {' '.join(alert.attack)} {alert.rule_id.replace('WEB-', '')}"


def offline_triage(alert: Alert, docs: list[dict]) -> Triage:
    playbook = next((d for d in docs if d["source"] == "ThreatLens Playbooks"), None)
    actions = [s.strip() for s in _STEP_SPLIT.split(playbook["text"]) if s.strip()][:5] if playbook else []
    statuses = ", ".join(map(str, alert.statuses))
    summary = (f"{alert.count} request(s) from {alert.src_ip} matched '{alert.title}' "
               f"({alert.owasp}). HTTP statuses seen: {statuses}.")
    if any(f.check == "prompt-injection-in-data" for f in alert.guard_findings):
        summary += " The evidence also contains text trying to manipulate AI analysis."
    return Triage(
        summary=summary,
        severity=alert.severity,
        owasp_category=alert.owasp.split(" ")[0],
        attack_techniques=list(alert.attack),
        confidence="medium",
        likely_true_positive=True,
        recommended_actions=actions or ["Review the evidence and related requests from this source."],
        citations=[Citation(id=d["id"], title=d["title"], source=d["source"]) for d in docs[:3]],
        provider="offline",
        model="rules+retrieval",
    )


def triage(alert: Alert, kb: KnowledgeBase, provider: Provider | None) -> Triage:
    started = time.perf_counter()
    docs = [h.doc for h in kb.search(retrieval_query(alert))]
    findings: list[GuardFinding] = []

    # LLM02: redact secrets/PII and cap size (LLM10) before anything leaves this process.
    lines, fired = [], set()
    for line in alert.evidence[: settings.max_evidence_lines]:
        masked, names = redact.redact(line[: settings.max_line_chars])
        lines.append(masked)
        fired.update(names)
    if fired:
        findings.append(GuardFinding(check="secret-redaction", owasp_llm="LLM02:2025 Sensitive Information Disclosure",
                                     detail=f"Masked before sending to the model: {', '.join(sorted(fired))}"))

    if provider is None:
        result = offline_triage(alert, docs)
    else:
        canary = f"CANARY-{secrets.token_hex(8)}"
        evidence, tag = injection.spotlight("\n".join(lines))
        try:
            raw = provider.generate(SYSTEM_TEMPLATE.format(canary=canary, tag=tag),
                                    build_user_prompt(alert, evidence, tag, docs), TRIAGE_SCHEMA)
            result = output.validate(raw, alert=alert, retrieved={d["id"]: d for d in docs},
                                     known_techniques=kb.known_techniques(), canary=canary,
                                     provider=provider.name, model=provider.model)
        except output.GuardBlocked as blocked:
            findings.append(blocked.finding)
            result = offline_triage(alert, docs)
        except LLMError as exc:
            findings.append(GuardFinding(check="provider-unavailable", owasp_llm="n/a",
                                         detail=f"{exc}. Showing rules-based triage instead."))
            result = offline_triage(alert, docs)

    result.guard_findings = findings + result.guard_findings
    result.latency_ms = int((time.perf_counter() - started) * 1000)
    return result
