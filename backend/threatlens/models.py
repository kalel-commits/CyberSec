"""Shared data shapes used by the API, the pipeline and the store."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, computed_field

Severity = Literal["low", "medium", "high", "critical"]
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}

# Rules right only about half the time in the real-world test: their alerts wait for an analyst and never notify.
REVIEW_RULES = frozenset({"ML-BASELINE", "WEB-ERROR-BURST"})
# Raised by ThreatLens itself when a site's agent stops sending; "resolved" when it sends again.
SILENT_RULE = "AGENT-SILENT"


class GuardFinding(BaseModel):
    """A defensive check that fired. `owasp_llm` names the OWASP LLM Top 10 risk."""
    check: str
    owasp_llm: str
    detail: str
    blocked: bool = False


class Citation(BaseModel):
    id: str
    title: str
    source: str


class Triage(BaseModel):
    """LLM triage result after validation by guard.output."""
    summary: str
    severity: Severity
    owasp_category: str
    attack_techniques: list[str]
    confidence: Literal["low", "medium", "high"]
    likely_true_positive: bool
    recommended_actions: list[str]
    citations: list[Citation]
    provider: str
    model: str
    guard_findings: list[GuardFinding] = Field(default_factory=list)
    latency_ms: int = 0


class Alert(BaseModel):
    id: str
    rule_id: str
    title: str
    owasp: str
    attack: list[str]
    severity: Severity
    src_ip: str
    first_seen: str | None
    last_seen: str | None
    count: int
    evidence: list[str]
    statuses: list[int]
    guard_findings: list[GuardFinding] = Field(default_factory=list)
    details: list[str] = Field(default_factory=list)  # e.g. why the baseline flagged it
    status: Literal["new", "triaged", "confirmed", "false_positive", "resolved"] = "new"
    site_id: str | None = None  # set by the store; the site this alert was detected on
    sources: list[str] = Field(default_factory=list)  # detection ids merged into this alert (newest 50)
    triage: Triage | None = None

    @computed_field  # type: ignore[prop-decorator]
    @property
    def needs_review(self) -> bool:
        """In the "Needs review" queue: a noisy rule's alert no analyst has confirmed or dismissed yet."""
        return self.rule_id in REVIEW_RULES and self.status in ("new", "triaged")
