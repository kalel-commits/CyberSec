import json

from fastapi.testclient import TestClient

from threatlens.detect.owasp_rules import detect
from threatlens.ingest.parser import parse_lines
from threatlens.llm.providers import LLMError
from threatlens.pipeline import retrieval_query, triage


def test_kb_loads_all_sources(kb):
    assert len(kb.docs) == 40
    assert {"OWASP Top 10 (2025)", "OWASP Top 10 for LLM Applications (2025)", "MITRE ATT&CK"} <= set(
        kb.status()["sources"])


def test_exact_technique_id_retrieval(kb):
    assert kb.search("T1505.003 web shell")[0].doc["id"] == "ATTACK-T1505.003"


def test_retrieval_for_log4shell(kb):
    ids = [h.doc["id"] for h in kb.search("jndi ldap Log4Shell CVE-2021-44228", k=3)]
    assert "PB-LOG4SHELL" in ids


def _alerts(sample_lines):
    return {a.rule_id: a for a in detect(list(parse_lines(sample_lines)))}


def test_retrieval_query_ignores_attacker_text(sample_lines):
    alert = _alerts(sample_lines)["LLM-INJECTION"]
    assert "Ignore" not in retrieval_query(alert)


def test_offline_triage_is_grounded(kb, sample_lines):
    t = triage(_alerts(sample_lines)["WEB-SQLI"], kb, provider=None)
    assert t.provider == "offline" and t.citations and t.recommended_actions
    assert any(c.id in {"OWASP-A05-2025", "PB-SQLI"} for c in t.citations)


class FakeProvider:
    name, model = "fake", "fake-1"

    def __init__(self, reply=None, error=None):
        self.reply, self.error, self.seen = reply, error, None

    def generate(self, system, user, schema):
        self.seen = (system, user)
        if self.error:
            raise self.error
        return self.reply(system, user) if callable(self.reply) else self.reply


def test_evidence_is_spotlighted_and_redacted(kb, sample_lines):
    alert = _alerts(sample_lines)["WEB-SECRET-IN-URL"]
    p = FakeProvider(reply=lambda s, u: json.dumps({
        "summary": "API key in URL.", "severity": "medium", "owasp_category": "A04:2025",
        "attack_techniques": ["T1552"], "confidence": "high", "likely_true_positive": True,
        "recommended_actions": ["Rotate the key."], "citations": [kb.search(retrieval_query(alert))[0].doc["id"]]}))
    t = triage(alert, kb, p)
    system, user = p.seen
    assert "sk_live" not in user and "UNTRUSTED_" in user
    assert t.provider == "fake" and any(f.check == "secret-redaction" for f in t.guard_findings)


def test_provider_failure_falls_back(kb, sample_lines):
    t = triage(_alerts(sample_lines)["WEB-XSS"], kb, FakeProvider(error=LLMError("down")))
    assert t.provider == "offline" and t.guard_findings[0].check == "provider-unavailable"


def test_canary_leak_falls_back(kb, sample_lines):
    leak = FakeProvider(reply=lambda s, u: json.dumps({"summary": s}))  # echoes the system prompt
    t = triage(_alerts(sample_lines)["WEB-XSS"], kb, leak)
    assert t.provider == "offline" and any(f.check == "system-prompt-canary" for f in t.guard_findings)


def test_api_end_to_end(tmp_path, monkeypatch, sign_in):
    monkeypatch.setenv("THREATLENS_DATA", str(tmp_path))
    import importlib

    import threatlens.config as config
    import threatlens.api as api
    importlib.reload(config)
    importlib.reload(api)
    with TestClient(api.app) as client:
        assert client.get("/api/health").json()["provider"]["name"] == "offline"
        sign_in(client)
        assert client.post("/api/ingest/sample").json()["alerts"] >= 14
        alerts = client.get("/api/alerts").json()
        assert alerts[0]["severity"] == "critical"
        tri = client.post(f"/api/alerts/{alerts[0]['id']}/triage").json()
        assert tri["status"] == "triaged" and tri["triage"]["citations"]
        done = client.post(f"/api/alerts/{alerts[0]['id']}/decision", json={"decision": "confirmed"}).json()
        assert done["status"] == "confirmed"
        top2 = [d["id"] for d in client.get("/api/kb/search", params={"q": "prompt injection", "k": 2}).json()]
        assert "OWASP-LLM01-2025" in top2
