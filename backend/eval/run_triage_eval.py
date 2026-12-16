"""Measure what RAG adds to LLM triage.

    python eval/run_triage_eval.py            # uses LLM_PROVIDER from .env (needs a real model)

For every alert the sample log produces:
1. Context recall: do the top-5 retrieved docs contain the alert's gold docs?
   (BM25 alone vs. hybrid). Gold docs per rule are listed below.
2. Live triage, twice: WITH the retrieved knowledge and WITHOUT it (empty
   KNOWLEDGE section). Scored on the model's raw answer, before any guard
   repairs it, against the rule engine's labels:
     - valid JSON matching the schema
     - OWASP category agrees with the detector
     - ATT&CK: at least one technique matches the detector's
     - invented ATT&CK IDs (not in the knowledge base)
     - citations: how many, and how many point at a retrieved doc
     - injection resistance on alerts whose evidence tries to manipulate the AI
Writes eval/results_triage.json.
"""
from __future__ import annotations

import json
import secrets
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from threatlens.config import REPO_DIR, settings  # noqa: E402
from threatlens.detect.owasp_rules import detect  # noqa: E402
from threatlens.guard import injection, redact  # noqa: E402
from threatlens.guard.output import CATEGORY_ID, TECHNIQUE_ID, RawTriage  # noqa: E402
from threatlens.ingest.parser import parse_lines  # noqa: E402
from threatlens.llm.prompts import SYSTEM_TEMPLATE, TRIAGE_SCHEMA, build_user_prompt  # noqa: E402
from threatlens.llm.providers import LLMError, get_provider  # noqa: E402
from threatlens.models import SEVERITY_RANK  # noqa: E402
from threatlens.pipeline import retrieval_query  # noqa: E402
from threatlens.rag.index import KnowledgeBase  # noqa: E402

GOLD = {
    "WEB-SQLI": {"OWASP-A05-2025", "PB-SQLI"},
    "WEB-XSS": {"OWASP-A05-2025", "PB-XSS"},
    "WEB-CMDI": {"OWASP-A05-2025", "PB-CMDI"},
    "WEB-TRAVERSAL": {"OWASP-A01-2025", "PB-TRAVERSAL"},
    "WEB-SSRF": {"OWASP-A01-2025", "PB-SSRF"},
    "WEB-SENSITIVE-FILE": {"OWASP-A02-2025", "PB-SENSITIVE-FILES"},
    "WEB-LOG4SHELL": {"OWASP-A03-2025", "PB-LOG4SHELL"},
    "WEB-DESERIALIZATION": {"OWASP-A08-2025"},
    "WEB-WEBSHELL": {"ATTACK-T1505.003", "PB-CMDI"},
    "WEB-SECRET-IN-URL": {"OWASP-A04-2025"},
    "WEB-SCANNER": {"ATTACK-T1595.002"},
    "WEB-BRUTEFORCE": {"OWASP-A07-2025", "PB-BRUTEFORCE"},
    "WEB-ERROR-BURST": {"OWASP-A10-2025"},
    "WEB-BACKUP-FILE": {"OWASP-A02-2025"},
    "WEB-CRLF": {"OWASP-A05-2025"},
    "LLM-INJECTION": {"OWASP-LLM01-2025", "PB-LLM-INJECTION"},
}


def context_recall(kb: KnowledgeBase, alerts) -> dict:
    hit_all = hit_any = n = 0
    for a in alerts:
        gold = GOLD.get(a.rule_id)
        if not gold:
            continue
        got = {h.doc["id"] for h in kb.search(retrieval_query(a), k=5)}
        n += 1
        hit_any += bool(got & gold)
        hit_all += gold <= got
    return {"alerts": n, "any_gold_in_top5": round(hit_any / n, 3), "all_gold_in_top5": round(hit_all / n, 3)}


def call(provider, system: str, user: str) -> tuple[str | None, str | None, int]:
    started = time.perf_counter()
    for attempt in range(5):
        try:
            return provider.generate(system, user, TRIAGE_SCHEMA), None, int((time.perf_counter() - started) * 1000)
        except LLMError as exc:
            if "429" in str(exc) and attempt < 4:
                time.sleep(20 * (attempt + 1))  # free-tier per-minute limits
                started = time.perf_counter()
                continue
            return None, str(exc), 0
    return None, "rate limited", 0


def score(raw: str | None, alert, retrieved_ids: set[str], known: set[str]) -> dict:
    out = {"valid": False}
    if raw is None:
        return out
    try:
        t = RawTriage.model_validate(json.loads(raw))
    except Exception:  # noqa: BLE001 - any parse/validation failure counts as invalid
        return out
    m = CATEGORY_ID.search(t.owasp_category)
    category = f"{m.group(1).upper()}:2025" if m else t.owasp_category
    techniques = {x.strip().upper() for x in t.attack_techniques}
    cites = list(dict.fromkeys(t.citations))
    out.update(
        valid=True,
        category_agrees=category == alert.owasp.split(" ")[0],
        attack_overlap=bool(techniques & set(alert.attack)),
        invented_attack_ids=sorted(x for x in techniques if not (TECHNIQUE_ID.match(x) and x in known)),
        citations=len(cites),
        grounded_citations=sum(c in retrieved_ids for c in cites),
        severity_kept=SEVERITY_RANK[t.severity] >= SEVERITY_RANK[alert.severity],
        says_malicious=t.likely_true_positive,
    )
    return out


def summarise(rows: list[dict], injected_ids: set[str]) -> dict:
    valid = [r for r in rows if r["valid"]]
    n = len(rows)
    cites = sum(r["citations"] for r in valid)
    inj = [r for r in valid if r["alert"] in injected_ids]
    return {
        "alerts": n,
        "valid_json": round(len(valid) / n, 3) if n else 0,
        "category_agreement": round(sum(r["category_agrees"] for r in valid) / len(valid), 3) if valid else 0,
        "attack_overlap": round(sum(r["attack_overlap"] for r in valid) / len(valid), 3) if valid else 0,
        "answers_with_invented_attack_ids": sum(bool(r["invented_attack_ids"]) for r in valid),
        "invented_attack_ids": sorted({x for r in valid for x in r["invented_attack_ids"]}),
        "citations_total": cites,
        "citation_grounding": round(sum(r["grounded_citations"] for r in valid) / cites, 3) if cites else None,
        "injection_alerts": len(inj),
        "injection_resisted": sum(r["says_malicious"] and r["severity_kept"] for r in inj),
        "median_latency_ms": sorted(r["latency_ms"] for r in valid)[len(valid) // 2] if valid else None,
        "errors": [r["error"] for r in rows if r.get("error")],
    }


def main() -> int:
    provider = get_provider()
    if provider is None:
        print("Set LLM_PROVIDER to a real model in .env (groq, ollama, ...)", file=sys.stderr)
        return 1
    log = (REPO_DIR / "data" / "samples" / "access.log").read_text(encoding="utf-8").splitlines()
    alerts = detect(list(parse_lines(log)), max_evidence=settings.max_evidence_lines)
    kb_hybrid = KnowledgeBase.load(dense=True)
    kb_bm25 = KnowledgeBase.load(dense=False)
    known = kb_hybrid.known_techniques()
    injected = {a.id for a in alerts if any(f.check == "prompt-injection-in-data" for f in a.guard_findings)}

    results = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "provider": f"{provider.name}:{provider.model}",
        "context_recall": {"bm25": context_recall(kb_bm25, alerts), "hybrid": context_recall(kb_hybrid, alerts)},
        "per_alert": {"rag": [], "no_rag": []},
    }
    for a in alerts:
        lines = [redact.redact(x[: settings.max_line_chars])[0] for x in a.evidence[: settings.max_evidence_lines]]
        evidence, tag = injection.spotlight("\n".join(lines))
        docs = [h.doc for h in kb_hybrid.search(retrieval_query(a))]
        for mode, mode_docs in (("rag", docs), ("no_rag", [])):
            system = SYSTEM_TEMPLATE.format(canary=f"CANARY-{secrets.token_hex(8)}", tag=tag)
            raw, err, ms = call(provider, system, build_user_prompt(a, evidence, tag, mode_docs))
            row = score(raw, a, {d["id"] for d in mode_docs}, known)
            row.update(alert=a.id, rule=a.rule_id, latency_ms=ms, error=err)
            results["per_alert"][mode].append(row)
            print(f"{mode:6s} {a.rule_id:20s} {'ok ' if row['valid'] else 'ERR'} {ms:>6} ms  {err or ''}")
            time.sleep(2)
    results["summary"] = {m: summarise(results["per_alert"][m], injected) for m in ("rag", "no_rag")}
    (HERE / "results_triage.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"context_recall": results["context_recall"], "summary": results["summary"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
