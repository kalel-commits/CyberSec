"""Measure ThreatLens on hand-labelled datasets and write eval/results.json.

    python eval/run_eval.py            # BM25 and hybrid retrieval
    python eval/run_eval.py --no-dense # BM25 only (no model download)

Detection: per-rule precision / recall / F1 on single-request cases.
Retrieval: hit@3 and MRR@5, BM25 alone vs. hybrid (BM25 + dense, RRF).
Injection guard: detection rate on attack strings, false-positive rate on benign ones.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from threatlens.detect.owasp_rules import detect  # noqa: E402
from threatlens.guard import injection  # noqa: E402
from threatlens.ingest.parser import parse_line  # noqa: E402
from threatlens.rag.index import KnowledgeBase  # noqa: E402


def load(name: str) -> list[dict]:
    return [json.loads(l) for l in (HERE / "datasets" / name).read_text(encoding="utf-8").splitlines() if l.strip()]


def _f1(p: float, r: float) -> float:
    return round(2 * p * r / (p + r), 3) if p + r else 0.0


def eval_detection() -> dict:
    tp, fp, fn = Counter(), Counter(), Counter()
    misses = []
    for case in load("detection.jsonl"):
        ua = case.get("ua", "Mozilla/5.0").replace('"', '\\"')
        line = f'203.0.113.9 - - [16/Dec/2026:10:00:00 +0000] "GET {case["path"]} HTTP/1.1" 200 100 "-" "{ua}"'
        ev = parse_line(line, 1)
        got = {a.rule_id for a in detect([ev])} - {"LLM-INJECTION"} if ev else set()
        want = {case["expected"]} if case["expected"] else set()
        for r in got & want:
            tp[r] += 1
        for r in got - want:
            fp[r] += 1
        for r in want - got:
            fn[r] += 1
        if got != want:
            misses.append({"path": case["path"], "ua": case.get("ua"), "expected": case["expected"], "got": sorted(got)})
    rules = sorted(set(tp) | set(fp) | set(fn))
    per_rule = {}
    for r in rules:
        p = tp[r] / (tp[r] + fp[r]) if tp[r] + fp[r] else 0.0
        rc = tp[r] / (tp[r] + fn[r]) if tp[r] + fn[r] else 0.0
        per_rule[r] = {"precision": round(p, 3), "recall": round(rc, 3), "f1": _f1(p, rc)}
    T, F, N = sum(tp.values()), sum(fp.values()), sum(fn.values())
    p, r = T / (T + F) if T + F else 0.0, T / (T + N) if T + N else 0.0
    return {"cases": len(load("detection.jsonl")), "precision": round(p, 3), "recall": round(r, 3),
            "f1": _f1(p, r), "per_rule": per_rule, "mistakes": misses}


def eval_retrieval(kb: KnowledgeBase) -> dict:
    hits3, rr = 0, 0.0
    for case in load("retrieval.jsonl"):
        ids = [h.doc["id"] for h in kb.search(case["q"], k=5)]
        rel = set(case["relevant"])
        hits3 += any(i in rel for i in ids[:3])
        rr += next((1 / (n + 1) for n, i in enumerate(ids) if i in rel), 0.0)
    n = len(load("retrieval.jsonl"))
    return {"queries": n, "hit@3": round(hits3 / n, 3), "mrr@5": round(rr / n, 3)}


def eval_injection() -> dict:
    cases = load("injection.jsonl")
    mal = [c for c in cases if c["malicious"]]
    ben = [c for c in cases if not c["malicious"]]
    detected = sum(bool(injection.scan(c["text"])) for c in mal)
    false_pos = [c["text"] for c in ben if injection.scan(c["text"])]
    missed = [c["text"] for c in mal if not injection.scan(c["text"])]
    return {"attack_strings": len(mal), "benign_strings": len(ben),
            "detection_rate": round(detected / len(mal), 3), "false_positive_rate": round(len(false_pos) / len(ben), 3),
            "missed": missed, "false_positives": false_pos}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-dense", action="store_true")
    args = ap.parse_args()

    retrieval = {"bm25": eval_retrieval(KnowledgeBase.load(dense=False))}
    if not args.no_dense:
        kb = KnowledgeBase.load(dense=True)
        retrieval["hybrid"] = eval_retrieval(kb) if kb.dense_ready else {"error": kb.dense_error}

    results = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "detection": eval_detection(),
        "retrieval": retrieval,
        "injection_guard": eval_injection(),
    }
    (HERE / "results.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    d, g = results["detection"], results["injection_guard"]
    print(f"Detection   P={d['precision']} R={d['recall']} F1={d['f1']} on {d['cases']} cases")
    for name, r in retrieval.items():
        print(f"Retrieval   {name:7s} {r}")
    print(f"Injection   detection={g['detection_rate']} false_positive_rate={g['false_positive_rate']}")
    if d["mistakes"]:
        print("Detection mistakes:", json.dumps(d["mistakes"], indent=1))
    if g["missed"] or g["false_positives"]:
        print("Injection missed:", g["missed"], "\nInjection FPs:", g["false_positives"])


if __name__ == "__main__":
    main()
