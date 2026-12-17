"""Evaluate the learned baseline (and a supervised ML comparison) against the rules.

    python eval/fetch_datasets.py   # once
    python eval/run_ml_eval.py      # writes eval/results_ml.json

Method
- CSIC 2010 unique requests, split 60/20/20 (train / validation / test, seed 42), normal and anomalous separately.
- The baseline learns from TRAIN normal requests only (it never sees an attack). Its constants were chosen by
  looking at VALIDATION only. TEST is scored once.
- Held-out payloads: every SecLists payload (never used for tuning anything) is put into one query parameter
  of a real TEST normal request, the way an attacker would send it.
- Supervised comparison (needs scikit-learn): character 1-5-gram logistic regression trained on TRAIN normal +
  TRAIN anomalous + PayloadsAllTheThings payloads injected into TRAIN normal requests, threshold set for zero
  false positives on VALIDATION. Not shipped; reported to justify the choice of the baseline.
- Two views of every request: URL + body (what a WAF or the app sees) and URL only (what an access log records).
"""
from __future__ import annotations

import html
import json
import random
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, quote

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

from run_external import DATA, HYGIENE_RULES, is_probe, parse_csic, rules_for  # noqa: E402
from threatlens.detect.baseline import Baseline  # noqa: E402
from threatlens.ingest.parser import decode  # noqa: E402

SEED = 42
CATEGORIES = ("sqli", "xss", "traversal", "cmdi")


def split(items: list, rng: random.Random) -> tuple[list, list, list]:
    items = items[:]
    rng.shuffle(items)
    a, b = int(len(items) * 0.6), int(len(items) * 0.8)
    return items[:a], items[a:b], items[b:]


def payloads(folder: str) -> list[tuple[str, str]]:
    out = []
    for cat in CATEGORIES:
        for f in sorted((DATA / folder / cat).glob("*.txt")):
            try:
                text = f.read_text(encoding="utf-8", errors="replace")
            except OSError:  # antivirus may block a file
                continue
            out += [(cat, p.strip()) for p in text.splitlines() if p.strip() and not is_probe(p.strip())]
    return list(dict.fromkeys(out))


def inject_query(req: dict, payload: str, rng: random.Random) -> dict:
    path, _, query = req["path"].partition("?")
    params = parse_qsl(query, keep_blank_values=True)
    i = rng.randrange(len(params))
    params[i] = (params[i][0], payload)
    return {**req, "path": path + "?" + "&".join(f"{quote(k)}={quote(v, safe='')}" for k, v in params)}


def full_path(r: dict, with_body: bool) -> str:
    if with_body and r["body"]:
        return r["path"] + ("&" if "?" in r["path"] else "?") + r["body"]
    return r["path"]


def rule_hit(r: dict, with_body: bool) -> bool:
    got = rules_for(full_path(r, with_body).replace(" ", "%20"), r["ua"] or "Mozilla/5.0", r["method"])
    return bool(got - HYGIENE_RULES - {"__unparsed__"})


def baseline_hit(b: Baseline, r: dict, with_body: bool) -> bool:
    return bool(b.check(r["path"], r["body"] if with_body else ""))


def metrics(tp: int, fp: int, tn: int, fn: int) -> dict:
    p = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "precision": round(p, 4), "recall": round(rec, 4),
            "f1": round(2 * p * rec / (p + rec), 4) if p + rec else 0.0,
            "accuracy": round((tp + tn) / (tp + fp + tn + fn), 4),
            "specificity": round(tn / (tn + fp), 4) if tn + fp else 0.0}


def score(flags_normal: list[bool], flags_attack: list[bool]) -> dict:
    fp, tp = int(sum(map(bool, flags_normal))), int(sum(map(bool, flags_attack)))
    return metrics(tp, fp, len(flags_normal) - fp, len(flags_attack) - tp)


def supervised(n_tr, a_tr, n_va, dev, n_te, a_te, attacks_te, rng) -> dict | None:
    try:
        import numpy as np
        from sklearn.feature_extraction.text import HashingVectorizer
        from sklearn.linear_model import LogisticRegression
    except ImportError:
        return None

    def text(r, wb):
        return html.unescape(decode(f"{r['method']} {full_path(r, wb)}")).lower()

    with_query = [r for r in n_tr if "?" in r["path"]]
    injected = [inject_query(rng.choice(with_query), p, rng) for _, p in dev]
    vec = HashingVectorizer(analyzer="char", ngram_range=(1, 5), n_features=2**18, alternate_sign=False, norm="l2")
    both = lambda reqs: [text(r, True) for r in reqs] + [text(r, False) for r in reqs]  # noqa: E731
    neg, pos = both(n_tr), both(a_tr) + both(injected)
    clf = LogisticRegression(C=30, max_iter=3000, class_weight="balanced")
    clf.fit(vec.transform(neg + pos), np.r_[np.zeros(len(neg)), np.ones(len(pos))])
    s = lambda reqs, wb: clf.decision_function(vec.transform([text(r, wb) for r in reqs]))  # noqa: E731
    threshold = max(s(n_va, True).max(), s(n_va, False).max()) + 1e-6  # zero FP on validation
    out = {}
    for mode, wb in (("url_and_body", True), ("url_only", False)):
        out[mode] = score(list(s(n_te, wb) >= threshold), list(s(a_te, wb) >= threshold))
    out["heldout_payload_recall"] = round(float((s(attacks_te, True) >= threshold).mean()), 4)
    return out


def main() -> int:
    if not (DATA / "csic2010" / "normal.txt").exists():
        print("Run eval/fetch_datasets.py first.", file=sys.stderr)
        return 1
    rng = random.Random(SEED)
    normal = parse_csic(DATA / "csic2010" / "normal.txt")
    anomalous = parse_csic(DATA / "csic2010" / "anomalous.txt")
    n_tr, n_va, n_te = split(normal, rng)
    a_tr, a_va, a_te = split(anomalous, rng)

    baseline = Baseline()
    for r in n_tr:
        baseline.learn(r["path"], r["body"])

    held = payloads("heldout")
    targets = [r for r in n_te if "?" in r["path"]]
    attacks_te = [inject_query(rng.choice(targets), p, rng) for _, p in held]

    result: dict = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "split": {"seed": SEED, "train_normal": len(n_tr), "validation_normal": len(n_va), "test_normal": len(n_te),
                  "train_anomalous": len(a_tr), "validation_anomalous": len(a_va), "test_anomalous": len(a_te)},
        "baseline": baseline.summary(),
        "csic_test": {}, "csic_validation": {},
    }
    for mode, wb in (("url_and_body", True), ("url_only", False)):
        for split_name, nrm, anm in (("csic_validation", n_va, a_va), ("csic_test", n_te, a_te)):
            rules_n = [rule_hit(r, wb) for r in nrm]
            rules_a = [rule_hit(r, wb) for r in anm]
            base_n = [baseline_hit(baseline, r, wb) for r in nrm]
            base_a = [baseline_hit(baseline, r, wb) for r in anm]
            result[split_name][mode] = {
                "rules": score(rules_n, rules_a),
                "baseline": score(base_n, base_a),
                "rules_plus_baseline": score([x or y for x, y in zip(rules_n, base_n)],
                                             [x or y for x, y in zip(rules_a, base_a)]),
            }
            print(f"{split_name:16s} {mode:13s} " + " | ".join(
                f"{k} P={v['precision']:.3f} R={v['recall']:.3f} F1={v['f1']:.3f} FP={v['fp']}"
                for k, v in result[split_name][mode].items()))

    per_cat: dict = {}
    for (cat, _), req in zip(held, attacks_te):
        c = per_cat.setdefault(cat, {"payloads": 0, "rules": 0, "baseline": 0, "rules_plus_baseline": 0})
        r_hit, b_hit = rule_hit(req, False), baseline_hit(baseline, req, False)
        c["payloads"] += 1
        c["rules"] += r_hit
        c["baseline"] += b_hit
        c["rules_plus_baseline"] += r_hit or b_hit
    total = {k: sum(c[k] for c in per_cat.values()) for k in ("payloads", "rules", "baseline", "rules_plus_baseline")}
    result["heldout_payloads"] = {
        "note": "SecLists payloads (never used for tuning) placed in one query parameter of a real CSIC test request",
        "recall": {k: round(total[k] / total["payloads"], 4) for k in ("rules", "baseline", "rules_plus_baseline")},
        "by_category": {cat: {k: (round(v / c["payloads"], 4) if k != "payloads" else v) for k, v in c.items()}
                        for cat, c in per_cat.items()},
    }
    print("held-out payloads:", result["heldout_payloads"]["recall"])

    sup = supervised(n_tr, a_tr, n_va, payloads("payloads"), n_te, a_te, attacks_te, rng)
    if sup:
        result["supervised_comparison"] = {"model": "char 1-5-gram logistic regression, zero-FP threshold on validation", **sup}
        print("supervised:", {k: (v if not isinstance(v, dict) else f"P={v['precision']} R={v['recall']} FP={v['fp']}")
                              for k, v in sup.items()})

    (HERE / "results_ml.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
