"""Real-world tests on data never used to build or tune anything.

    python eval/fetch_datasets.py     # once
    python eval/run_realworld.py      # writes eval/results_realworld.json

1. ECML/PKDD 2007 Discovery Challenge (labelled; a different site from CSIC). Values and paths were obfuscated
   by the organisers, so nearly every page is unique and the baseline has little to learn; mainly a rules test.
   Learn the baseline on the official TRAIN file, score the official TEST file.
2. HttpParamsDataset (Morzeux, labelled parameter values from a third party). Each value is sent as one
   free-text query parameter. Baseline learns that parameter from half of the benign values (seeded split),
   everything else is scored.
3. SecRepo: real access logs of secrepo.com, 1 Jan - 31 Mar 2017 (unlabelled). Learn the baseline on January,
   run rules + baseline on February and March as a live deployment would, and list every alert for review.
"""
from __future__ import annotations

import csv
import gzip
import json
import random
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

from run_external import DATA, HYGIENE_RULES, rules_for  # noqa: E402
from run_ml_eval import metrics  # noqa: E402
from threatlens.detect.baseline import Baseline  # noqa: E402
from threatlens.detect.owasp_rules import detect, learn_baseline  # noqa: E402
from threatlens.ingest.parser import parse_lines  # noqa: E402

NOT_ATTACKS = HYGIENE_RULES | {"__unparsed__"}


# ---- 1. ECML/PKDD 2007 ---------------------------------------------------------------------------
def parse_ecml(path: Path) -> list[dict]:
    reqs, cur, stage = [], None, None
    for line in path.read_text(encoding="latin-1").splitlines():
        if line.startswith("Start - Id:"):
            cur, stage = {"cls": "", "method": "", "path": "", "ua": "", "body": ""}, "class"
        elif cur is None:
            continue
        elif line.startswith("End - Id:"):
            reqs.append(cur)
            cur = None
        elif stage == "class" and line.startswith("class:"):
            cur["cls"], stage = line.split(":", 1)[1].strip(), "request"
        elif stage == "request":
            parts = line.split(" ")
            cur["method"], cur["path"], stage = parts[0], " ".join(parts[1:-1]) or parts[-1], "headers"
        elif stage == "headers":
            if line.lower().startswith("user-agent:"):
                cur["ua"] = line.split(":", 1)[1].strip()
            elif line.startswith("~~~~~"):
                stage = "body"
        elif stage == "body" and line.strip() and line.strip() != "null":
            cur["body"] += line.strip()
    return reqs


def ecml() -> dict:
    train = parse_ecml(DATA / "ecml2007" / "xml_train.txt")
    test = parse_ecml(DATA / "ecml2007" / "xml_test.txt")
    baseline = Baseline()
    for r in train:
        if r["cls"] == "Valid":
            baseline.learn(r["path"].replace(" ", "%20"), r["body"])
    out: dict = {"train": dict(Counter(r["cls"] for r in train)), "test": dict(Counter(r["cls"] for r in test)),
                 "baseline": baseline.summary()}
    for mode, with_body in (("url_and_body", True), ("url_only", False)):
        per_class: Counter = Counter()
        hits: Counter = Counter()
        fp_examples = []
        for r in test:
            path = r["path"].replace(" ", "%20")
            full = path + (("&" if "?" in path else "?") + r["body"] if with_body and r["body"] else "")
            rule = bool(rules_for(full, r["ua"] or "Mozilla/5.0", r["method"] if r["method"].isalpha() else "GET")
                        - NOT_ATTACKS)
            base = bool(baseline.check(path, r["body"] if with_body else ""))
            per_class[r["cls"]] += 1
            hits[(r["cls"], "rules")] += rule
            hits[(r["cls"], "both")] += rule or base
            if r["cls"] == "Valid" and (rule or base) and len(fp_examples) < 8:
                fp_examples.append(full[:160])
        attacks = [c for c in per_class if c != "Valid"]
        res = {}
        for det in ("rules", "both"):
            tp = sum(hits[(c, det)] for c in attacks)
            fp = hits[("Valid", det)]
            res["rules" if det == "rules" else "rules_plus_baseline"] = {
                **metrics(tp, fp, per_class["Valid"] - fp, sum(per_class[c] for c in attacks) - tp),
                "recall_by_class": {c: round(hits[(c, det)] / per_class[c], 3) for c in sorted(attacks)}}
        res["false_positive_examples"] = fp_examples
        out[mode] = res
        print(f"ECML {mode:13s} rules P={res['rules']['precision']:.3f} R={res['rules']['recall']:.3f} FP={res['rules']['fp']} | "
              f"+baseline P={res['rules_plus_baseline']['precision']:.3f} R={res['rules_plus_baseline']['recall']:.3f} FP={res['rules_plus_baseline']['fp']}")
    return out


# ---- 2. HttpParamsDataset ------------------------------------------------------------------------
def httpparams() -> dict:
    rows = list(csv.DictReader((DATA / "httpparams" / "payload_full.csv").open(encoding="utf-8")))
    rows = list({(r["payload"], r["label"]): r for r in rows}.values())
    rng = random.Random(42)
    benign = [r for r in rows if r["label"] == "norm"]
    rng.shuffle(benign)
    learn, benign_test = benign[: len(benign) // 2], benign[len(benign) // 2:]
    baseline = Baseline()
    for r in learn:
        baseline.learn("/search?q=" + quote(r["payload"], safe=""))
    attacks = [r for r in rows if r["label"] != "norm"]

    def flags(r):
        path = "/search?q=" + quote(r["payload"], safe="")
        return bool(rules_for(path) - NOT_ATTACKS), bool(baseline.check(path))

    b = [flags(r) for r in benign_test]
    a = [flags(r) for r in attacks]
    out = {"benign_learned": len(learn), "benign_scored": len(benign_test), "attacks": len(attacks)}
    for name, pick in (("rules", lambda f: f[0]), ("baseline", lambda f: f[1]), ("rules_plus_baseline", lambda f: f[0] or f[1])):
        fp, tp = sum(map(pick, b)), sum(map(pick, a))
        out[name] = metrics(tp, fp, len(b) - fp, len(a) - tp)
    by_type: dict = {}
    for r, f in zip(attacks, a):
        t = by_type.setdefault(r["attack_type"], [0, 0, 0])
        t[0] += 1
        t[1] += f[0]
        t[2] += f[0] or f[1]
    out["recall_by_type"] = {k: {"n": n, "rules": round(x / n, 3), "rules_plus_baseline": round(y / n, 3)}
                             for k, (n, x, y) in by_type.items()}
    out["rule_false_positive_examples"] = [r["payload"][:120] for r, f in zip(benign_test, b) if f[0]][:10]
    for k in ("rules", "baseline", "rules_plus_baseline"):
        print(f"HttpParams {k:20s} P={out[k]['precision']:.3f} R={out[k]['recall']:.3f} FP={out[k]['fp']}/{len(b)}")
    return out


# ---- 3. SecRepo real logs ------------------------------------------------------------------------
def read_days(prefix: str) -> list[str]:
    lines = []
    for f in sorted((DATA / "secrepo").glob(f"access.log.{prefix}-*.gz")):
        with gzip.open(f, "rt", encoding="utf-8", errors="replace") as fh:
            lines += fh.read().splitlines()
    return lines


def _secrepo_phase(learn_months: list[str], score_months: list[str]) -> dict:
    learned = list(parse_lines([x for m in learn_months for x in read_days(m)]))
    baseline, used, skipped = learn_baseline(learned)
    events = list(parse_lines([x for m in score_months for x in read_days(m)]))
    alerts = detect(events, max_evidence=3, baseline=baseline)
    by_rule = Counter(a.rule_id for a in alerts)
    print(f"SecRepo learn {learn_months[0]}..{learn_months[-1]} ({len(learned)} req, used {used}) -> "
          f"score {score_months[0]}..{score_months[-1]} ({len(events)} req): {len(alerts)} alerts {dict(by_rule.most_common())}")
    return {"learn": {"months": learn_months, "requests": len(learned), "used": used, "skipped": skipped,
                      **baseline.summary()},
            "score": {"months": score_months, "requests": len(events), "alerts": len(alerts),
                      "flagged_requests": sum(a.count for a in alerts), "alerts_by_rule": dict(by_rule.most_common())},
            "alerts": [{"rule": a.rule_id, "ip": a.src_ip, "count": a.count, "details": a.details,
                        "sample": [e.split('"')[1][:160] if '"' in e else e[:160] for e in a.evidence]}
                       for a in alerts]}


def secrepo() -> dict:
    """Validation (looked at while fixing false positives): learn Jan, score Feb-Mar.
    Test 1: learn Jan-Mar, score Apr-Jun. Test 2 (after the error-burst fix): learn Jan-Jun, score Jul-Sep.
    2017-03-12 was never published by SecRepo."""
    return {"validation": _secrepo_phase(["2017-01"], ["2017-02", "2017-03"]),
            # Apr-Jun was the first test (reviewed: 11 of 15 alerts real, all 4 false ones error bursts). The
            # error-burst fix came from it, so re-running it now is no longer a clean estimate.
            "test_apr_jun_after_fix": _secrepo_phase(["2017-01", "2017-02", "2017-03"], ["2017-04", "2017-05", "2017-06"]),
            # Second test (reviewed: 9 of 14 alerts real). The 503-burst, &amp;, CMS-probe and code-injection
            # fixes came from it, so re-running it now is no longer a clean estimate either.
            "test_jul_sep_after_fix": _secrepo_phase([f"2017-{m:02d}" for m in range(1, 7)], ["2017-07", "2017-08", "2017-09"]),
            # Fresh test after all changes, downloaded after the fixes and scored once.
            "test_oct_dec": _secrepo_phase([f"2017-{m:02d}" for m in range(1, 10)], ["2017-10", "2017-11", "2017-12"])}


def main() -> int:
    if not (DATA / "ecml2007" / "xml_test.txt").exists():
        print("Run eval/fetch_datasets.py first.", file=sys.stderr)
        return 1
    result = {"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "ecml2007": ecml(), "httpparams": httpparams(), "secrepo": secrepo()}
    (HERE / "results_realworld.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
