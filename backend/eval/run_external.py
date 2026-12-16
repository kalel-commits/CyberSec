"""Test the rule engine on public datasets (run fetch_datasets.py first).

    python eval/run_external.py

1. PayloadsAllTheThings: every payload is put in a query parameter and must
   trigger its category's rule. Measures recall per attack type.
2. HTTP CSIC 2010: real-format e-commerce traffic labelled normal/anomalous.
   Measures false positives on normal traffic and detection on attacks, in two
   modes: URL only (what an access log records) and URL + POST body (what a
   WAF sees).

Writes eval/results_external.json.
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlsplit

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
DATA = HERE.parents[1] / ".data" / "datasets"

from threatlens.detect.owasp_rules import detect  # noqa: E402
from threatlens.ingest.parser import decode, parse_line  # noqa: E402

# Which rule ids count as a correct detection for each payload category.
EXPECTED = {
    "sqli": {"WEB-SQLI"},
    "xss": {"WEB-XSS"},
    "traversal": {"WEB-TRAVERSAL", "WEB-SENSITIVE-FILE"},  # LFI lists include targets like .htaccess
    "cmdi": {"WEB-CMDI", "WEB-WEBSHELL"},
}
IGNORED_RULES = {"LLM-INJECTION"}  # scored separately; not a web-attack verdict
# Credentials in a URL are a real weakness (OWASP A04) in the *application*, not an attack by the
# client, so on CSIC they are counted as hygiene findings instead of attack verdicts.
HYGIENE_RULES = {"WEB-SECRET-IN-URL"}


def is_probe(payload: str) -> bool:
    """Bare fuzzing characters (', ;, |, %0a): useful to attackers, but not an attack on their own."""
    return not any(c.isalpha() for c in decode(payload)) or len(payload) <= 2


def rules_for(path: str, ua: str = "Mozilla/5.0", method: str = "GET") -> set[str]:
    ua = ua.replace("\\", "\\\\").replace('"', '\\"')
    line = f'10.0.0.1 - - [16/Dec/2026:10:00:00 +0000] "{method} {path} HTTP/1.1" 200 100 "-" "{ua}"'
    ev = parse_line(line, 1)
    if ev is None:
        return {"__unparsed__"}
    return {a.rule_id for a in detect([ev])} - IGNORED_RULES


def payload_recall(folder: str) -> dict:
    out = {"skipped_files": []}
    for category, expected in EXPECTED.items():
        total = hit = probes = probe_hits = 0
        missed: list[str] = []
        for f in sorted((DATA / folder / category).glob("*.txt")):
            try:
                text = f.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:  # e.g. antivirus blocks a payload file
                out["skipped_files"].append(f"{category}/{f.name}: {exc.strerror}")
                continue
            for raw in text.splitlines():
                payload = raw.strip()
                if not payload:
                    continue
                total += 1
                probe = is_probe(payload)
                probes += probe
                if rules_for("/search?q=" + quote(payload, safe="")) & expected:
                    hit += 1
                    probe_hits += probe
                elif not probe and len(missed) < 15:
                    missed.append(payload[:120])
        real = total - probes
        out[category] = {"payloads": total, "detected": hit, "recall": round(hit / total, 3),
                         "probe_characters": probes, "payloads_excluding_probes": real,
                         "recall_excluding_probes": round((hit - probe_hits) / real, 3) if real else 0.0,
                         "missed_examples": missed}
    return out


def parse_csic(path: Path) -> list[dict]:
    """Split the raw CSIC file into requests: method, path+query, user agent, body."""
    requests, cur, in_headers = [], None, False
    for line in path.read_text(encoding="latin-1").splitlines():
        if line.startswith(("GET http", "POST http", "PUT http")):
            if cur:
                requests.append(cur)
            method, url, _ = line.split(" ", 2)
            parts = urlsplit(url)
            cur = {"method": method, "path": parts.path + (f"?{parts.query}" if parts.query else ""), "ua": "", "body": ""}
            in_headers = True
        elif cur is None:
            continue
        elif in_headers:
            if not line.strip():
                in_headers = False
            elif line.lower().startswith("user-agent:"):
                cur["ua"] = line.split(":", 1)[1].strip()
        elif line.strip() and not cur["body"]:
            cur["body"] = line.strip()
    if cur:
        requests.append(cur)
    unique = {(r["method"], r["path"], r["body"]): r for r in requests}  # CSIC has many duplicates
    return list(unique.values())


def score_csic(requests: list[dict], with_body: bool) -> tuple[int, Counter, list[str], int]:
    flagged, by_rule, examples, hygiene, unparsed = 0, Counter(), [], 0, 0
    for r in requests:
        path = r["path"]
        if with_body and r["body"]:
            path += ("&" if "?" in path else "?") + r["body"]
        got = rules_for(path.replace(" ", "%20"), r["ua"] or "Mozilla/5.0", r["method"])
        if "__unparsed__" in got:  # not a log line we can read; counts as "not flagged"
            unparsed += 1
            continue
        # Hygiene rules only make sense on the real URL, never on a POST body.
        if got & HYGIENE_RULES and rules_for(r["path"].replace(" ", "%20")) & HYGIENE_RULES:
            hygiene += 1
        got -= HYGIENE_RULES
        if got:
            flagged += 1
            by_rule.update(got)
            if len(examples) < 12:
                examples.append(f"{sorted(got)} {path[:140]}")
    if unparsed:
        by_rule["(unparsed, counted as missed)"] = unparsed
    return flagged, by_rule, examples, hygiene


def csic() -> dict:
    normal = parse_csic(DATA / "csic2010" / "normal.txt")
    anomalous = parse_csic(DATA / "csic2010" / "anomalous.txt")
    result = {"normal_unique": len(normal), "anomalous_unique": len(anomalous)}
    for mode, with_body in (("url_only", False), ("url_and_body", True)):
        fp, fp_rules, fp_examples, hygiene = score_csic(normal, with_body)
        tp, tp_rules, _, _ = score_csic(anomalous, with_body)
        precision = tp / (tp + fp) if tp + fp else 0.0
        result[mode] = {
            "false_positive_rate": round(fp / len(normal), 4),
            "false_positives": fp,
            "detection_rate": round(tp / len(anomalous), 3),
            "precision": round(precision, 4),
            "false_positives_by_rule": dict(fp_rules.most_common()),
            "detections_by_rule": dict(tp_rules.most_common()),
            "false_positive_examples": fp_examples,
            "normal_requests_with_credentials_in_url": hygiene,
        }
    return result


def main() -> int:
    if not (DATA / "csic2010" / "normal.txt").exists():
        print("Datasets missing: run  python eval/fetch_datasets.py", file=sys.stderr)
        return 1
    results = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sources": {
            "payloads": "swisskyrepo/PayloadsAllTheThings@52cd680 (dev)",
            "heldout": "danielmiessler/SecLists@fb75108 (held-out)",
            "csic2010": "HTTP CSIC 2010 via Monkey-D-Groot/Machine-Learning-on-CSIC-2010@f75b251",
        },
        "payload_recall": payload_recall("payloads"),          # dev set: rules were tuned on its misses
        "payload_recall_heldout": payload_recall("heldout"),   # never looked at while writing rules
        "csic2010": csic(),
    }
    (HERE / "results_external.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

    for key, label in (("payload_recall", "Payload recall, dev set (PayloadsAllTheThings)"),
                       ("payload_recall_heldout", "Payload recall, held-out set (SecLists)")):
        print(label)
        for cat, r in results[key].items():
            if cat == "skipped_files":
                continue
            print(f"  {cat:10s} all {r['detected']:>5}/{r['payloads']:<5} = {r['recall']:.1%}   "
                  f"excluding {r['probe_characters']} probe chars = {r['recall_excluding_probes']:.1%}")
        if results[key]["skipped_files"]:
            print("  skipped:", results[key]["skipped_files"])
    c = results["csic2010"]
    print(f"CSIC 2010  normal={c['normal_unique']} anomalous={c['anomalous_unique']} (unique requests)")
    for mode in ("url_only", "url_and_body"):
        m = c[mode]
        print(f"  {mode:13s} FPR={m['false_positive_rate']:.2%} ({m['false_positives']})  "
              f"detection={m['detection_rate']:.1%}  precision={m['precision']:.1%}")
        print(f"                FPs by rule: {m['false_positives_by_rule']}  "
              f"hygiene (creds in URL): {m['normal_requests_with_credentials_in_url']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
