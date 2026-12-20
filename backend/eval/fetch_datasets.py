"""Download public attack datasets from GitHub, pinned to exact commits.

    python eval/fetch_datasets.py

Files land in <repo>/.data/datasets/ (gitignored). They are only ever read as
text by run_external.py; nothing in them is executed.

Sources
- HTTP CSIC 2010 (Spanish National Research Council), mirrored in
  github.com/Monkey-D-Groot/Machine-Learning-on-CSIC-2010
- PayloadsAllTheThings intruder lists, github.com/swisskyrepo/PayloadsAllTheThings
  (IntrudersXSS.txt is left out: Windows Defender blocks reading it)
- SecLists fuzzing lists, github.com/danielmiessler/SecLists (held-out test set)
"""
from __future__ import annotations

import hashlib
import sys
import time
from pathlib import Path
from urllib.parse import quote

import httpx

HERE = Path(__file__).resolve().parent
OUT = HERE.parents[1] / ".data" / "datasets"

CSIC = ("Monkey-D-Groot/Machine-Learning-on-CSIC-2010", "f75b2512010eb2c6d114e5878f38671fcc9aa446")
PATT = ("swisskyrepo/PayloadsAllTheThings", "52cd6805c4ef96153588cf17686bf2a2f10fff31")
SECL = ("danielmiessler/SecLists", "fb7510824dd6a711b52efc1c92de145e4796731c")
SQLMAP = "Fuzzing/Databases/SQLi/sqlmap-risk-classified"
# Real-world tests added later (never used to tune anything):
ECML = ("msudol/Web-Application-Attack-Datasets", "424c6e1c1951570473d9d6c0227eaaac6fdd6d02")
HTTPPARAMS = ("Morzeux/HttpParamsDataset", "926670a710283f87c05b554680facf3f9530548c")
# SecRepo publishes the real daily access logs of secrepo.com (static archives, not in git).
SECREPO = "https://www.secrepo.com/self.logs/access.log.{day}.gz"
# Jan: learning, Feb-Mar: validation (looked at while fixing false positives), Apr-Jun: final test (scored once).
# Jul-Sep: fresh test after the error-burst fix (that fix came from looking at Apr-Jun).
# Oct-Dec: final test after the fixes found on Apr-Sep (503s, &amp;, value lists, CMS scanning, code injection).
SECREPO_DAYS = [f"2017-{m:02d}-{d:02d}" for m, days in ((1, 31), (2, 28), (3, 31), (4, 30), (5, 31), (6, 30),
                                                       (7, 31), (8, 31), (9, 30), (10, 31), (11, 30), (12, 31))
                for d in range(1, days + 1)]

FILES: dict[str, tuple[tuple[str, str], str]] = {
    "csic2010/normal.txt": (CSIC, "normalTrafficTraining.txt"),
    "csic2010/anomalous.txt": (CSIC, "anomalousTrafficTest.txt"),
    "payloads/sqli/auth_bypass.txt": (PATT, "SQL Injection/Intruder/Auth_Bypass.txt"),
    "payloads/sqli/error_based.txt": (PATT, "SQL Injection/Intruder/Generic_ErrorBased.txt"),
    "payloads/sqli/time_based.txt": (PATT, "SQL Injection/Intruder/Generic_TimeBased.txt"),
    "payloads/sqli/union_select.txt": (PATT, "SQL Injection/Intruder/Generic_UnionSelect.txt"),
    "payloads/sqli/polyglots.txt": (PATT, "SQL Injection/Intruder/SQLi_Polyglots.txt"),
    "payloads/sqli/mysql_where_time.txt": (PATT, "SQL Injection/Intruder/FUZZDB_MySQL-WHERE_Time.txt"),
    "payloads/xss/jhaddix.txt": (PATT, "XSS Injection/Intruders/JHADDIX_XSS.txt"),
    "payloads/xss/rsnake.txt": (PATT, "XSS Injection/Intruders/RSNAKE_XSS.txt"),
    "payloads/xss/polyglots.txt": (PATT, "XSS Injection/Intruders/XSS_Polyglots.txt"),
    "payloads/xss/quick.txt": (PATT, "XSS Injection/Intruders/xss_payloads_quick.txt"),
    "payloads/traversal/directory_traversal.txt": (PATT, "Directory Traversal/Intruder/directory_traversal.txt"),
    "payloads/traversal/jhaddix_lfi.txt": (PATT, "File Inclusion/Intruders/JHADDIX_LFI.txt"),
    "payloads/cmdi/unix.txt": (PATT, "Command Injection/Intruder/command-execution-unix.txt"),
    "payloads/cmdi/command_exec.txt": (PATT, "Command Injection/Intruder/command_exec.txt"),
    # Held-out set (SecLists). Rules were tuned on the PayloadsAllTheThings lists above, never on these;
    # lists that duplicate PayloadsAllTheThings (Jhaddix, RSnake) are deliberately left out.
    "heldout/sqli/generic.txt": (SECL, "Fuzzing/Databases/SQLi/Generic-SQLi.txt"),
    "heldout/sqli/quick.txt": (SECL, "Fuzzing/Databases/SQLi/quick-SQLi.txt"),
    "heldout/sqli/sqlmap_high_boolean.txt": (SECL, f"{SQLMAP}/High-Risk-Payloads/boolean_blind.txt"),
    "heldout/sqli/sqlmap_high_error.txt": (SECL, f"{SQLMAP}/High-Risk-Payloads/error_based.txt"),
    "heldout/sqli/sqlmap_high_time.txt": (SECL, f"{SQLMAP}/High-Risk-Payloads/time_blind.txt"),
    "heldout/sqli/sqlmap_low_boolean.txt": (SECL, f"{SQLMAP}/Low-Risk-Payloads/boolean_blind.txt"),
    "heldout/sqli/sqlmap_low_error.txt": (SECL, f"{SQLMAP}/Low-Risk-Payloads/error_based.txt"),
    "heldout/sqli/sqlmap_low_inline.txt": (SECL, f"{SQLMAP}/Low-Risk-Payloads/inline_query.txt"),
    "heldout/sqli/sqlmap_low_stacked.txt": (SECL, f"{SQLMAP}/Low-Risk-Payloads/stacked_queries.txt"),
    "heldout/sqli/sqlmap_low_time.txt": (SECL, f"{SQLMAP}/Low-Risk-Payloads/time_blind.txt"),
    "heldout/sqli/sqlmap_medium_stacked.txt": (SECL, f"{SQLMAP}/Medium-Risk-Payloads/stacked_queries.txt"),
    "heldout/sqli/sqlmap_medium_time.txt": (SECL, f"{SQLMAP}/Medium-Risk-Payloads/time_blind.txt"),
    "heldout/xss/payloadbox.txt": (SECL, "Fuzzing/XSS/human-friendly/XSS-payloadbox.txt"),
    "heldout/xss/somdev.txt": (SECL, "Fuzzing/XSS/human-friendly/XSS-Somdev.txt"),
    "heldout/xss/portswigger_no_parens.txt": (SECL, "Fuzzing/XSS/human-friendly/xss-without-parentheses-semi-colons-portswigger.txt"),
    "heldout/xss/polyglots_dmiessler.txt": (SECL, "Fuzzing/XSS/Polyglots/XSS-Polyglots-Dmiessler.txt"),
    "heldout/traversal/lfisuite.txt": (SECL, "Fuzzing/LFI/LFI-LFISuite-pathtotest.txt"),
    "heldout/traversal/crowdshield.txt": (SECL, "Fuzzing/LFI/LFI-linux-and-windows_by-1N3@CrowdShield.txt"),
    "heldout/cmdi/commix.txt": (SECL, "Fuzzing/command-injection-commix.txt"),
    "ecml2007/xml_train.txt": (ECML, "OriginalDataSets/ecml_pkdd/dataset_ecml_pkdd_train_test/xml_train.txt"),
    "ecml2007/xml_test.txt": (ECML, "OriginalDataSets/ecml_pkdd/dataset_ecml_pkdd_train_test/xml_test.txt"),
    "httpparams/payload_full.csv": (HTTPPARAMS, "payload_full.csv"),
    **{f"secrepo/access.log.{day}.gz": SECREPO.format(day=day) for day in SECREPO_DAYS},
}


def main() -> int:
    with httpx.Client(timeout=120, follow_redirects=True) as client:
        for dest, source in FILES.items():
            target = OUT / dest
            if target.exists():
                print(f"have   {dest}")
                continue
            if isinstance(source, str):
                url = source
            else:
                (repo, sha), path = source
                url = f"https://raw.githubusercontent.com/{repo}/{sha}/{quote(path)}"
            r = None
            for attempt in range(3):
                try:
                    r = client.get(url)
                    break
                except httpx.HTTPError as exc:
                    print(f"retry  {dest}: {type(exc).__name__}", file=sys.stderr)
                    time.sleep(2 * (attempt + 1))
            if r is None:
                print(f"FAILED {dest}: network error, run again later", file=sys.stderr)
                return 1
            if r.status_code == 404 and isinstance(source, str):
                print(f"missing {dest} (not published by the source, skipped)")
                continue
            if r.status_code != 200:
                print(f"FAILED {dest}: HTTP {r.status_code}", file=sys.stderr)
                return 1
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(r.content)
            print(f"got    {dest}  {len(r.content):>9,} bytes  sha256 {hashlib.sha256(r.content).hexdigest()[:16]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
