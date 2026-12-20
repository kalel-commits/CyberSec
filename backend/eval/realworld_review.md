# Real-world alert review: secrepo.com access logs, 2017

SecRepo publishes the real daily access logs of secrepo.com. They carry no labels, so every alert ThreatLens
raised was reviewed by hand and classified. This file records each verdict so it can be checked.
Produced by `eval/run_realworld.py`; raw lines are in `.data/datasets/secrepo/` (fetched by `fetch_datasets.py`).

Setup, as a live deployment would run: the baseline learns from all earlier months, then rules + baseline
score the next months. 2017-03-12 was never published by SecRepo.

## Validation: learn Jan, score Feb-Mar (91,838 requests)

Looked at while fixing false positives, so these numbers are not a clean estimate.
First contact raised 25 alerts, 22 of them false: the baseline flagged every never-seen parameter, and real sites
constantly get harmless new ones (WeChat share links `?from=groupmessage&isappinstalled=0`, crawler sort links
`?C=N;O=D`). Fix: a new parameter is flagged only if its name is malformed. After the fix: 8 alerts.

| Alert | Detector | Verdict |
|---|---|---|
| `?410'union/**/select ... concat(user,0x3a,password)` (3 IPs) | rules: SQLi | attack |
| `NewsType.asp?SmallClass=' union select ... from admin` | rules: SQLi | attack |
| `ajax_officebuilding.php?...%d5' union select ... admin_name,pwd` | rules: SQLi | attack |
| `/?-d allow_url_include=On -d auto_prepend_file=http://...` (2 IPs) | baseline | attack (PHP-CGI, CVE-2012-1823) |
| `/(document.location.protocol` | rules: XSS | probe (broken XSS scanner request) |
| 2,073 x `GET /tg/c.zip` with errors | error burst | suspicious bot, not an exploit |

## Test 1: learn Jan-Mar, score Apr-Jun (185,007 requests), scored once

| Alert | Detector | Verdict |
|---|---|---|
| Shellshock `() { foo;}; echo; /usr...` in path | rules: command injection | attack |
| `index.php?s=my/show/id/\..\temp\logs\17_04_30.log` | rules: traversal | attack (ThinkPHP log disclosure) |
| `/backup.sql`, `/backup.sql.gz` | rules: sensitive file | probe |
| `/backup.sql.bz2` | rules: sensitive file | probe |
| `/.git/HEAD` | rules: sensitive file | probe |
| `HEAD /.htaccess` | rules: sensitive file | probe |
| `install/index.php.bak` (2 IPs) | rules: backup file | probe |
| `?redirect:${#matt=#context.get(...)}` (3 IPs) | baseline | attack (Struts2 OGNL, CVE-2013-2251) |
| 57 / 91 / 189 / 434 x 503 while downloading `maccdc2012/*.gz` (4 IPs) | error burst | **false**: download managers throttled |

**11 of 15 real (73%).** Rules 8/8, baseline 3/3, error burst 0/4.
Fix tried from this: an error burst needs errors on at least 3 different URLs. It does not remove these 4 (re-running
Apr-Jun gives the same alerts: the download managers fetched several different files); ignoring 503 responses would.
Test 2 was scored with this rule in place.

Missed (found by searching the test months for common attack strings): **11,633 requests for `/wp-login.php`
from 2,922 IPs**, plus `wp-admin`, `phpmyadmin`, `xmlrpc.php`: a botnet scanning for WordPress, which this site
does not run. ThreatLens has no rule for untargeted CMS scanning.

## Test 2: learn Jan-Jun, score Jul-Sep (173,033 requests), scored once after all changes

| Alert | Detector | Verdict |
|---|---|---|
| Joomla object injection in User-Agent `}__test\|O:21:"JDatabaseDriverMysqli"...` (4 IPs) | rules: deserialization | attack (CVE-2015-8562) |
| `index.php?s=my/show/id/\..\temp\logs\17_07_31.log` | rules: traversal | attack |
| `/wz.bak`, `/wangzhan.bak` (2 IPs) | rules: backup file | probe |
| `wp-admin/setup-config.php` under 5 different folders | error burst | probe (WordPress setup hijack scan) |
| `/?-d allow_url_include=On -d auto_prepend_file=...` | baseline | attack (PHP-CGI) |
| `/self.logs/?C=S&O=A` (3 IPs) | baseline | **false**: Apache directory-listing sort link |
| `/?t=1&amp;cn=...&amp;refsrc=email` | baseline | **false**: link HTML-escaped by an email client |
| 84 x 503 while downloading several datasets | error burst | **false**: download manager |

**9 of 14 real (64%).** Rules 7/7, baseline 1/5, error burst 1/2.

Missed: `/.index.php?xo=echo(base64_decode('...'))`, PHP code injection; no rule for `eval`/`base64_decode`
payloads.

## Summary across both clean tests (358,040 real requests, 29 alerts)

| Detector | Alerts | Real | Precision |
|---|---|---|---|
| Signature rules | 15 | 15 | **100%** |
| Learned baseline | 8 | 4 | 50% (all 4 real ones were exploits the rules missed) |
| Error burst | 6 | 1 | 17% |
| All | 29 | 20 | 69% |

## Fixes from Tests 1 and 2

1. Error bursts ignore 502/503/504 (throttling and gateway errors, not the application failing).
2. The baseline HTML-unescapes `&amp;` before splitting parameters.
3. The baseline no longer flags a value outside a small learned value set (that check added ~1% CSIC recall, and
   it caused the `?C=S&O=A` false alarms).
4. New rule `WEB-CODE-INJECTION`: `eval(`, `assert(`, `base64_decode(`, `system(`, `phpinfo(` and similar calls.
5. New rule `WEB-CMS-PROBE`: requests for `wp-login.php`, `xmlrpc.php`, `phpmyadmin` and similar that the site
   answered with 404. All IPs are grouped into one campaign alert instead of thousands of per-IP alerts.

Re-running the months already reviewed (no longer clean estimates, since the fixes came from them):
Feb-Mar 13 alerts, Apr-Jun 16, Jul-Sep 13, **all real**. Every earlier false alarm is gone, and the new rules caught
PHP `eval` webshell uploads (`pagesize=${@eval($_POST[...])}`, `area=@eval($_POST[c])`), ThinkPHP `{~phpinfo()}`,
the `.index.php?xo=echo(base64_decode(...))` probe missed in Test 2, and the WordPress botnet
(1,811 / 2,944 / 4,385 IPs per quarter).

Side effect checked on other data: CSIC normal traffic 0 false positives; ECML valid requests +1 false positive
(a `system(` token in an ECML request labelled valid; ECML plants attack-like tokens in its valid traffic).

## Test 3: learn Jan-Sep, score Oct-Dec (235,884 requests), downloaded after the fixes, scored once

| Alert | Detector | Verdict |
|---|---|---|
| `NewsType.asp?SmallClass=' union select ... username+CHR(124)+password ... from admin` | rules: SQLi | attack |
| `POST /cgi-bin/php?-d allow_url_include=on -d safe_mode=off ...` against php, php5, php-cgi, php.cgi, php4 | rules: traversal | attack (PHP-CGI, CVE-2012-1823) |
| `wp-login.php` and friends, 15,536 requests from 4,987 IPs, all 404 | rules: CMS probe | probe (WordPress botnet) |
| `Mozilla/5.0 zgrab/0.x` | rules: scanner | probe (internet-wide scanner) |
| `Nmap Scripting Engine` user agent (5 IPs) | rules: scanner | probe |

**9 of 9 real (100%).** Rules 9/9; the baseline and error burst raised nothing.

Partial miss: the SQLi IP (58.218.200.115) also sent 47 other requests: FCKeditor file-manager upload probes, a
`PUT` of a `.txt` file (webshell upload attempt, answered 405), and phpcms/dedecms exploit URLs. All failed with
404/405. The IP is alerted through its SQLi request, but nothing names the upload probing.

## Totals across the three clean tests (593,924 real requests)

| Test | Requests | Alerts | Real |
|---|---|---|---|
| 1: Apr-Jun (before fixes) | 185,007 | 15 | 11 |
| 2: Jul-Sep (before fixes) | 173,033 | 14 | 9 |
| 3: Oct-Dec (after fixes) | 235,884 | 9 | 9 |
| All | 593,924 | 38 | 29 (76%) |

Signature rules: 24 of 24 real across all three tests.
