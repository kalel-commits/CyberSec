# ThreatLens security review

**What this is:** a self-review by the builder, made on 2026-12-21 against branch `prod-basics` after every
feature was built. It is not an independent assessment. A real launch with customer data needs an independent
penetration test; the builder can't see their own blind spots, and the reviewers here (the builder and a separate
AI reviewer instance) share the same view of the design.

## Scope

The parts added for live monitoring, where a mistake exposes someone else's data or the server:

| Surface | Who can reach it | Trust boundary |
|---|---|---|
| Agent ingest `POST /api/v1/ingest` | anyone on the internet with a site key | log lines are attacker-controlled text |
| Login, sessions, CSRF | anyone on the internet | passwords, session cookies |
| Customer isolation (`Access`) | every signed-in user | owner A must never see owner B's sites or alerts |
| Live stream `GET /api/stream` | signed-in users | same isolation, long-lived connections |
| Notifications (Discord, Slack, email) | owners configure them | the server makes outbound requests; webhook URLs are secrets |
| LLM triage | signed-in users | log lines reach a language model |
| Admin: users, status | admin only | role checks |
| Agent (`agent/threatlens_agent.py`) | runs on customers' servers | reads their logs, holds their site key |
| Deployment (Docker, Render, Neon, demo kit) | operator | secrets in configuration |

The web-attack detection itself (OWASP Top 10 rules, learned baseline) and the LLM pipeline's guards against
the OWASP LLM Top 10 were reviewed when they were built; see the README's evaluation sections.

## Method

1. A threat model of each surface (below): who attacks it, what they want, what stops them.
2. OWASP ASVS 4.0.3 level 1 for authentication (V2), sessions (V3), access control (V4), validation and
   encoding (V5), errors and logging (V7), data protection (V8), communications (V9), API (V13) and
   configuration (V14).
3. Tools:
   - `pip-audit` on the development environment and on the packages inside the Docker image;
   - `npm audit` on the UI;
   - `gitleaks` over the whole git history and the working folder.
4. An adversarial pass: proof-of-concept requests against the real app (FastAPI's test client) for each
   threat. Every finding that was fixed has a test that failed before the fix (`backend/tests/test_security.py`
   and the stage test files).

## Threat model

**Agent ingest.**
- *Attacker:* anyone who can send HTTP; also a visitor of a monitored site, who controls the text of log lines.
- *Wants:* to write into another customer's alerts, exhaust the server, run script in an analyst's browser
  through a crafted log line, or hide an attack.
- *Defences:*
  - site keys are random (`tl_` + 32 bytes) and stored hashed; a missing, wrong or revoked key gets 401;
  - a key maps to exactly one site, so a batch can only land on its own site;
  - limits: 1 MiB per request (8 MiB once decompressed, enforced while inflating), 5,000 lines, 2,000 characters
    per line, 120 batches per site per minute;
  - log text is only ever rendered as text by React (no `dangerouslySetInnerHTML`), under a CSP that allows no
    inline script;
  - detections are decided by rules and the baseline, never by the LLM, so text in a log line can't change
    severity or hide an alert.

**Login and sessions.**
- *Attacker:* password guessing, session theft, cross-site request forgery.
- *Defences:*
  - scrypt password hashes; 12+ characters for owners and admins;
  - 10 failures per 15 minutes per IP block that IP (an IPv6 /64 counts as one address), and a username under
    attack is blocked only for IPs that already failed, so its owner can still sign in;
  - however many addresses an attacker has, one account takes at most 100 wrong passwords an hour;
  - sessions are random tokens, stored hashed, in an HttpOnly, SameSite=Strict cookie (Secure over HTTPS),
    12 hours by default;
  - logout deletes the session; disabling a user deletes all their sessions;
  - unsafe `/api/*` calls need `X-Requested-With: threatlens`, which a cross-site form can't send.

**Customer isolation.**
- *Attacker:* a paying customer (owner) reading or changing another customer's data, or the public demo
  login doing more than view and triage.
- *Defences:*
  - every route resolves sites through one helper (`Access`), which answers 404 for sites the user can't see
    and 403 for writes they may not make;
  - alert ids are looked up together with the user's visible sites, never alone;
  - the live stream filters events by the same visible-site list;
  - tests cover each route for owner A against owner B's ids.

**Notifications.**
- *Attacker:* an owner pointing a webhook at an internal address (SSRF), or a log line that pings `@everyone`
  or plants a link.
- *Defences:*
  - only `https://discord.com/api/webhooks/…` and `https://hooks.slack.com/services/…` shapes are accepted,
    with no userinfo, ports or redirects;
  - webhook URLs are encrypted with a key derived from `SECRET_KEY` and only ever shown masked;
  - mentions are disabled, Slack control characters are escaped, evidence sits in a code block it can't close,
    and the source IP is shown only if it parses as an IP;
  - at most 10 messages per site per 10 minutes, and "Send test" is limited to 5 a minute.

**LLM triage.**
- *Attacker:* a log line written to manipulate the model (prompt injection), exfiltrate secrets, or make
  the analyst ignore an alert.
- *Defences:* the OWASP LLM Top 10 guards described in the README:
  - injection scanning, secret redaction and spotlighting of untrusted text;
  - output schema validation, citation and ATT&CK grounding, a canary;
  - no severity downgrade by the model.

**The agent.**
- *Attacker:* someone on the network path, or a ThreatLens server that isn't the real one.
- *Defences:*
  - HTTPS required except to localhost (or with an explicit `--allow-http`);
  - redirects not followed, and a success answer must be ThreatLens's JSON;
  - secrets redacted from lines before sending;
  - runs as an unprivileged user under a hardened systemd unit;
  - standard library only (no third-party supply chain).

**Deployment.**
- *Attacker:* anyone reading the repository or the logs.
- *Defences:*
  - secrets only from environment variables, never in the image or the repository;
  - settings objects hide secrets from their printed form;
  - database URLs are logged with the password removed;
  - `.env` files are git-ignored;
  - the demo kit listens on 127.0.0.1 only.

## Tool results

| Tool | Target | Result |
|---|---|---|
| `npm audit` | UI dependencies (all, and production only) | 0 vulnerabilities |
| `pip-audit` | development environment | `setuptools` 65.5.0 had advisories; upgraded, then 0 |
| `pip-audit` | packages inside the Docker image | the base image's `pip` 25.0.1 had advisories (it isn't used at run time); the image now upgrades pip, then 0 |
| `gitleaks` | all 56 commits | 3 hits, all deliberate fakes: a README placeholder key, a made-up token in the labelled dataset and a made-up Stripe-style key in the demo log (both there for the "secret in URL" rule). Listed in `.gitleaksignore`; history now scans clean |
| `gitleaks` | working folder | further hits only in git-ignored files (local `.env`, virtualenv, `node_modules`, data folders); nothing that can be committed |

## Findings

No critical or high findings. Isolation held on all 18 routes that take a site or alert id, CSRF protection
on all 20 unsafe routes, and the ingest limits, session handling, SSRF checks and output encoding held
against the proof-of-concept requests.

Every fix below has a test in `backend/tests/test_security.py` that failed before the fix.

### Medium (all fixed)

| # | Finding | Fix | Test |
|---|---|---|---|
| M1 | The login lockout counted per IP. An attacker with many addresses (a botnet, or one IPv6 /64, which is 2^64 addresses) got 10 guesses from each, without limit. | Each account takes at most 100 wrong passwords an hour across all addresses. Every per-address limit (login, rate limits, demo streams) counts an IPv6 /64 as one address. | `test_rotating_addresses_cannot_guess_forever`, `test_ipv6_neighbours_count_as_one_address` |
| M2 | The public demo login could open live streams from many addresses until it held all 200 slots, so customers' dashboards stopped updating. | Demo visitors share at most 50 of the 200 stream slots. | `test_demo_streams_cannot_take_every_slot` |
| M3 | Anonymous `GET /api/health` checked whether the LLM was reachable on every call (a paid API request each time), and returned the model name and the provider's error text. | The reachability check is reused for 60 seconds, and the public answer gives only the provider's name and whether it is available. | `test_public_health_is_cheap_and_quiet` |
| M4 | The prompt-injection scan could be bypassed with full-width letters or zero-width characters inside words. The model could then rate a real attack "benign" or "low" without the no-downgrade rule applying (it applies only when injection is detected). | The scan folds Unicode compatibility forms (NFKC) and removes invisible format characters first. The alert page labels the model's verdict and severity as the AI's opinion, and says plainly when it rates lower than the rule that the rule's severity stands. | `test_injection_scan_sees_through_disguises` |

On M4, the model is still allowed to disagree when no injection is detected: that disagreement is how it
helps with false positives. A model's opinion never changes an alert's stored severity, status or
notifications, which are decided by the rules. See accepted risks.

### Low (fixed)

| # | Finding | Fix | Test |
|---|---|---|---|
| L1 | The rate-limit table grew with every new address and was never cleaned: memory grew without bound under a flood of addresses. | Entries idle for a minute are dropped; above 50,000 entries the least recently seen go. | `test_rate_limit_table_stays_bounded` |
| L3 | The security headers were missing on the early 403 and 429 answers (the middleware order put them inside the guard). | The header middleware is registered last, so it wraps everything. | `test_headers_on_early_answers` |
| L6 | `Alice` and `alice` could be created as two accounts, which look the same in an alert list or audit. | Usernames are unique regardless of case. | `test_usernames_are_case_insensitive` |
| L7 | `GET /api/baseline` (a read) created a "Manual upload" site as a side effect. | Reading creates nothing; with no manual site it answers "not learned". | `test_reading_the_baseline_creates_nothing` |
| L8 | CORS for the Vite dev server (`localhost:5173`) was on in production. Not exploitable on its own (credentials are not allowed cross-site and the session cookie is SameSite=Strict), but needless. | Removed: in development the Vite server proxies `/api`, so no CORS is needed. | `test_no_dev_cors_in_production` |
| — | `/api/` answers (site keys, alerts) could be kept by a browser or proxy cache. | `Cache-Control: no-store` on every `/api/` answer. | `test_api_answers_are_not_cached` |
| — | `server: uvicorn` header revealed the server software. | The image runs uvicorn with `--no-server-header`. | checked by hand on the built image |

### Low (accepted, not fixed)

| # | Finding | Why it stays |
|---|---|---|
| L2 | Behind a proxy, `TRUST_PROXY=1` takes the client address from `X-Forwarded-For`. If it is set where no proxy adds that header, clients can choose their own address and step around the per-address limits. | It is off by default, and `docs/deploy.md` gives a two-step check for whether the platform's proxy sets the header. **Not verified on Render** (see below). The per-account login ceiling (M1) holds either way. |
| L4 | No way for a user to change their own password; an admin resets it. | A small team tool; recorded as roadmap. |
| L5 | Passwords are not checked against breached-password lists (ASVS 2.1.7). | Needs a third-party lookup (k-anonymity API) or a large local list; 12+ characters and the lockout limit the risk. Roadmap. |

## OWASP ASVS 4.0.3 level 1

Level 1 requirements that apply, grouped by result. "Pass" means checked against the code and, where it says
so, a test.

| Area | Pass | Fail or partial |
|---|---|---|
| V2 Authentication | 2.1.1 (12+ chars), 2.1.3 (no truncation), 2.1.4 (any characters), 2.1.9 (no composition rules), 2.1.10 (no forced rotation), 2.2.2 (no weak authenticators), 2.4.1 (scrypt), 2.5.2 (no hints), 2.7/2.8 n/a | 2.1.2 partial: 64+ characters are allowed, but the cap is 256, not the 128 ASVS asks (harmless with scrypt; noted); 2.1.5–2.1.8 and 2.1.12: no self-service password change, so no strength meter or "show password" on a change form (L4); 2.1.7 breached-password check (L5); 2.2.1 anti-automation: per-IP and per-account limits pass, but no CAPTCHA or credential-stuffing detection beyond them; 2.2.3 no notification after a password reset or new sign-in; 2.3.1 initial passwords are set by an admin and not forced to change; 2.5.4 the demo account is a shared account by design (accepted) |
| V3 Sessions | 3.1.1 (no tokens in URLs), 3.2.1–3.2.3 (new random token at login, stored hashed, HttpOnly cookie), 3.3.1 (logout ends the session), 3.4.1–3.4.3 (Secure, HttpOnly, SameSite) | 3.4.4 cookie uses no `__Host-` prefix (the cookie is host-only already; the prefix would make that browser-enforced); 3.3.2 n/a |
| V4 Access control | 4.1.1–4.1.5 (server-side, deny by default, one helper), 4.2.1 (no direct object references across customers, tested per route), 4.2.2 (CSRF), 4.3.2 (no directory listing) | 4.3.1 no MFA for the admin |
| V5 Validation, encoding | 5.1.x (Pydantic models, size limits), 5.2.x (no HTML sanitising needed: React text only), 5.3.x (CSP, parameterised SQL everywhere), 5.5.x (no unsafe deserialisation) | — |
| V7 Errors, logging | 7.1.1/7.1.2 (no passwords, tokens or keys logged; DB URLs redacted), 7.4.1 (generic error bodies) | — |
| V8 Data protection | 8.3.1 (secrets in POST bodies and headers, not URLs), 8.3.4 (webhook URLs encrypted at rest) | 8.2.1 fixed in this review (`Cache-Control: no-store`); 8.3.2 no self-service account deletion (an admin deletes) |
| V9 Communications | 9.1.1 HTTPS on Render, HSTS when served over HTTPS; the agent requires HTTPS | — |
| V12 Files | 12.1.1 upload size limits | — |
| V13 API | 13.1.3 (no secrets in URLs), 13.2.1 (only the methods each route needs), 13.2.3 (CSRF header) | 13.2.1 partial before this review (dev CORS, fixed as L8) |
| V14 Configuration | 14.2.1 (pip-audit, npm audit clean), 14.3.2 (API docs and debug off), 14.4.x (CSP, nosniff, frame-ancestors, Referrer-Policy, HSTS) | 14.4.x on early answers fixed in this review (L3) |

## Accepted risks

Decisions made knowingly; each would need revisiting before handling sensitive customer data at scale.

- **No MFA.** An admin or owner account is protected only by its password and the login limits.
- **No self-service password change, no breached-password check** (L4, L5).
- **The public demo account.** Anyone can view the demo site's alerts and run triage on them (it can't change
  anything else; tests cover each route). Triage on a real LLM costs money, which the per-address rate
  limits and the 60 s health cache keep bounded, not zero.
- **The model can be steered when no injection is detected.** A cleverly written log line can make the AI
  triage say "benign". The alert stays at the rule's severity and is still notified; the page says the AI
  disagrees and tells the analyst to check the evidence. Forcing the model to agree with the rule would remove
  its value as a second opinion on false positives.
- **A large botnet against one account.** 100 guesses an hour can't crack a 12+ character random password,
  but a weak one chosen from common phrases could fall over months. Each hour of attack also locks the
  account's owner out (they can sign in again when it ends, or after a restart).
- **In-memory limits and state.** Rate limits, login failures, stream counts and notification limits live in
  the process: a restart resets them, and running several instances would multiply them. ThreatLens runs as
  one instance.
- **Email addresses are not verified** before alerts are sent to them; only the owner can set them, so this
  harms only the owner's own setup.
- **Demo kit defaults.** `demo/` uses fixed, published passwords. It listens on 127.0.0.1 only and is for
  local demos; the README says not to expose it.
- **Client address on Render** (L2): see below.

## Not verified

- **How Render's proxy handles `X-Forwarded-For`.** Whether it overwrites or appends a client-sent header
  decides whether `TRUST_PROXY=1` is safe there. `docs/deploy.md` gives the check; it has not been run on the
  live service.
- **The live deployment.** These checks ran on the code and a local Docker image. The Render service still runs
  an older version and was not re-scanned.
- **Dependencies after today.** `pip-audit` and `npm audit` results date from 2026-12-21; new advisories
  appear constantly. CI does not yet run them.
- **Independent testing.** No outside penetration test has been done.
