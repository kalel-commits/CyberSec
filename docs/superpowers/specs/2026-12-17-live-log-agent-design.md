# Live log agent and production basics: design

Status: awaiting approval · first written 2026-12-17, revised 2026-12-20 (free hosting, production basics)

## Why

Today ThreatLens only sees logs that someone uploads by hand. A website owner (the motivating case: a friend's
startup) wants to install something once and then be told about attacks as they happen. This turns ThreatLens
from a file-analysis tool into a monitoring service, which is also the stronger project story.

The 2026-12-20 revision adds the production basics that an honest review found missing: several customers with
isolated data, a real database, alert routing, retention, monitoring, and a security review. All of it must run
on free hosting.

## Goals

1. **Agent** (`threatlens-agent`): installed on the web server, follows the Nginx/Apache access log and ships new
   lines to ThreatLens automatically. No change to the website's code.
2. **Accounts, customers and site keys**: the dashboard requires a login. Each customer account owns its own
   sites and sees only their alerts. Each monitored site has its own secret key for the agent.
3. **Detection that remembers**: correlation rules (brute force, error bursts) work across batches, a continuing
   attack updates one alert instead of creating many, and each site learns its own baseline automatically.
4. **Live dashboard**: new and updated alerts appear without reloading.
5. **Alert routing**: signature-rule alerts at or above a threshold are sent to Discord (then Slack and email).
   Baseline and error-burst alerts go to a "needs review" queue and are not sent.
6. **Real database**: Postgres in production, SQLite for local runs and tests, same code.
7. **Retention**: old data is deleted on a schedule, so the free database never fills up.
8. **Monitoring**: health and status endpoints, a heartbeat from every agent, an alert when an agent goes silent.
9. **Security review**: a documented review of ThreatLens itself, with every finding fixed or explicitly accepted.
10. **Demo**: one `docker compose up` runs a real Nginx site + agent + ThreatLens + Postgres, and an attack
    script whose alerts appear live.

## Non-goals

- Blocking attacks (no WAF mode). ThreatLens stays detection + triage.
- In-app code packages (Python/Node middleware). Later, on the same ingest API.
- Automatic AI triage of every alert (cost and quota). Triage stays a button.
- Teams, shared organisations or custom roles. One account = one customer; roles are only `admin` (runs the
  deployment, can see the status page), `owner` (a customer) and `demo`.
- Self-service sign-up and billing. The admin creates customer accounts.
- High availability. The free plan runs one instance that sleeps when idle. The code keeps all state in the
  database so it could run several instances on paid hosting, but that is not built or tested (see "Single
  instance" below).
- Log sources other than Nginx/Apache combined format (JSON logs, cloud log drains).

## Anti-goals (would make it a failure even if it works)

- The agent slows down, crashes or fills the disk of the web server.
- Passwords or tokens leave the web server in clear text.
- Attacker-controlled text in a log line can trigger anything in a notification (e.g. `@everyone` in Discord,
  links or mentions in Slack) or in the dashboard.
- A leaked site key gives access to the dashboard or to any alert.
- One customer can see, change or infer anything about another customer's sites or alerts.
- Notifications so noisy that the owner mutes them (the real-world test showed the baseline and error-burst rules
  are right only about half the time; they must not page anyone).
- The free hosting quietly loses data while the dashboard looks healthy.

## Constraints

- **Free hosting only (owner's decision).** App: Render free web service (one instance, sleeps after about
  15 minutes idle, cold start up to about a minute, ephemeral disk). Database: a free external Postgres.
- The detection engine, RAG, guards and evaluation stay as they are. The existing 77 tests keep passing, and the
  evaluation numbers in the README don't change (per-line detection is untouched).
- The agent must run on a typical Linux web server with nothing but Python 3.9+ (standard library only), and on
  Windows for local testing.
- Free Postgres plans have small storage quotas (Neon's free plan is about 0.5 GB at the time of writing; check
  before relying on it). Storage is budgeted, see Retention.

## Approaches considered

Log collection (decided in conversation 2026-12-17):

| Approach | Trade-off | Decision |
|---|---|---|
| Agent that follows the log file | Works for any stack behind Nginx/Apache; no code change; industry pattern (Splunk/Wazuh forwarders). Can't see POST bodies. | **Chosen** |
| In-app middleware package (Python / Node) | Sees POST bodies (recall 17% → 27% on CSIC), but one package per language and touches the site's code. | Later |
| Existing shippers (Fluent Bit, Vector) only | No code to write, but heavier setup for a small startup and no local redaction we control. | Supported as a side effect: anything that can POST lines with the key works |

Storage on free hosting (decided in conversation 2026-12-20: stay free):

| Approach | Trade-off | Decision |
|---|---|---|
| SQLite on Render's disk | Nothing to set up, but the free disk is wiped on every restart and deploy: accounts, keys and alerts vanish. | Local runs and tests only |
| Free external Postgres (Neon) | Survives restarts; small storage quota; one more account to create. | **Chosen** (choice of Neon is the builder's call, below) |
| Paid always-on instance with a disk | Simplest and most reliable. | Rejected: not free |

## Design

### 1. The agent (`agent/threatlens_agent.py`, standard library only)

- Config by flags or env: `--url`, `--key` (or `THREATLENS_KEY`), `--file` (repeatable), `--state`.
- Follows the file from the end on first start (does not replay old history unless `--from-start`).
- Survives log rotation: detects a new inode / truncated file and reopens.
- Remembers its position (file id + byte offset) in a small state file, written after each successful send, so a
  restart neither loses nor repeats lines.
- Batches: sends every 5 s or every 500 lines, whichever comes first; gzip JSON over HTTPS;
  `Authorization: Bearer <site key>`.
- Heartbeat: if there are no new lines for 60 s, sends an empty batch, so the server can tell "quiet site" from
  "dead agent". The heartbeat carries the agent version and the dropped-line counter.
- Redacts locally before sending, using the same patterns as `guard/redact.py` (vendored copy, kept in sync by a test).
- Failure handling: exponential backoff (max 60 s), bounded in-memory buffer (default 10,000 lines; oldest dropped
  with a counter reported in the next batch), never blocks or crashes on bad lines. The free server's cold start
  (up to about a minute) is absorbed by the backoff and the buffer.
- Ships with a systemd unit and install notes (read access via the `adm` group; no root).

### 2. Accounts, customers and site keys

- `users` table: username, role (`admin` | `owner` | `demo`), scrypt password hash (stdlib `hashlib.scrypt`). The
  first admin is created from `ADMIN_USERNAME` / `ADMIN_PASSWORD` env on start-up (fits Render), or
  `python -m threatlens.admin create-user`. The admin creates `owner` accounts (customers) from the dashboard or
  the CLI.
- Login sets an HttpOnly, SameSite=Strict session cookie (Secure when served over HTTPS) holding a random token;
  sessions table with expiry (stored hashed); logout. Login attempts rate-limited per IP and per username.
- `sites` table: id, owner user id, name, demo flag, SHA-256 hash of the key, created_at, last_seen_at,
  lines_received, agent_version, dropped_lines. The key (`tl_…`, 32 random bytes) is shown once at creation and
  never stored in clear.
- **Customer isolation:** every alert, baseline, correlation-window row and notification setting carries a
  `site_id`, and every query goes through one helper that limits it to the sites the logged-in user may see (an
  owner sees their own sites, a demo user only demo sites, the admin sees everything). Asking for an alert of
  another customer returns 404, not 403, so ids can't be probed.
- All dashboard `/api/*` routes require a session, except `/api/health` and the login route. The agent's ingest
  route accepts only a site key, and a site key works only there.
- The dashboard has a site filter and a "Sites" page (create site, copy key once, see last contact and agent
  status, rotate or revoke key). Manual upload stays, under a "Manual upload" site per owner.

### 3. Detection that remembers

- New endpoint `POST /api/v1/ingest` (site key) takes a batch of raw lines.
- Signature rules run per line, unchanged.
- Per site, the server keeps a sliding window of recent login attempts and 5xx responses per IP (last 15 min, in
  the database so a restart or a sleeping instance doesn't forget a half-finished brute force). Correlation rules
  run on window + new batch.
- Alert identity becomes (site, rule, IP, "open" period): while the same rule keeps firing from the same IP within
  30 minutes of the last hit, the existing alert is updated (count, last_seen, newest evidence, severity can only
  go up). After 30 quiet minutes a new alert starts. Analyst status is kept on updates; a dismissed alert that
  fires again is reopened with a note. Campaign alerts (CMS probes from many IPs) merge per (site, rule).
- **Per-site baseline, learned automatically:** a new site starts in "learning" mode. Lines with no signature
  hit, status below 400, and no injection markers (the same filter as `learn_baseline`) are learned as they
  arrive. After 7 days *and* at least 20,000 learned requests, the baseline is frozen and starts scoring. The
  owner can restart learning from the Sites page (after a site redesign, say). Stored per site as JSON in the
  database, never pickle.
- The batch upload path (`/api/ingest`) uses the same merge logic, which also removes the duplicate-alert quirk
  of overlapping uploads.

### 4. Live dashboard

- `GET /api/stream`: Server-Sent Events (session cookie), events `alert.created`, `alert.updated`,
  `site.seen`, filtered by the same isolation helper. The UI subscribes with `EventSource`, updates the list in
  place and briefly highlights new alerts. Falls back to polling every 15 s if the stream drops (expected when
  the free instance sleeps). Keeps the minimalist UI.
- **Single instance:** events are published in memory. This is correct for the one free instance. Running
  several instances would need Postgres `LISTEN/NOTIFY` instead; documented, not built.

### 5. Alert routing

- Two tiers, from the real-world test (signature rules 24/24 real; baseline and error burst about half):
  - **Notify:** signature-rule alerts at or above `NOTIFY_MIN_SEVERITY` (default `high`).
  - **Needs review:** baseline and error-burst alerts, any severity. Shown in a "Needs review" tab with a count
    badge, never sent. The analyst can confirm (it then counts as a real alert) or dismiss.
- Channels per owner, set on the Sites page: a Discord webhook (first), then Slack webhook and email. The admin's
  env settings (`NOTIFY_DISCORD_WEBHOOK`, `NOTIFY_SLACK_WEBHOOK`, `SMTP_HOST/PORT/USER/PASSWORD/FROM`) act as the
  default for the admin's own sites. Webhook URLs are secrets: stored encrypted with a key from env
  (`SECRET_KEY`), shown masked, never logged.
- Sent on alert creation and on severity escalation only, not on every update; at most 10 messages per site per
  10 minutes, then one summary.
- Message: site, severity, rule title, OWASP category, source IP, count, link to the alert (`PUBLIC_URL` env).
  Attacker-controlled text (path, user agent) is truncated to 120 chars, put in a code block, and escaped; Discord
  messages set `allowed_mentions: {parse: []}`; Slack text escapes `& < >`.
- Sent from a background worker so ingest never waits on a webhook. Failed sends are retried 3 times, then
  recorded on the alert ("notification failed") so a broken webhook is visible.

### 6. Database

- `DATABASE_URL` selects the database: `postgresql://…` in production, a SQLite file when unset (local runs,
  tests). One data-access layer with portable SQL; schema created and upgraded by numbered migration files run
  on start-up (a `schema_version` table), so a deploy never needs a manual step.
- Connection pool small (free Postgres plans limit connections); TLS required for remote Postgres.
- Tests run on SQLite always, and on Postgres when `TEST_DATABASE_URL` is set (the compose demo provides one).

### 7. Retention

- Raw log lines are never stored. What is kept: alert evidence (at most 8 lines per alert, already redacted), the
  15-minute correlation window, baselines, and accounts.
- Defaults (env-configurable): correlation window rows deleted after 15 min; dismissed alerts after 30 days;
  other alerts after 90 days; expired sessions after 1 day.
- A cleanup job runs at start-up and then hourly while the instance is awake (a sleeping free instance can't run
  jobs; catching up on wake is enough because nothing grows while it sleeps).
- Storage guard: the status page shows the database size; above 80% of `DB_QUOTA_MB` the admin sees a warning,
  and the cleanup shortens retention for dismissed alerts first.

### 8. Monitoring

- `GET /api/health` (public): process up, database reachable, knowledge-base integrity. No customer data.
- `GET /api/status` (admin): per site last contact, lines/minute, dropped lines, agent version, baseline state;
  notification queue length and failures; database size; cleanup last run.
- **Silent agent:** a site that sent anything in the last 24 h and then nothing (not even a heartbeat) for 10
  minutes raises a "agent silent" alert to its owner (notify tier). Checked on every ingest and every cleanup run.
- Optional, documented: a free external uptime pinger on `/api/health` tells the admin if ThreatLens itself is
  down. Note it also keeps the free instance awake, which uses most of the free monthly hours for one service.
- Structured JSON logs (no secrets, no raw request lines) to stdout, which Render keeps for a short time.

### 9. Security review (self-review, not independent)

- Done after everything else is built, against the finished code:
  - a threat model of the new surfaces (agent ingest, login, sessions, SSE, webhooks, customer isolation);
  - a check against OWASP ASVS level 1 for authentication, sessions, access control, input handling and secrets;
  - dependency audit (`pip-audit`, `npm audit`) and a secret scan of the repo history;
  - targeted tests for each finding (e.g. cross-customer access, key reuse, session fixation, hostile log lines).
- Findings, fixes and accepted risks are written up in `docs/security-review.md`, which says plainly that it is
  a self-review by the builder and that a real launch needs an independent penetration test.

### 10. Demo kit (`demo/`)

- `docker-compose.yml`: `site` (Nginx serving a tiny static shop, logs to a shared volume), `threatlens`,
  `postgres`, `agent`.
- `demo/attack.py`: sends a realistic mix of normal browsing and attacks (SQLi, XSS, traversal, brute force with
  a final success, scanner) at a chosen pace against the demo site, so alerts appear live. The demo site's
  baseline is seeded from the synthetic normal traffic so the learned detector works immediately.

## Build order

Each stage ends with its tests passing, a review, and a local commit; nothing is pushed without the owner's go-ahead.

1. Database layer and migrations (SQLite + Postgres), existing features moved onto it.
2. Accounts, customers, site keys, isolation helper.
3. Ingest endpoint, merge logic, correlation window, per-site baseline learning.
4. Agent.
5. Live dashboard (SSE) and the Sites / Needs review pages.
6. Alert routing (Discord, then Slack and email).
7. Retention, monitoring, status page, silent-agent alert.
8. Demo kit; Render + Neon deployment notes.
9. Security review and fixes.

## Testing

- Agent: rotation, truncation, restart resume, backoff, buffer cap, heartbeat, redaction parity with the server.
- Auth: login/logout, session expiry, key hashing, key can't read dashboard, revoked key rejected, rate limits.
- Isolation: for every dashboard route and the SSE stream, owner A gets nothing of owner B's (404 for ids); demo
  user limited to demo sites and read/triage actions.
- Merge logic: continuing attack updates one alert; 30-min gap starts a new one; brute force split across
  batches is detected; severity never goes down; analyst status preserved.
- Baseline learning: learning-mode switch after time and count; attacks during learning are not learned; restart.
- Routing: signature alerts notified, baseline and error-burst alerts only queued; threshold; rate limit; retry
  and failure recording; escaping of hostile payloads (`@everyone`, `<!channel>`, links).
- Database: the full suite on SQLite, and on Postgres when available; migrations from empty and from the
  previous version.
- Retention: each rule deletes exactly what it should; storage guard.
- Monitoring: silent-agent alert fires once and clears when the agent returns.
- End-to-end: compose demo, attack script, alert visible via API within 10 s; Discord message received.
- Existing evaluation numbers unchanged.

## Decisions by the owner

1. **Public demo: a demo login shown on the login page.** A `demo` account (from `DEMO_USERNAME` /
   `DEMO_PASSWORD`, shown on the page when `DEMO_LOGIN_HINT=1`) can view alerts and run triage for sites marked
   demo only. It cannot create or revoke sites, upload, delete alerts or see other sites.
2. **Discord first.** Discord gets the end-to-end test; Slack and email follow with unit tests (payload, escaping).
3. **Free hosting only** (2026-12-20): Render free plan plus a free external Postgres; no high availability.
4. **Build all of it** (2026-12-20): live ingestion, multiple customers, real database, alert routing,
   retention, monitoring and a security review.

## Calls made by the builder (owner to check)

1. Neon as the free Postgres: it has no inactivity pause that deletes or locks the database, unlike some other
   free plans. Any Postgres URL works.
2. Customers are created by the admin; there's no public sign-up (keeps the attack surface and abuse risk small).
3. Two-tier routing, from the real-world evaluation: only signature rules notify.
4. Baseline learning period: 7 days and 20,000 requests, whichever comes later.
5. Retention defaults: 90 days for alerts, 30 for dismissed ones; raw lines never stored.
6. Silent agent: 10 minutes without a heartbeat.

## Left to the builder

File layout inside `threatlens/`, SQL schema details, UI styling within the existing minimalist look, exact batch
and backoff constants, wording of notifications.
