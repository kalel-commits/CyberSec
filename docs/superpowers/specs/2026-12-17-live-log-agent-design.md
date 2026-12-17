# Live log agent: design

Status: awaiting approval · 2026-12-17

## Why

Today ThreatLens only sees logs that someone uploads by hand. A website owner (the motivating case: a friend's
startup) wants to install something once and then be told about attacks as they happen. This turns ThreatLens
from a file-analysis tool into a monitoring service, which is also the stronger project story.

## Goals

1. **Agent** (`threatlens-agent`): installed on the web server, follows the Nginx/Apache access log and ships new
   lines to ThreatLens automatically. No change to the website's code.
2. **Accounts and site keys**: the dashboard requires a login; each monitored site has its own secret key for the agent.
3. **Detection that remembers**: correlation rules (brute force, error bursts) work across batches, and a
   continuing attack updates one alert instead of creating many.
4. **Live dashboard**: new and updated alerts appear without reloading.
5. **Notifications**: high and critical alerts are sent to Discord, Slack and/or email.
6. **Demo**: one `docker compose up` runs a real Nginx site + agent + ThreatLens, and an attack script whose
   alerts appear live.

## Non-goals

- Blocking attacks (no WAF mode). ThreatLens stays detection + triage.
- In-app code packages (Python/Node middleware). Later, on the same ingest API.
- Automatic AI triage of every alert (cost and quota). Triage stays a button.
- Multiple organisations / teams with custom roles. One deployment = one owner; only the fixed `admin` and `demo`
  roles described below.
- Log sources other than Nginx/Apache combined format (JSON logs, cloud log drains).

## Anti-goals (would make it a failure even if it works)

- The agent slows down, crashes or fills the disk of the web server.
- Passwords or tokens leave the web server in clear text.
- Attacker-controlled text in a log line can trigger anything in a notification (e.g. `@everyone` in Discord,
  links or mentions in Slack) or in the dashboard.
- A leaked site key gives access to the dashboard or to other sites' alerts.

## Constraints

- The detection engine, RAG, guards and evaluation stay as they are; the existing 56 tests keep passing.
- The free Render deployment has an ephemeral disk: alerts and accounts reset on restart there. Acceptable for
  the demo; a real deployment mounts a volume (Docker) as documented.
- The agent must run on a typical Linux web server with nothing but Python 3.9+ (standard library only), and on
  Windows for local testing.

## Approaches considered (decided in conversation)

| Approach | Trade-off | Decision |
|---|---|---|
| Agent that follows the log file | Works for any stack behind Nginx/Apache; no code change; industry pattern (Splunk/Wazuh forwarders). Can't see POST bodies. | **Chosen** |
| In-app middleware package (Python / Node) | Sees POST bodies (recall 17% → 27% on CSIC), but one package per language and touches the site's code. | Later |
| Existing shippers (Fluent Bit, Vector) only | No code to write, but heavier setup for a small startup and no local redaction we control. | Supported as a side effect: anything that can POST lines with the key works |

## Design

### 1. The agent (`agent/threatlens_agent.py`, standard library only)

- Config by flags or env: `--url`, `--key` (or `THREATLENS_KEY`), `--file` (repeatable), `--state`.
- Follows the file from the end on first start (does not replay old history unless `--from-start`).
- Survives log rotation: detects a new inode / truncated file and reopens.
- Remembers its position (file id + byte offset) in a small state file, written after each successful send, so a
  restart neither loses nor repeats lines.
- Batches: sends every 5 s or every 500 lines, whichever comes first; gzip JSON over HTTPS;
  `Authorization: Bearer <site key>`.
- Redacts locally before sending, using the same patterns as `guard/redact.py` (vendored copy, kept in sync by a test).
- Failure handling: exponential backoff (max 60 s), bounded in-memory buffer (default 10,000 lines; oldest dropped
  with a counter reported in the next batch), never blocks or crashes on bad lines.
- Ships with a systemd unit and install notes (read access via the `adm` group; no root).

### 2. Accounts and site keys

- `users` table: username, role (`admin` | `demo`), scrypt password hash (stdlib `hashlib.scrypt`). First admin
  created from `ADMIN_USERNAME` / `ADMIN_PASSWORD` env on start-up (fits Render), or
  `python -m threatlens.admin create-user`.
- Login sets an HttpOnly, SameSite=Strict session cookie (Secure when served over HTTPS) holding a random token;
  sessions table with expiry; logout. Login attempts rate-limited.
- `sites` table: id, name, demo flag, SHA-256 hash of the key, created_at, last_seen_at, lines_received. The key
  (`tl_…`, 32 random bytes) is shown once at creation and never stored in clear.
- All dashboard `/api/*` routes require a session, except `/api/health` and the login route. The agent's ingest
  route accepts only a site key, and a site key works only there.
- Alerts gain a `site_id`; the dashboard has a site filter and a "Sites" page (create site, copy key once, see
  last contact, revoke key). Manual upload stays, under a "Manual upload" site.

### 3. Detection that remembers

- New endpoint `POST /api/v1/ingest` (site key) takes a batch of raw lines.
- Signature rules run per line, unchanged.
- Per site, the server keeps a sliding window of recent login attempts and 5xx responses per IP (last 15 min, in
  SQLite so a restart doesn't forget a half-finished brute force). Correlation rules run on window + new batch.
- Alert identity becomes (site, rule, IP, "open" period): while the same rule keeps firing from the same IP within
  30 minutes of the last hit, the existing alert is updated (count, last_seen, newest evidence, severity can only
  go up). After 30 quiet minutes a new alert starts. Analyst status is kept on updates; a dismissed alert that
  fires again is reopened with a note.
- The batch upload path (`/api/ingest`) uses the same merge logic, which also removes the duplicate-alert quirk
  of overlapping uploads.

### 4. Live dashboard

- `GET /api/stream`: Server-Sent Events (session cookie), events `alert.created`, `alert.updated`,
  `site.seen`. The UI subscribes with `EventSource`, updates the list in place and briefly highlights new alerts.
  Falls back to polling every 15 s if the stream drops. Keeps the minimalist UI.

### 5. Notifications

- Channels from env: `NOTIFY_DISCORD_WEBHOOK`, `NOTIFY_SLACK_WEBHOOK`, `SMTP_HOST/PORT/USER/PASSWORD/FROM`
  + `NOTIFY_EMAIL_TO`. Threshold `NOTIFY_MIN_SEVERITY` (default `high`).
- Sent on alert creation and on severity escalation only, not on every update; at most 10 messages per site per
  10 minutes, then one summary.
- Message: site, severity, rule title, OWASP category, source IP, count, link to the alert (`PUBLIC_URL` env).
  Attacker-controlled text (path, user agent) is truncated to 120 chars, put in a code block, and escaped; Discord
  messages set `allowed_mentions: {parse: []}`; Slack text escapes `& < >`.
- Sent from a background worker so ingest never waits on a webhook.

### 6. Demo kit (`demo/`)

- `docker-compose.yml`: `site` (Nginx serving a tiny static shop, logs to a shared volume), `threatlens`, `agent`.
- `demo/attack.py`: sends a realistic mix of normal browsing and attacks (SQLi, XSS, traversal, brute force with
  a final success, scanner) at a chosen pace against the demo site, so alerts appear live.

## Testing

- Agent: rotation, truncation, restart resume, backoff, buffer cap, redaction parity with the server.
- Auth: login/logout, session expiry, key hashing, key can't read dashboard, revoked key rejected, demo user
  limited to demo sites and read/triage actions.
- Merge logic: continuing attack updates one alert; 30-min gap starts a new one; brute force split across
  batches is detected; severity never goes down; analyst status preserved.
- Notifications: threshold, rate limit, escaping of hostile payloads (`@everyone`, `<!channel>`, links).
- SSE: event emitted on create/update.
- End-to-end: compose demo, attack script, alert visible via API within 10 s; Discord message received.
- Existing evaluation numbers unchanged (detection logic per line untouched).

## Decisions by the owner

1. **Public demo: a demo login shown on the login page.** A `demo` account (from `DEMO_USERNAME` /
   `DEMO_PASSWORD`, shown on the page when `DEMO_LOGIN_HINT=1`) can view alerts and run triage for sites marked
   demo only. It cannot create or revoke sites, upload, delete alerts or see other sites. The owner's admin account
   is separate.
2. **Discord first.** Discord gets the end-to-end test; Slack and email follow with unit tests (payload, escaping).

## Left to the builder

File layout inside `threatlens/`, SQL schema details, UI styling within the existing minimalist look, exact batch
and backoff constants, wording of notifications.
