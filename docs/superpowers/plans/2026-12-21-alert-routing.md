# Alert Routing Implementation Plan (stage 6)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A site owner hears about a real attack within seconds on Discord, Slack or email, without being paged by the noisy rules, without a webhook secret ever leaking, and without attacker text being able to ping anyone or inject anything.

**Architecture:** `threatlens/notify/` with `channels.py` (validation, encryption, masking, storage of each owner's channels), `messages.py` (Discord / Slack / email payloads from an alert, all attacker text neutralised) and `notifier.py` (`Notifier`: the policy, per-site rate limit with summary, a background thread with a bounded queue, delivery with 3 retries, a `notifications` table recording every outcome). The store's change hook gains a `live` flag (true only for agent batches); the API wires live changes to `Notifier.offer`. Routes to manage channels and send a test live under `/api/notify`; the Sites page gets a Notifications panel; the alert detail shows its notification status.

**Tech Stack:** stdlib `urllib`, `smtplib`, `email`; `cryptography` (Fernet) for secrets at rest.

**Spec:** `docs/superpowers/specs/2026-12-17-live-log-agent-design.md` (section 5 "Alert routing", anti-goals)

## Global Constraints

- **Notify tier:** rule not in `REVIEW_RULES`, severity ≥ `NOTIFY_MIN_SEVERITY` (default `high`), site not a demo site, change came from the agent (`live`). Sent when an alert is created and when its severity rises above the highest severity already notified for it; never on other updates.
- **Channels per owner** (`discord`, `slack`, `email`), one of each kind, set by the owner (or admin, for themself). Discord: `https://discord.com/api/webhooks/<id>/<token>` (also `discordapp.com`, `ptb.`/`canary.` subdomains); Slack: `https://hooks.slack.com/services/...`; anything else (other hosts, http, userinfo, ports) → 400. Email: a single address; only when `SMTP_HOST` and `SMTP_FROM` are set.
- **Admin defaults:** `NOTIFY_DISCORD_WEBHOOK`, `NOTIFY_SLACK_WEBHOOK`, `NOTIFY_EMAIL_TO` (with `SMTP_HOST/PORT/USER/PASSWORD/FROM`) apply to sites owned by an admin, for each kind the admin hasn't set.
- **Secrets:** channel targets are stored encrypted (Fernet, key derived from `SECRET_KEY`); without `SECRET_KEY` saving a channel → 400. API and UI show only a mask (`discord …/a1b2`, `s***@example.com`). No webhook URL, token or SMTP password in any log line, error message or API response.
- **Rate limit:** at most 10 messages per site per 10 minutes; after that, alerts are recorded `suppressed` and one summary ("N more alerts …") is sent when the 10 minutes end.
- **Message:** site name, severity, title, OWASP category, source IP, count, first evidence line, link `PUBLIC_URL/?alert=<id>` (omitted when unset). Attacker-controlled text (evidence) cut to 120 characters, inside a code block, backticks replaced; Discord `allowed_mentions: {"parse": []}`; Slack text escapes `& < >`; email header values have CR/LF removed.
- **Delivery:** a background thread; queue of 1,000 (beyond: recorded `dropped`); 3 attempts, waits 1 s, 2 s (Discord/Slack `429` → its retry-after, max 30 s); timeout 10 s. Every outcome is a row in `notifications`; the alert API shows `notify: "sent" | "failed" | "suppressed" | null`.
- **Uploads never notify** (historical logs).

## Review Focus

1. A log line containing `@everyone`, `<!channel>`, triple backticks or a fake link must not ping anyone or break out of the code block. → `test_attacker_text_is_neutralised`.
2. A webhook URL that points anywhere but Discord/Slack (SSRF to internal services) must be refused, including `https://discord.com@evil.example/`, `https://discord.com.evil.example/`, IP literals and ports. → `test_webhook_validation`.
3. A failing or slow webhook must never slow ingest. → `test_offer_never_blocks` (full queue, slow delivery).
4. The webhook URL must not appear in logs or API responses, even when delivery fails with an error that includes the URL. → `test_secrets_never_logged`.
5. A burst of 50 alerts must not send 50 messages. → `test_rate_limit_and_summary`.

---

### Task 1: Channels, messages, notifier (backend)

**Files:** Create `backend/threatlens/notify/__init__.py`, `channels.py`, `messages.py`, `notifier.py`, `backend/tests/test_notify.py`. Modify `db/migrations.py` (migration 5), `store.py` (hook `live` flag), `live.py` (passes `live=True` for agent batches), `config.py`, `api.py`, `requirements.txt` (`cryptography>=42`).

**Interfaces:**
- Migration 5: `notify_channels (owner_id TEXT REFERENCES users(id) ON DELETE CASCADE, kind TEXT, secret TEXT NOT NULL, created_at TEXT, PRIMARY KEY (owner_id, kind))`; `notifications (id TEXT PRIMARY KEY, alert_id TEXT, site_id TEXT NOT NULL, kind TEXT, severity TEXT, status TEXT NOT NULL, created_at TEXT NOT NULL)` + index on `alert_id`.
- `channels.py`: `validate(kind, target) -> str` (normalised; `ValueError` with a safe message), `mask(kind, target) -> str`, `class Channels(db, secret_key)`: `set(owner_id, kind, target)`, `delete(owner_id, kind)`, `list(owner_id) -> list[dict]` (kind, masked, created_at), `targets(owner_id) -> dict[kind, target]` (decrypted; unreadable ones skipped).
- `messages.py`: `discord(alert, site_name, link) -> dict`, `slack(alert, site_name, link) -> dict`, `email(alert, site_name, link) -> tuple[str, str]` (subject, body), `summary(...)` variants.
- `notifier.py`: `class Notifier(db, sites, channels, accounts, settings, deliver=None, sleep=time.sleep, clock=time.time)`: `should_notify(alert) -> bool`, `offer(alert)` (non-blocking), `run_once()` (drain queue + due summaries), `start()` / `stop()`, `status(alert_id) -> str | None`. `deliver(kind, target, payload)` raises `DeliveryError(retry_after=None)` on failure.
- `AlertStore.on_change(kind, alert, live)`; `Pipeline.process` passes `live = source == "agent"`.
- [ ] Tests (fail first): `test_webhook_validation`, `test_channels_are_encrypted_and_masked` (DB row has no URL; wrong key → skipped), `test_attacker_text_is_neutralised`, `test_slack_and_email_escaping`, `test_policy` (tiers, min severity, demo site, uploads, escalation once), `test_rate_limit_and_summary`, `test_retries_then_failed_status`, `test_offer_never_blocks`, `test_secrets_never_logged`, `test_admin_env_defaults`.
- [ ] Red → green → suite (SQLite + Postgres) → commit "Alert routing: encrypted channels, safe messages, rate-limited background delivery".

### Task 2: API and UI

- Routes (session; owner or admin; demo 403): `GET /api/notify` → `{channels: [...], email_available, secret_key_set, env_defaults: [kinds]}` (admin only sees env defaults); `PUT /api/notify/{kind}` `{target}`; `DELETE /api/notify/{kind}`; `POST /api/notify/{kind}/test` (synchronous, 1 attempt, returns `{ok, error}` with a safe error).
- `GET /api/alerts/{id}` adds `notify`.
- Sites page: a Notifications panel (three rows: kind, masked value or input, Save / Test / Remove). Alert detail: "Notification: sent / failed / suppressed". `?alert=<id>` in the URL selects that alert.
- [ ] Tests: `test_notify_routes` (masked only, demo 403, isolation: per user), `test_test_endpoint_safe_error`, `test_alert_shows_notify_status`. Build; browser check. Commit "Notification settings on the Sites page".

### Task 3: Docs and deploy config

- README "Alerts that reach you"; `.env.example` and `render.yaml` (`SECRET_KEY` generateValue, `PUBLIC_URL`, `NOTIFY_*`, `SMTP_*` sync:false). Commit "Docs: alert routing".
