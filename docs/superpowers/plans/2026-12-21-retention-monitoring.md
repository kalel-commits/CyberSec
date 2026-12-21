# Retention and Monitoring Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Old data is deleted on a schedule so the free database never fills, the admin can see the health of every site and of ThreatLens itself, and an owner is told when their agent goes silent.

**Architecture:** A `Maintenance` object (`threatlens/maintenance.py`) owns the cleanup (retention rules, storage guard) and the silent-agent check, and runs them from one background thread: the silent check every 60 s, the cleanup at start-up and hourly. Alerts gain two indexed columns, `updated_at` (wall-clock epoch, set on every write) and `status`, so retention never parses JSON. A silent agent becomes a normal alert (`AGENT-SILENT`, high) that flows through the existing bus and notifier; it is marked `resolved` when the agent sends again. `GET /api/status` (admin) gathers the numbers; an admin-only Status page shows them.

**Tech Stack:** FastAPI, SQLite/Postgres via `threatlens.db`, React + TypeScript.

**Spec:** docs/superpowers/specs/2026-12-17-live-log-agent-design.md (§7 Retention, §8 Monitoring)

## Global Constraints

- Defaults: correlation window rows deleted after 15 min; dismissed (`false_positive`) alerts after 30 days; other alerts after 90 days; expired sessions purged. Env: `RETAIN_ALERTS_DAYS=90`, `RETAIN_DISMISSED_DAYS=30`.
- Cleanup at start-up, then hourly while awake.
- Storage guard: database size on the status page; above 80% of `DB_QUOTA_MB` (default 512, Neon's free size) the admin sees a warning and dismissed alerts are kept 7 days instead of 30.
- `GET /api/health` public, no customer data. `GET /api/status` admin only.
- Silent agent: a site that sent anything in the last 24 h and then nothing for 10 minutes raises one "agent silent" alert to its owner (notify tier); cleared when the agent returns. Demo sites and sites without a key are never "silent".
- Structured JSON logs to stdout when `LOG_JSON=1` (no secrets, no raw log lines).
- Never print secrets; nothing pushed without the user's approval.

## Review Focus

1. An uploaded log from years ago must not be deleted on the next cleanup: retention counts from when ThreatLens stored or last changed the alert, not from log time. → `test_retention_uses_stored_time_not_log_time`.
2. Rows written before this migration (no `updated_at`, no `status`) must neither be deleted at once nor kept forever. → `test_backfill_of_old_rows`.
3. The silent alert must fire once per silence, not once per check, and a second silence later must fire again. → `test_silent_agent_fires_once_and_clears`.
4. A site whose key was revoked, a demo site, or a site that never sent anything is never "silent". → same test, extra cases.
5. Deleting alerts must take their notification rows with them, so a re-created alert with the same id notifies again. → `test_cleanup_removes_orphan_notifications`.

---

### Task 1: Retention, storage guard and silent agent (`threatlens/maintenance.py`)

**Files:**
- Create: `backend/threatlens/maintenance.py`, `backend/tests/test_maintenance.py`
- Modify: `db/migrations.py` (migration 6: `alerts.updated_at BIGINT`, `alerts.status TEXT`, index `alerts_retention (status, updated_at)`), `store.py` (set both columns on every insert/update/save; `clear` deletes the site's notifications; `raise_alert(alert)` inserts one alert if new and publishes `alert.created` live; `resolve(alert)`), `models.py` (`status` gains `"resolved"`; `SILENT_RULE = "AGENT-SILENT"`), `config.py` (`retain_alerts_days`, `retain_dismissed_days`, `db_quota_mb`), `db/engine.py` (`size_bytes()`), `notify/messages.py` (facts line for a silent alert: last contact instead of an IP), `api.py` (lifespan starts/stops Maintenance; ingest clears a silent alert).

**Interfaces:**
- Produces: `Maintenance(db, store, sites, settings, clock=time.time)` with `cleanup() -> dict` (`{"ran_at", "deleted": {"alerts", "dismissed", "notifications", "correlation", "sessions"}, "db_bytes", "quota_bytes", "storage_warning"}`), `check_silent() -> int` (alerts raised), `agent_back(site_id)`, `last_cleanup: dict | None`, `start()`, `stop()`; `Database.size_bytes() -> int | None`.

- [ ] Step 1: failing tests: `test_retention_rules` (91-day alert gone, 89-day kept; dismissed 31 days gone, 29 kept; correlation rows older than 15 min gone for every site; expired sessions gone), `test_retention_uses_stored_time_not_log_time`, `test_backfill_of_old_rows`, `test_storage_guard_shortens_dismissed` (quota tiny → dismissed 8 days old deleted, warning true), `test_cleanup_removes_orphan_notifications`, `test_silent_agent_fires_once_and_clears` (incl. revoked, demo, never-seen, older than 24 h), `test_silent_alert_notifies` (notifier offered once, live).
- [ ] Step 2: run, expect failures (module missing).
- [ ] Step 3: implement; run the whole suite (SQLite and Postgres).
- [ ] Step 4: commit "Retention, storage guard and silent-agent alert".

### Task 2: Status API, JSON logs

**Files:** `api.py` (`GET /api/status`, admin; ingest feeds a per-site lines/minute counter), `threatlens/logs.py` (`JsonFormatter`, `configure(json: bool)`), `config.py` (`log_json`), tests in `test_maintenance.py`.

- [ ] Failing tests: `test_status_admin_only` (owner 403, demo 403, anonymous 401), `test_status_contents` (per site last contact, lines/min, dropped, agent version, baseline state, silent flag; notifier queue length and failures in 24 h; database size; last cleanup), `test_health_has_no_customer_data`, `test_json_logs` (one JSON object per line with level, logger, message; exception text included).
- [ ] Implement; suite green; commit "Status API and JSON logs".

### Task 3: Status page and docs

**Files:** `frontend/src/StatusView.tsx`, `App.tsx` (admin-only "Status" view), `api.ts`, `styles.css` (`chip.resolved`, warning), README (retention, monitoring, uptime pinger note), `.env.example`, `render.yaml` (`LOG_JSON=1`).

- [ ] Build, browser check against a local server (a silent site shows, storage numbers show), commit "Status page and docs: retention and monitoring".
