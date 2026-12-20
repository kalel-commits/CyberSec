# Live Ingest Implementation Plan (stage 3)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An agent can send batches of log lines with its site key; a continuing attack updates one alert instead of creating many; brute force and error bursts are detected across batches; each new site learns its own baseline automatically before it starts scoring.

**Architecture:** A new `threatlens/live.py` holds the ingest pipeline (`Pipeline.process(site, lines, source)`), the merge logic and the per-site baseline learning; `api.py` adds `POST /api/v1/ingest` (site key) and routes the existing upload path through the same pipeline. Migration 4 adds merge columns to `alerts`, agent and baseline-state columns to `sites`, and a `correlation_window` table. `detect()` keeps its behaviour (evaluation numbers unchanged); one helper is extracted from it so the pipeline classifies correlation lines exactly as `detect` does.

**Tech Stack:** FastAPI, stdlib `gzip`/`zlib`, the stage 1–2 database, accounts and sites.

**Spec:** `docs/superpowers/specs/2026-12-17-live-log-agent-design.md` (section 3 "Detection that remembers", section 2 last bullets; build-order stage 3)

## Global Constraints

- `POST /api/v1/ingest` accepts only `Authorization: Bearer <site key>`; a session cookie is ignored there, and the key works nowhere else. Missing, malformed, wrong or revoked key → 401 `{"detail": "Invalid site key"}`.
- Body: JSON `{"lines": [str], "dropped": int >= 0 (default 0), "agent": str <= 64 chars (optional)}`, optionally `Content-Encoding: gzip`. Limits: compressed body ≤ 1 MiB, decompressed ≤ 8 MiB (checked while decompressing), ≤ 5,000 lines, each line truncated to `max_line_chars` (2,000). Over a limit → 413. Bad JSON or shape → 422.
- Per-site limit: 120 batches per minute (key-based, in addition to the per-IP limit) → 429.
- Merge identity: (site, rule, source IP; for campaign rules the IP is `*`). A new detection merges into the newest alert with that identity when its first event is within 30 minutes after that alert's last event (and not more than 30 minutes before its first). Otherwise a new alert starts.
- On merge: count adds, last_seen moves forward, newest evidence kept (at most 8 lines), HTTP statuses united, severity can only go up (the title follows the higher severity), details and guard findings united. Analyst status is kept; a `false_positive` alert that fires again becomes `new` with the detail "Reopened: fired again after being marked a false positive".
- Correlation window: per site, the last 15 minutes of login POSTs (401/403/200/302) and non-gateway 5xx lines; at most 5,000 rows per site (oldest dropped).
- Baseline learning for agent sites: a site starts in `learning`; lines that pass the existing `learn_baseline` filter are learned; the baseline does not score while learning; it switches to `active` when at least `BASELINE_LEARN_DAYS` (7) days have passed since the first learned line **and** it has learned at least `BASELINE_LEARN_MIN_REQUESTS` (20,000) requests. Learned state is flushed to the database at most once per 60 s per site and on the switch. A baseline learned from an uploaded file is `active` at once (current behaviour). The owner can restart learning.
- Detection logic per line is untouched: `eval/run_eval.py` stays at F1 1.0 on 66 cases.
- Uploading the exact same log twice must not double the counts.

## Review Focus

1. A gzip bomb (a small body that inflates to gigabytes) must be refused without inflating it. → `test_gzip_bomb_rejected` (Task 2).
2. Two batches for one site processed at the same moment (agent retry overlapping) must not create two alerts for one attack. → per-site lock; `test_parallel_batches_merge_into_one_alert` (Task 2).
3. An agent sending lines from a log file that was replayed from the start (`--from-start`) or an older rotated file must not merge into a current alert days later. → the 30-minute rule uses log time; `test_old_lines_do_not_merge_into_current_alert` (Task 1).
4. An attack during the learning period must not be learned as normal. → `test_attacks_during_learning_are_not_learned` (Task 3).
5. A site key for site A sending lines must never create or update alerts on site B, even when both see the same attack. → `test_key_only_writes_its_own_site` (Task 2).

---

## File Structure

- Create `backend/threatlens/live.py`: `Pipeline` (process batches: detect, correlate, merge, learn), `merge_alert`.
- Modify `backend/threatlens/detect/owasp_rules.py`: extract `correlation_kind(ev) -> Literal["login_fail","login_ok","error"] | None` and use it inside `detect`; export `CAMPAIGN_RULES` and `CORRELATION_RULES = {"WEB-BRUTEFORCE", "WEB-ERROR-BURST"}`.
- Modify `backend/threatlens/db/migrations.py`: migration 4.
- Modify `backend/threatlens/store.py`: merge-aware `AlertStore` methods.
- Modify `backend/threatlens/auth/sites.py`: agent stats and baseline state on `Site`/`Sites`.
- Modify `backend/threatlens/models.py`: `Alert.sources: list[str]` (detection ids merged in; at most 50 kept).
- Modify `backend/threatlens/api.py`, `config.py`.
- Create `backend/tests/test_live.py`.
- Frontend: show baseline state on the Sites page, a "Relearn" action.
- README: the ingest API (for the agent and for other shippers).

---

### Task 1: Migration 4, merge logic and the upload path

**Interfaces:**
- Migration `(4, "live_ingest", [...])`:
  - `ALTER TABLE alerts ADD COLUMN rule_id TEXT`, `ADD COLUMN merge_ip TEXT`, `ADD COLUMN first_seen_epoch BIGINT`, `ADD COLUMN last_seen_epoch BIGINT`; `CREATE INDEX alerts_merge ON alerts (site_id, rule_id, merge_ip, last_seen_epoch)`.
  - `ALTER TABLE sites ADD COLUMN agent_version TEXT`, `ADD COLUMN dropped_lines BIGINT NOT NULL DEFAULT 0`, `ADD COLUMN baseline_state TEXT NOT NULL DEFAULT 'learning'`, `ADD COLUMN learning_started_at BIGINT`.
  - `UPDATE sites SET baseline_state = 'active' WHERE id IN (SELECT site_id FROM baselines)`.
  - `CREATE TABLE correlation_window (id TEXT PRIMARY KEY, site_id TEXT NOT NULL, received_at BIGINT NOT NULL, raw TEXT NOT NULL)` (id: uuid hex, portable across both databases); `CREATE INDEX correlation_site ON correlation_window (site_id, received_at)`.
- `Alert.sources: list[str] = []`.
- `merge_alert(old: Alert, new: Alert, max_evidence: int = 8) -> Alert` (pure; rules in Global Constraints; `sources` keeps the last 50).
- `AlertStore.upsert_merged(alerts: list[Alert], site_id: str, now: float) -> tuple[int, int]` → (created, updated). For each alert: identity `(site_id, rule_id, "*" if rule in CAMPAIGN_RULES else src_ip)`; epochs from `first_seen`/`last_seen` (ISO) or `now`; find the newest row with that identity; if `new.id` (the detection id) is already in its `sources` → skip (identical re-upload); if within the 30-minute rule → `merge_alert` and update the row (data, epochs); else insert a new row with id `scoped_alert_id(site_id, f"{new.id}")` and `sources=[new.id]`. All in one transaction.
- `/api/ingest` and `/api/ingest/sample` use `upsert_merged` (response keys `new_alerts` = created, plus `updated_alerts`).
- [ ] Tests (`tests/test_live.py`, SQLite and Postgres): `test_merge_rules` (pure: count adds, evidence newest ≤ 8, severity up only, title follows severity, statuses united, false_positive reopened with the detail, confirmed kept); `test_same_attack_two_batches_one_alert`; `test_gap_over_30_minutes_starts_new_alert`; `test_old_lines_do_not_merge_into_current_alert`; `test_identical_upload_twice_does_not_double` (upload the sample twice via the API: same alert count and same counts); `test_campaign_merges_across_ips`.
- [ ] Run red → implement → green (SQLite + Postgres) → whole suite → commit "Alerts merge across batches: one alert per ongoing attack".

### Task 2: The ingest endpoint and the correlation window

**Interfaces:**
- `class Pipeline(db, store, sites, baselines)`: `process(site: Site, lines: list[str], source: Literal["agent","upload"], now: float | None = None) -> dict` returning `{"accepted", "parsed", "alerts_created", "alerts_updated", "baseline"}`. Holds a `threading.Lock` per site id for the whole call. For `agent`: store this batch's correlation lines in `correlation_window`, prune rows older than 900 s and beyond 5,000 per site; signature and baseline alerts come from `detect(batch)`, correlation alerts from `detect(window + batch)` keeping only `CORRELATION_RULES`, with `count` replaced by the number of this batch's events of that IP and kind when an open alert exists (so window lines aren't counted twice). For `upload`: `detect(lines)` only, no window.
- `Sites.record_contact(site_id, lines: int, dropped: int, agent: str | None)`: `last_seen_at` = now (UTC ISO), adds counters, sets `agent_version` when given.
- `POST /api/v1/ingest` as in Global Constraints; response = `Pipeline.process` result. The CSRF middleware already skips `/api/v1/`.
- Settings: `ingest_max_body` (1 MiB), `ingest_max_inflated` (8 MiB), `ingest_max_lines` (5,000), `ingest_batches_per_min` (120).
- [ ] Tests: `test_ingest_requires_a_valid_key` (none / wrong / revoked → 401 with identical body; a session cookie alone → 401); `test_key_only_writes_its_own_site`; `test_ingest_gzip_and_limits` (gzip accepted; > 5,000 lines → 413; compressed body > 1 MiB → 413); `test_gzip_bomb_rejected` (≈10 KB gzip inflating to 100 MB → 413, quickly); `test_bad_json_422`; `test_brute_force_split_across_batches` (3 failed logins, then 3 more in a second batch → one brute-force alert); `test_window_pruned_after_15_minutes`; `test_parallel_batches_merge_into_one_alert` (two threads, same SQLi IP → one alert, count 2); `test_ingest_updates_site_stats` (last_seen_at set, lines_received, dropped_lines, agent_version); `test_ingest_rate_limited_per_site`.
- [ ] Red → implement → green → suite → commit "Agent ingest API: site keys, gzip, limits, correlation across batches".

### Task 3: Automatic baseline learning per site

**Interfaces:**
- `Site` gains `agent_version`, `dropped_lines`, `baseline_state`, `learning_started_at`.
- `Sites.set_baseline_state(site_id, state, learning_started_at: int | None)`.
- In `Pipeline.process` for `agent` sites in `learning`: `learn_baseline(batch_events, cached)`; set `learning_started_at` on the first learned line; flush the baseline (BaselineStore.save) when 60 s passed since the site's last flush; switch to `active` (flush first) when the Global Constraints rule holds. Detection uses the baseline only when the site is `active`.
- Uploaded-file learning (`POST /api/baseline`) and the demo seed set `active`.
- `POST /api/sites/{id}/relearn` (writable): deletes the baseline, state `learning`, `learning_started_at` NULL.
- `GET /api/baseline` adds `"state"`. Settings `baseline_learn_days` (7), `baseline_learn_min_requests` (20,000).
- Sites page: a "Baseline" column (`learning · 3,120 requests` / `active` / `none`) and a Relearn button for writable sites.
- [ ] Tests: `test_new_site_learns_then_scores` (thresholds lowered via settings: no ML-BASELINE alert while learning; after the switch an anomalous request raises one); `test_attacks_during_learning_are_not_learned`; `test_learning_needs_both_time_and_volume`; `test_relearn_resets`; `test_uploaded_baseline_is_active_at_once`.
- [ ] Red → implement → green → suite (SQLite + Postgres) → UI build → commit "Each site learns its own baseline automatically, then scores".

### Task 4: Docs and verification

- [ ] README: "Sending logs" section: the ingest API (endpoint, header, body, limits, response, curl example with a placeholder key `tl_...`), merge behaviour, learning period. Test count.
- [ ] `eval/run_eval.py` → Detection F1 1.0 on 66 cases. Whole suite on SQLite and Postgres. Commit "Docs: the ingest API".
