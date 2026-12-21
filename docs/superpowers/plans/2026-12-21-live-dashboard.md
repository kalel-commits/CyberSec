# Live Dashboard Implementation Plan (stage 5)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** New and updated alerts appear on the dashboard without reloading, and alerts from the noisy rules (learned baseline, error burst) wait in a "Needs review" queue instead of mixing with signature alerts.

**Architecture:** An in-memory `EventBus` (`threatlens/events.py`) that request threads publish to and each SSE connection subscribes to with a bounded `asyncio.Queue`, filtered by the site ids the user may see. `AlertStore` gets an `on_change(kind, alert)` hook called after commit (merge creates/updates, triage, decisions); `api.py` wires it to the bus and adds `GET /api/stream`. The alert JSON gains a computed `needs_review`. The UI subscribes with `EventSource`, updates in place, highlights new rows and falls back to polling every 15 s while the stream is down.

**Tech Stack:** FastAPI `StreamingResponse`, asyncio, React `EventSource`.

**Spec:** `docs/superpowers/specs/2026-12-17-live-log-agent-design.md` (section 4 "Live dashboard", section 5 tiers)

## Global Constraints

- `GET /api/stream?site_id=` needs a session (401 otherwise); a `site_id` the user can't see → 404, like every route. Events: `alert.created`, `alert.updated` (data: the alert JSON), `site.seen` (data: `{site_id, last_seen_at, lines_received, dropped_lines, agent_version}`). A comment line `: ping` every 15 s.
- Isolation: a subscriber receives only events of sites visible to it when it subscribed (admin: every site, also ones created later). The UI re-subscribes when its site list changes.
- The stream ends when the session is no longer valid (checked at each ping), when the client disconnects, or when its queue overflows (500 events: a client that can't keep up reconnects and reloads).
- At most 5 open streams per user and 200 in total → 429.
- Single instance: events are in memory (documented; several instances would need Postgres LISTEN/NOTIFY).
- Needs review: `needs_review = rule_id in {"ML-BASELINE", "WEB-ERROR-BURST"} and status in {"new", "triaged"}`. The Alerts tab shows the rest; the "Needs review" tab shows these with a count badge. Confirm moves an alert to Alerts; dismiss (false positive) moves it to Alerts as a dismissed alert.

## Review Focus

1. Owner A's open stream must never carry an event of owner B's site, including a site B creates after A subscribed. → `test_stream_isolation`.
2. A signed-out or disabled user's open stream must stop. → `test_stream_ends_when_session_ends`.
3. A slow client must not make the server buffer without limit. → `test_slow_subscriber_is_dropped`.
4. Publishing from the threadpool (ingest runs there) must reach subscribers on the event loop. → `test_publish_from_thread`.
5. The UI must not lose the user's selection or scroll when an update arrives. → manual check in the browser.

---

### Task 1: Event bus, store hook, stream endpoint, needs_review

**Files:** Create `backend/threatlens/events.py`, `backend/tests/test_live_dashboard.py`. Modify `store.py`, `models.py`, `api.py`, `config.py`.

**Interfaces:**
- `class EventBus`: `subscribe(site_ids: set[str] | None, user_id: str) -> Subscription` (None = every site; raises `TooManyStreams`), `publish(site_id: str, event: str, data: dict) -> None` (thread-safe), `close()`. `Subscription`: `async get(timeout: float) -> tuple[str, dict] | None`, `.closed: bool`, `unsubscribe()`.
- `AlertStore.on_change: Callable[[str, Alert], None] | None`, called with `"alert.created"` / `"alert.updated"` after the transaction commits.
- `Alert.needs_review` (pydantic computed field); `REVIEW_RULES` in `models.py`.
- `async def event_stream(sub, check_session: Callable[[], bool], is_disconnected, ping_s=15)` yields SSE text.
- [ ] Tests: `test_publish_reaches_matching_subscribers`; `test_publish_from_thread`; `test_slow_subscriber_is_dropped`; `test_stream_limits`; `test_store_hook_fires_after_commit` (created, updated, not for a no-op re-upload, triage/decision save → updated); `test_needs_review_flag`; `test_stream_requires_session_and_visible_site`; `test_stream_isolation` (generator level, including a site created after subscribing); `test_stream_ends_when_session_ends`; `test_ingest_publishes_site_seen`.
- [ ] Red → green → suite (SQLite + Postgres) → commit "Live events: an SSE stream of alert and site changes, per-user isolation".

### Task 2: The live UI and the Needs review tab

**Files:** `frontend/src/api.ts` (`Alert.needs_review`, `streamUrl(siteId)`), `frontend/src/App.tsx`, `frontend/src/styles.css`.
- Tabs: Alerts, Needs review (count badge), Sites, Users (admin), Evaluation. Both alert tabs share the list/detail layout over a filtered list.
- `EventSource` per (site filter, site list): created/updated merge into the list (re-sorted by severity, selection kept), a new row is highlighted for 4 s; `site.seen` updates the Sites list. On error: poll every 15 s until the stream opens again. A small "live" / "reconnecting" indicator in the header.
- [ ] `npm run build`; browser check against a running server with an agent sending: a new alert appears without reload, review-rule alerts land in Needs review, confirming one moves it.
- [ ] Commit "Live dashboard and the Needs review queue".

### Task 3: Docs

- [ ] README: live dashboard and Needs review in "How it works"/"Run it"; single-instance note; test count. Commit "Docs: live dashboard".
