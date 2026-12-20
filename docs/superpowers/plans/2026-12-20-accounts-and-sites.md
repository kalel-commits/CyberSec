# Accounts, Customers and Site Keys Implementation Plan (stage 2)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The dashboard requires a login; each customer (`owner`) has their own sites and sees only their alerts and baselines; each site has a secret key (verified here, used by the agent in stage 3); a public demo login sees only demo sites.

**Architecture:** Migration 3 adds `users`, `sessions`, `sites` and an `alerts.site_id` column. A new `threatlens/auth/` package holds password hashing (stdlib scrypt), accounts and sessions, sites and keys, and one isolation helper every query goes through. `api.py` gains FastAPI dependencies (`current_user`, `require_role`) and scopes every existing route to a site the user may see. The React app gets a login screen, a site selector, and minimal Sites and Users pages.

**Tech Stack:** FastAPI dependencies, `hashlib.scrypt`, `secrets`, `hmac.compare_digest`, the stage 1 `Database`; React 19 + TypeScript.

**Spec:** `docs/superpowers/specs/2026-12-17-live-log-agent-design.md` (section 2 "Accounts, customers and site keys", Decisions 1 and 3, Calls 2; build-order stage 2)

## Global Constraints

- Roles are only `admin` (runs the deployment, sees everything, manages users), `owner` (a customer) and `demo`.
- Passwords: `hashlib.scrypt` (n=2**14, r=8, p=1, 16-byte salt, 32-byte key); `admin`/`owner` passwords at least 12 characters; the demo password is public by design and only must be non-empty.
- Session cookie `tl_session`: random 32-byte token, stored only as SHA-256, HttpOnly, SameSite=Strict, Secure when the request came over HTTPS; expires after `SESSION_HOURS` (default 12). Logout deletes it.
- Login attempts rate-limited per client IP and per username: at most 10 failures per 15 minutes each, then 429.
- Site key `tl_` + 32 random bytes (urlsafe base64), shown once at creation or rotation, stored only as SHA-256; a revoked site has no key.
- All dashboard `/api/*` routes require a session except `/api/health`, `/api/auth/login` and `/api/auth/config`. A site key never authenticates a dashboard route.
- Customer isolation: every alert and baseline query is limited to sites the user may see; an alert or site of another customer returns **404, not 403**.
- Demo user: view alerts and run triage/decisions on demo sites only; cannot create/rotate/revoke sites, upload, learn baselines, clear or delete.
- Unsafe methods (POST/PUT/PATCH/DELETE) on `/api/*` require the header `X-Requested-With: threatlens` (CSRF defence in depth on top of SameSite=Strict).
- No public sign-up: the admin creates owners. First admin from `ADMIN_USERNAME`/`ADMIN_PASSWORD` on start-up, or `python -m threatlens.admin create-user`.
- Never log or return passwords, session tokens or site keys (except the key once, to its owner, at creation/rotation).
- Existing alerts and the `default` baseline from stage 1 move to a site `default` ("Manual upload") owned by the first admin.

## Review Focus

1. Behind Render's proxy every request has the proxy's IP, so per-IP limits would lump all users together, and a client can forge `X-Forwarded-For`. → with `TRUST_PROXY=1` use the **last** `X-Forwarded-For` entry (the one the proxy appended); test `test_client_ip_uses_last_forwarded_hop` (Task 3).
2. Username enumeration by timing or message: an unknown user and a wrong password must return the same 401 body and both run scrypt. → test `test_login_unknown_user_same_response` (Task 3).
3. Restarting with a changed `ADMIN_PASSWORD` env: the bootstrap must not silently reset a password someone changed later, and must not create duplicates. → test `test_bootstrap_is_idempotent` (Task 3).
4. A disabled user with a live session must lose access on the next request. → test `test_disabled_user_session_rejected` (Task 1).
5. An old database from stage 1 (alerts with no site) must keep its alerts, visible to the admin. → test `test_stage1_alerts_land_in_default_site` (Task 2).

---

## File Structure

- Create `backend/threatlens/auth/__init__.py`: re-exports.
- Create `backend/threatlens/auth/passwords.py`: `hash_password`, `verify_password`, `DUMMY_HASH`.
- Create `backend/threatlens/auth/accounts.py`: `User`, `Accounts` (users + sessions).
- Create `backend/threatlens/auth/sites.py`: `Site`, `Sites` (sites + keys), `Access` (isolation helper).
- Create `backend/threatlens/admin.py`: CLI `python -m threatlens.admin create-user|list-users`.
- Modify `backend/threatlens/db/migrations.py`: migration 3.
- Modify `backend/threatlens/store.py`: alerts scoped by site.
- Modify `backend/threatlens/api.py`: auth routes, dependencies, CSRF header, client IP, sites/users routes, scoped existing routes, bootstrap.
- Modify `backend/threatlens/config.py`: `admin_username`, `admin_password`, `demo_username`, `demo_password`, `demo_login_hint`, `session_hours`, `trust_proxy`.
- Create `backend/tests/test_auth.py`; modify `backend/tests/test_baseline.py`, `test_rag_pipeline.py`, `test_db.py` where they call the API.
- Frontend: modify `frontend/src/api.ts`, `App.tsx`, `styles.css`; create `frontend/src/Login.tsx`, `frontend/src/SitesView.tsx`, `frontend/src/UsersView.tsx`.
- Modify `README.md`, `.env.example`, `render.yaml`.

---

### Task 1: Passwords, users and sessions

**Files:** Create `auth/__init__.py`, `auth/passwords.py`, `auth/accounts.py`; modify `db/migrations.py`; test `tests/test_auth.py`.

**Interfaces:**
- Consumes: `Database`, `migrate`, `Tx` (stage 1).
- Produces:
  - Migration `(3, "accounts_and_sites", [...])` creating:
    - `users (id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, role TEXT NOT NULL, password_hash TEXT NOT NULL, disabled INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL)`
    - `sessions (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at BIGINT NOT NULL, created_at TEXT NOT NULL)`
    - `sites (id TEXT PRIMARY KEY, owner_id TEXT REFERENCES users(id), name TEXT NOT NULL, is_demo INTEGER NOT NULL DEFAULT 0, key_hash TEXT UNIQUE, key_prefix TEXT, created_at TEXT NOT NULL, last_seen_at TEXT, lines_received BIGINT NOT NULL DEFAULT 0)` (`owner_id` nullable only for the `default` site until an admin exists)
    - `ALTER TABLE alerts ADD COLUMN site_id TEXT NOT NULL DEFAULT 'default'`
    - `INSERT INTO sites (id, owner_id, name, is_demo, created_at) VALUES ('default', NULL, 'Manual upload', 0, CURRENT_TIMESTAMP)` (a fixed SQL literal, so no placeholders are needed)
  - `hash_password(password: str) -> str` (format `scrypt$16384$8$1$<salt b64>$<key b64>`), `verify_password(password: str, stored: str) -> bool` (constant-time compare; False for malformed), `DUMMY_HASH: str`.
  - `@dataclass(frozen=True) class User: id: str; username: str; role: Literal["admin","owner","demo"]; disabled: bool`.
  - `class Accounts(db)`: `create_user(username, password, role) -> User` (raises `ValueError` on short password per role, bad role, bad username — `^[A-Za-z0-9_.-]{3,40}$` — or duplicate); `get(user_id) -> User | None`; `by_username(name) -> User | None`; `list() -> list[User]`; `authenticate(username, password) -> User | None` (always runs scrypt; disabled → None); `set_password(user_id, password)`; `set_disabled(user_id, disabled: bool)` (also deletes that user's sessions when disabling); `create_session(user_id, hours: int) -> str` (returns the raw token); `user_for_session(token: str) -> User | None` (None if expired, unknown or user disabled); `delete_session(token)`; `purge_expired_sessions() -> int`.

- [ ] **Step 1: Write failing tests** in `tests/test_auth.py` (fixture `accounts` on a migrated SQLite `Database` in `tmp_path`):
  - `test_password_hash_roundtrip`: `verify_password("correct horse battery", hash_password("correct horse battery"))` True; wrong password False; `verify_password("x", "garbage")` False; two hashes of the same password differ.
  - `test_create_user_rules`: owner with 11-char password → `ValueError`; demo with `"demo"` ok; username `"a b"` → `ValueError`; duplicate username → `ValueError`; role `"root"` → `ValueError`.
  - `test_authenticate`: right password → `User`; wrong → None; unknown user → None.
  - `test_session_lifecycle`: `create_session` returns a token not stored in clear (`SELECT token_hash FROM sessions` ≠ token); `user_for_session(token).username` matches; after `delete_session` → None; a session created with `hours=0` → None (expired).
  - `test_disabled_user_session_rejected`: session valid, `set_disabled(id, True)` → `user_for_session` None and `authenticate` None.
- [ ] **Step 2:** Run `pytest tests/test_auth.py -q`. Expected: import error for `threatlens.auth`.
- [ ] **Step 3:** Implement migration 3, `passwords.py`, `accounts.py`. Timestamps: `created_at` UTC ISO; `expires_at` epoch seconds.
- [ ] **Step 4:** Run `pytest tests/test_auth.py tests/test_db.py -q` (and with `TEST_DATABASE_URL`). Expected: all pass. `test_db.py`'s `TABLES` list gains `sessions`, `sites`, `users` (dropped before `alerts`/`baselines` order is irrelevant with CASCADE).
- [ ] **Step 5:** Commit "Accounts: scrypt passwords, users, sessions".

---

### Task 2: Sites, keys and the isolation helper

**Files:** Create `auth/sites.py`; modify `store.py`; test `tests/test_auth.py`, `tests/test_db.py`.

**Interfaces:**
- Consumes: `User`, `Accounts` (Task 1).
- Produces:
  - `@dataclass(frozen=True) class Site: id: str; owner_id: str | None; name: str; is_demo: bool; key_prefix: str | None; created_at: str; last_seen_at: str | None; lines_received: int`.
  - `class Sites(db)`: `create(owner_id, name, is_demo=False) -> tuple[Site, str]` (site + raw key; name 1–60 chars after strip); `get(site_id) -> Site | None`; `for_owner(owner_id) -> list[Site]`; `all() -> list[Site]`; `demo() -> list[Site]`; `rotate_key(site_id) -> str`; `revoke_key(site_id)`; `site_for_key(raw_key) -> Site | None` (hash lookup; None for revoked or malformed — must start with `tl_`); `manual_site(owner_id) -> Site` (get-or-create the owner's "Manual upload" site); `assign_default(owner_id)` (sets `owner_id` of site `default` if it is NULL).
  - `key_prefix` = first 7 characters of the key (`tl_` + 4), shown in the UI to tell keys apart.
  - `class Access(user: User, sites: Sites)`: `visible() -> list[Site]` (admin: all; owner: own; demo: demo sites); `can_see(site_id) -> bool`; `site(site_id) -> Site` (raises `HTTPException(404, "Site not found")` if not visible); `writable(site_id) -> Site` (404 if not visible; 403 "Not allowed for this account" if the user is demo, or if the site is a demo site and the user isn't admin).
  - `AlertStore` changes: `upsert_many(alerts, site_id: str) -> int` (stores `site_id`; rewrites each alert id to `scoped_alert_id(site_id, alert.id)` so two sites never share an id); `get(alert_id, site_ids: list[str]) -> Alert | None`; `list(site_ids: list[str]) -> list[Alert]`; `clear(site_id: str)`; `save(alert)` unchanged (updates `data` only); `site_of(alert_id) -> str | None`.
  - `scoped_alert_id(site_id: str, alert_id: str) -> str` = first 16 hex chars of `sha1(f"{site_id}|{alert_id}")`; the `default` site keeps the stage 1 ids unchanged (so old alerts keep their URLs): `scoped_alert_id("default", x) == x`.
- [ ] **Step 1: Write failing tests:** `test_site_key_shown_once_and_hashed` (raw key starts `tl_`, not in `SELECT key_hash FROM sites`, `site_for_key(key).id` matches, `site_for_key("tl_wrong")` None); `test_rotate_and_revoke` (old key stops working after rotate; new works; after revoke none works); `test_access_isolation` (owners A and B each with a site; `Access(A).can_see(B's site)` False; `Access(A).site(B's)` raises 404; admin sees both; demo sees only demo site; `Access(demo).writable(demo site)` raises 403); `test_alerts_scoped_by_site` (same alert id stored for two sites → two rows with different ids; `list([siteA])` returns only A's; `get(id_of_B, [siteA])` None); `test_stage1_alerts_land_in_default_site` (a stage-2 database built from a stage 1 file with one alert: after migrate, `AlertStore.list(["default"])` has it with its original id).
- [ ] **Step 2:** Run; expected import error for `threatlens.auth.sites`.
- [ ] **Step 3:** Implement `sites.py` and the `AlertStore` changes; update `test_db.py`'s stage 1 store test to the new signatures.
- [ ] **Step 4:** Run `pytest tests/test_auth.py tests/test_db.py -q` on SQLite and Postgres. Expected: pass.
- [ ] **Step 5:** Commit "Sites with hashed keys, and one isolation helper for every query".

---

### Task 3: API: login, roles, scoped routes, bootstrap, CLI

**Files:** Modify `api.py`, `config.py`; create `admin.py`; modify API tests; test `tests/test_auth.py`.

**Interfaces:**
- Consumes: `Accounts`, `Sites`, `Access`, scoped `AlertStore`, `BaselineStore.get/save/delete(site_id)`.
- Produces (routes):
  - `GET /api/auth/config` (public): `{"demo": {"username", "password"}}` only when `DEMO_LOGIN_HINT=1` and a demo account is configured, else `{"demo": null}`.
  - `POST /api/auth/login` `{username, password}` → 200 `{"username", "role"}` + cookie; 401 `{"detail": "Wrong username or password"}` for any failure; 429 when rate-limited.
  - `POST /api/auth/logout` → 200, cookie cleared, session deleted. `GET /api/auth/me` → `{"username", "role"}`.
  - `GET /api/sites` → `[Site + {"writable": bool}]` visible to the user. `POST /api/sites {name}` (owner/admin) → `{"site": Site, "key": str}`. `POST /api/sites/{id}/rotate-key` → `{"key": str}`. `POST /api/sites/{id}/revoke-key` → Site. (`writable` checks apply.)
  - `GET /api/users` (admin) → users without hashes. `POST /api/users {username, password, role: "owner"|"admin"}` (admin) → User. `POST /api/users/{id}/disable` and `/enable` (admin; an admin cannot disable themself).
  - Existing routes take `site_id` as a query parameter where they read or write site data: `GET /api/alerts?site_id=` (omitted = all visible sites), `DELETE /api/alerts?site_id=` (required, writable), `POST /api/ingest?site_id=` and `POST /api/ingest/sample?site_id=` and `GET|POST|DELETE /api/baseline?site_id=` (omitted = the user's manual-upload site; demo users get 403 on writes). Alert routes `/api/alerts/{id}`, `/triage`, `/decision` resolve the alert only among visible sites (404 otherwise); demo users may triage and decide on demo sites.
  - `/api/health` loses the `baseline` field (it is per site now; no customer data on a public route).
  - Every other `/api/*` route (kb, metrics) requires a session.
- Produces (internals): dependencies `current_user(request) -> User` (401 "Login required"), `require_role(*roles)`; `client_ip(request) -> str` (with `settings.trust_proxy`, last `X-Forwarded-For` entry, else `request.client.host`); middleware rejecting unsafe `/api/*` requests without `X-Requested-With: threatlens` (403 "Missing X-Requested-With header"), except `/api/v1/*` (agent, stage 3); `bootstrap(db)` run in lifespan: create the admin from env if no user has that name (never changes an existing password), `Sites.assign_default(admin.id)`, create/refresh the demo user from env (its password is public, so it is reset to the env value each start), create a "Demo shop" demo site owned by the admin if none exists and seed it once (learn `normal_traffic.log`, ingest `access.log`) when it has no alerts; `purge_expired_sessions()` at start-up. Baselines are kept in memory per site in `state["baselines_cache"]: dict[str, Baseline | None]`, loaded lazily.
  - Settings: `admin_username`, `admin_password`, `demo_username`, `demo_password` (env `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `DEMO_USERNAME`, `DEMO_PASSWORD`), `demo_login_hint` (`DEMO_LOGIN_HINT`, bool), `session_hours` (`SESSION_HOURS`, 12), `trust_proxy` (`TRUST_PROXY`, bool, default false).
  - CLI `python -m threatlens.admin create-user USERNAME --role owner|admin` (password from `THREATLENS_NEW_PASSWORD` env or `getpass` prompt, never an argument) and `list-users`.
- [ ] **Step 1: Write failing tests** in `tests/test_auth.py` with an `app_client` fixture (reloads config/api with `THREATLENS_DATA=tmp_path`, `ADMIN_USERNAME=admin`, `ADMIN_PASSWORD=admin-password-123`, `DEMO_USERNAME=demo`, `DEMO_PASSWORD=demo`, `DEMO_LOGIN_HINT=1`; a helper `login(client, user, pw)` that posts with the header):
  - `test_dashboard_requires_login`: `GET /api/alerts`, `/api/metrics`, `/api/kb/search?q=x`, `/api/sites` → 401 without a cookie; `/api/health` 200 and has no `baseline` key.
  - `test_login_logout`: cookie set with `httponly` and `samesite=strict`; `/api/auth/me` works; after logout `/api/auth/me` → 401.
  - `test_login_unknown_user_same_response`: unknown user and wrong password give identical status and body.
  - `test_login_rate_limited`: 10 failures for one username → the 11th attempt (even with the right password) is 429.
  - `test_unsafe_request_needs_header`: logged in, `DELETE /api/alerts?site_id=default` without the header → 403.
  - `test_client_ip_uses_last_forwarded_hop`: with `trust_proxy` on, `client_ip` of a request with `X-Forwarded-For: 1.1.1.1, 2.2.2.2` is `2.2.2.2`; off → the socket address.
  - `test_owner_isolation_over_api`: admin creates owners A and B; A creates a site and ingests the sample into it; B's `GET /api/alerts` is empty; B's `GET /api/alerts/{A's id}` → 404; B's `POST .../decision` on it → 404; B's `POST /api/sites/{A's site}/rotate-key` → 404; A's own works.
  - `test_demo_user_limits`: `GET /api/auth/config` shows the demo hint; demo sees the seeded demo site's alerts; triage/decision on them allowed; `POST /api/ingest/sample` → 403; `POST /api/sites` → 403; `GET /api/users` → 403.
  - `test_site_key_cannot_open_dashboard`: `Authorization: Bearer <site key>` on `GET /api/alerts` → 401.
  - `test_bootstrap_is_idempotent`: start the app twice; one admin row; change the admin password via `/api/users`-less path (`Accounts.set_password`), restart with the old env password → login with the new password still works.
  - `test_admin_cli_creates_owner` (runs `main(["create-user", "alice", "--role", "owner"])` with `THREATLENS_NEW_PASSWORD` set; then `Accounts.authenticate` works).
- [ ] **Step 2:** Run `pytest tests/test_auth.py -q`. Expected: failures (404/200 where 401 expected, import errors).
- [ ] **Step 3:** Implement the routes, dependencies, middleware, bootstrap, settings and CLI. Update `test_baseline.py::test_api_baseline_lifecycle`, `test_db.py::test_api_baseline_survives_restart`, `test_db.py::test_health_reports_database_down` and `test_rag_pipeline.py::test_api_end_to_end` to log in as the env admin and send the header.
- [ ] **Step 4:** Run the whole suite on SQLite and Postgres. Expected: all pass.
- [ ] **Step 5:** Commit "API: login, roles, per-customer isolation on every route, bootstrap and admin CLI".

---

### Task 4: Frontend: login, site selector, Sites and Users pages

**Files:** Modify `frontend/src/api.ts`, `App.tsx`, `styles.css`; create `Login.tsx`, `SitesView.tsx`, `UsersView.tsx`.

**Interfaces:**
- Consumes: the Task 3 routes.
- Produces: `call()` sends `credentials: "same-origin"` and `X-Requested-With: threatlens` on every request and throws an `AuthError` on 401, which sends the app to the login screen. Login screen shows the demo credentials when `/api/auth/config` returns them. Header: site selector ("All sites" + visible sites; upload/sample/baseline/clear act on the selected site, defaulting to the manual-upload site), signed-in username, Sign out. Tabs: Alerts, Sites, Users (admin only), Evaluation. Sites page: list (name, key prefix, created, last contact or "never", demo badge), create form, and for each writable site Rotate key / Revoke key; a new key is shown once in a copyable box with "This key is shown once. Store it now." Users page (admin): list and create owner/admin, disable/enable. Demo users see no upload/sample/baseline/clear buttons. Keeps the existing minimalist styles.
- [ ] **Step 1:** Implement; `npm run build` (tsc + vite) with no type errors.
- [ ] **Step 2:** Run the backend with the built UI (env admin + demo set), and in a browser: log in as demo (hint visible, demo alerts visible, no upload buttons), log out, log in as admin, create owner, log in as owner, create a site and see the key once, rotate it, load the sample into the owner's manual site, check the admin sees it and the demo user doesn't. Screenshots under `.playwright-mcp/`.
- [ ] **Step 3:** Commit "UI: login, site selector, Sites and Users pages".

---

### Task 5: Configuration and docs

**Files:** Modify `README.md`, `.env.example`, `render.yaml`.
- [ ] **Step 1:** `.env.example`: `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `DEMO_USERNAME`, `DEMO_PASSWORD`, `DEMO_LOGIN_HINT`, `SESSION_HOURS`, `TRUST_PROXY`, `DATABASE_URL` with one-line comments. `render.yaml`: `ADMIN_USERNAME`, `ADMIN_PASSWORD` and `DATABASE_URL` as `sync: false`; `DEMO_USERNAME=demo`, `DEMO_PASSWORD=demo`, `DEMO_LOGIN_HINT=1`, `TRUST_PROXY=1`.
- [ ] **Step 2:** README: an "Accounts and sites" section (roles, admin bootstrap, creating owners, site keys shown once, demo login), updated test count, project layout lines for `auth/` and `admin.py`.
- [ ] **Step 3:** Run the whole suite on SQLite and Postgres, and `eval/run_eval.py` (Detection F1 1.0 on 66 cases). Commit "Docs and deploy config for accounts".
