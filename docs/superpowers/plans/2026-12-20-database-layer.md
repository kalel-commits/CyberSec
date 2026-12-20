# Database Layer Implementation Plan (stage 1)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** One data-access layer that runs on Postgres (`DATABASE_URL`) in production and on a SQLite file locally, with numbered migrations run on start-up, and the existing alert store and learned baseline moved onto it.

**Architecture:** A small `Database` wrapper hides the driver difference (sqlite3 vs psycopg 3); SQL is written once with `?` placeholders and portable syntax (`ON CONFLICT ... DO UPDATE`, `TEXT`, `INTEGER`). A migration runner applies an ordered list of migrations inside a transaction and records `schema_version`. `AlertStore` and a new `BaselineStore` take a `Database`; `api.py` builds one in its lifespan. Nothing else in detection, RAG or guards changes.

**Tech Stack:** Python 3.11, FastAPI, sqlite3 (stdlib), psycopg 3 (`psycopg[binary]`), `psycopg-pool`, pytest; Postgres 16 in Docker for local verification.

**Spec:** `docs/superpowers/specs/2026-12-17-live-log-agent-design.md` (section 6 "Database", build-order stage 1)

## Global Constraints

- Free hosting only: Render free web service + free external Postgres (Neon). Small pool: default `DB_POOL_MAX=4`.
- `DATABASE_URL` selects the database: `postgresql://…` in production, a SQLite file when unset (`{THREATLENS_DATA}/threatlens.db`).
- Schema created and upgraded by numbered migrations run on start-up (a `schema_version` table); a deploy never needs a manual step.
- TLS required for remote Postgres (`sslmode=require` added when the host is not local and the URL sets no `sslmode`).
- Tests run on SQLite always, and on Postgres when `TEST_DATABASE_URL` is set. `TEST_DATABASE_URL` must point at a throwaway database: tests drop its tables.
- Baselines stored as JSON in the database, never pickle.
- The existing 77 tests keep passing; evaluation numbers unchanged (no detection code touched).
- Never print secrets: a database URL is shown only through `redact_url` (password replaced by `***`).
- Nothing is pushed; each task ends with a local commit.

## Review Focus

1. A developer's existing `.data/threatlens.db` (an `alerts` table, no `schema_version`) must upgrade in place with every alert kept. → test `test_legacy_sqlite_file_upgrades_and_keeps_alerts` (Task 2).
2. An existing `.data/baseline.json` must be imported once into the database and renamed `baseline.json.imported`; a corrupt one must be skipped with a warning, not stop start-up. → tests `test_legacy_baseline_imported_once`, `test_corrupt_legacy_baseline_skipped` (Task 3).
3. Render starts the new instance while the old one still runs during a deploy: two processes migrating at once must not fail or apply a migration twice. → test `test_concurrent_migrate_applies_once` (Task 2, Postgres; an advisory lock).
4. A wrong or unreachable `DATABASE_URL` must fail start-up with a clear message that does not contain the password. → test `test_connect_error_hides_password` (Task 1).
5. A migration that fails halfway must leave the database at the previous version, with none of its statements applied. → test `test_failed_migration_rolls_back` (Task 2).

---

## File Structure

- Create `backend/threatlens/db/__init__.py`: re-exports `Database`, `database_url`, `redact_url`, `migrate`.
- Create `backend/threatlens/db/engine.py`: `Database` wrapper, URL helpers. One responsibility: talk to a database.
- Create `backend/threatlens/db/migrations.py`: the ordered `MIGRATIONS` list and `migrate()`.
- Modify `backend/threatlens/store.py`: `AlertStore(db)`; add `BaselineStore(db)` and `import_legacy_baseline()`.
- Modify `backend/threatlens/config.py`: `database_url`, `db_pool_max` settings.
- Modify `backend/threatlens/api.py`: lifespan builds `Database`, runs `migrate`, wires both stores; baseline routes use `BaselineStore`; `/api/health` reports the database.
- Modify `backend/requirements.txt`: add `psycopg[binary]>=3.2`, `psycopg-pool>=3.2`.
- Create `backend/tests/test_db.py`: engine, migrations and store tests, parametrised over SQLite and (when available) Postgres.
- Modify `README.md`: `DATABASE_URL` in configuration, how to run the Postgres tests.

---

### Task 1: Database engine

**Files:**
- Create: `backend/threatlens/db/__init__.py`, `backend/threatlens/db/engine.py`
- Modify: `backend/threatlens/config.py`, `backend/requirements.txt`
- Test: `backend/tests/test_db.py`

**Interfaces:**
- Produces:
  - `class Database` with `dialect: Literal["sqlite", "postgres"]`, `__init__(self, url: str, pool_max: int = 4)`, `execute(sql: str, params: Sequence = ()) -> int` (rowcount), `fetchone(sql, params=()) -> tuple | None`, `fetchall(sql, params=()) -> list[tuple]`, `transaction() -> ContextManager[Tx]` where `Tx` has the same `execute`/`fetchone`/`fetchall`, `ping() -> bool`, `close() -> None`.
  - SQL is always written with `?` placeholders; on Postgres the engine rewrites `?` to `%s`. SQL text must not contain a literal `?` or `%` otherwise (assert in the engine).
  - URL forms: `sqlite:///C:/abs/path.db` (or `sqlite:///:memory:` is NOT supported: each call opens a new connection), `postgresql://…`, `postgres://…` (normalised).
  - `database_url(settings) -> str`: `settings.database_url` if set, else `f"sqlite:///{settings.data_dir / 'threatlens.db'}"`.
  - `normalize_postgres_url(url: str) -> str`: `postgres://` → `postgresql://`; adds `sslmode=require` unless the host is one of `localhost`, `127.0.0.1`, `::1`, `postgres` (compose service) or the URL already has `sslmode`.
  - `redact_url(url: str) -> str`: password replaced by `***`.
  - `class DatabaseError(RuntimeError)`: raised by `__init__` when the database can't be reached; its message uses `redact_url`.
  - Settings: `database_url: str = os.getenv("DATABASE_URL", "")`, `db_pool_max: int = int(os.getenv("DB_POOL_MAX", "4"))`.

- [ ] **Step 1: Write the failing tests** in `backend/tests/test_db.py`

A fixture `db` parametrised over `["sqlite", "postgres"]`: sqlite → `Database(f"sqlite:///{tmp_path/'t.db'}")`; postgres → `pytest.skip` unless `TEST_DATABASE_URL` is set, else `Database(url)` after dropping tables `alerts`, `baselines`, `schema_version`, `t` (`DROP TABLE IF EXISTS … CASCADE`).

```python
def test_roundtrip_and_placeholders(db):
    db.execute("CREATE TABLE t (id TEXT PRIMARY KEY, n INTEGER NOT NULL)")
    assert db.execute("INSERT INTO t (id, n) VALUES (?, ?)", ("a", 1)) == 1
    db.execute("INSERT INTO t (id, n) VALUES (?, ?) ON CONFLICT (id) DO UPDATE SET n = excluded.n", ("a", 5))
    assert db.fetchone("SELECT n FROM t WHERE id = ?", ("a",)) == (5,)
    assert db.fetchall("SELECT id FROM t") == [("a",)]

def test_transaction_rolls_back_on_error(db):
    db.execute("CREATE TABLE t (id TEXT PRIMARY KEY, n INTEGER NOT NULL)")
    with pytest.raises(ZeroDivisionError):
        with db.transaction() as tx:
            tx.execute("INSERT INTO t (id, n) VALUES (?, ?)", ("a", 1))
            1 / 0
    assert db.fetchall("SELECT id FROM t") == []

def test_ping(db):
    assert db.ping() is True

def test_normalize_postgres_url():
    assert normalize_postgres_url("postgres://u:p@ep-x.neon.tech/db") == "postgresql://u:p@ep-x.neon.tech/db?sslmode=require"
    assert normalize_postgres_url("postgresql://u:p@localhost:5432/db") == "postgresql://u:p@localhost:5432/db"
    assert normalize_postgres_url("postgresql://u:p@h/db?sslmode=verify-full") == "postgresql://u:p@h/db?sslmode=verify-full"

def test_redact_url():
    assert redact_url("postgresql://user:s3cret@h:5432/db") == "postgresql://user:***@h:5432/db"
    assert redact_url("sqlite:///C:/x/t.db") == "sqlite:///C:/x/t.db"

def test_connect_error_hides_password():
    with pytest.raises(DatabaseError) as e:
        Database("postgresql://user:s3cret@127.0.0.1:1/db")   # nothing listens on port 1
    assert "s3cret" not in str(e.value) and "***" in str(e.value)

def test_database_url_defaults_to_sqlite(tmp_path):
    s = SimpleNamespace(database_url="", data_dir=tmp_path)
    assert database_url(s) == f"sqlite:///{tmp_path / 'threatlens.db'}"
```

- [ ] **Step 2: Run the tests and see them fail**

Run: `cd backend && .venv/Scripts/python -m pytest tests/test_db.py -q`
Expected: collection error, `ModuleNotFoundError: No module named 'threatlens.db'`.

- [ ] **Step 3: Install the drivers**

Add `psycopg[binary]>=3.2` and `psycopg-pool>=3.2` to `backend/requirements.txt` (under the FastAPI block), then run `.venv/Scripts/python -m pip install -r requirements.txt`.
Expected: both install; `python -c "import psycopg, psycopg_pool"` succeeds.

- [ ] **Step 4: Implement `threatlens/db/engine.py`, `threatlens/db/__init__.py` and the two settings**

- SQLite: a new `sqlite3.connect(path, isolation_level=None)` per call (as `store.py` does today) with `PRAGMA foreign_keys=ON` and `PRAGMA busy_timeout=5000`; `transaction()` issues `BEGIN` / `COMMIT` / `ROLLBACK` explicitly so DDL is transactional too. Parent directory created on init.
- Postgres: `psycopg_pool.ConnectionPool(normalize_postgres_url(url), min_size=1, max_size=pool_max, open=True)`, `wait()` with a 10 s timeout on init; any failure is re-raised as `DatabaseError(f"Cannot connect to database {redact_url(url)}: {type(exc).__name__}")` (never `str(exc)`: psycopg messages can echo the conninfo). `execute`/`fetch*` outside a transaction run in their own autocommitted transaction.

- [ ] **Step 5: Run the tests and see them pass**

Run: `.venv/Scripts/python -m pytest tests/test_db.py -q`
Expected: SQLite cases pass, Postgres cases skipped (no `TEST_DATABASE_URL`), `test_connect_error_hides_password` passes.

- [ ] **Step 6: Commit**

```bash
git add backend/threatlens/db backend/threatlens/config.py backend/requirements.txt backend/tests/test_db.py
git commit -m "Database layer: one wrapper for SQLite and Postgres"
```

---

### Task 2: Migrations

**Files:**
- Create: `backend/threatlens/db/migrations.py`
- Test: `backend/tests/test_db.py`

**Interfaces:**
- Consumes: `Database`, `Database.transaction()` (Task 1).
- Produces:
  - `Migration = tuple[int, str, list[str]]` (version, name, statements).
  - `MIGRATIONS: list[Migration]`:
    1. `(1, "alerts", ["CREATE TABLE IF NOT EXISTS alerts (id TEXT PRIMARY KEY, data TEXT NOT NULL)"])`: `IF NOT EXISTS` so a pre-migration SQLite file upgrades in place.
    2. `(2, "baselines", ["CREATE TABLE baselines (site_id TEXT PRIMARY KEY, data TEXT NOT NULL, updated_at TEXT NOT NULL)"])`
  - `migrate(db: Database, migrations: list[Migration] = MIGRATIONS) -> int`: creates `schema_version (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)` if missing, then applies each migration above the current maximum version, each in its own transaction together with its `schema_version` row; returns the version reached. On Postgres each migration transaction first takes `SELECT pg_advisory_xact_lock(7311)` and re-reads the current version inside the lock, so concurrent starters apply each migration once.

- [ ] **Step 1: Write the failing tests** (in `test_db.py`, using the `db` fixture)

```python
def test_migrate_from_empty_and_is_idempotent(db):
    assert migrate(db) == len(MIGRATIONS)
    assert migrate(db) == len(MIGRATIONS)
    assert db.fetchall("SELECT version FROM schema_version ORDER BY version") == [(v,) for v, _, _ in MIGRATIONS]

def test_failed_migration_rolls_back(db):
    bad = MIGRATIONS + [(99, "bad", ["CREATE TABLE x (id TEXT)", "THIS IS NOT SQL"])]
    with pytest.raises(Exception):
        migrate(db, bad)
    assert db.fetchone("SELECT MAX(version) FROM schema_version") == (len(MIGRATIONS),)
    with pytest.raises(Exception):
        db.fetchall("SELECT * FROM x")

def test_legacy_sqlite_file_upgrades_and_keeps_alerts(tmp_path):
    path = tmp_path / "threatlens.db"
    with closing(sqlite3.connect(path)) as c, c:      # the pre-migration layout
        c.execute("CREATE TABLE alerts (id TEXT PRIMARY KEY, data TEXT NOT NULL)")
        c.execute("INSERT INTO alerts VALUES ('a1', '{}')")
    db = Database(f"sqlite:///{path}")
    assert migrate(db) == len(MIGRATIONS)
    assert db.fetchall("SELECT id FROM alerts") == [("a1",)]

def test_concurrent_migrate_applies_once(db):
    if db.dialect != "postgres":
        pytest.skip("advisory lock is Postgres-only")
    url = os.environ["TEST_DATABASE_URL"]
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(lambda _: migrate(Database(url)), range(4)))
    assert results == [len(MIGRATIONS)] * 4
    assert db.fetchone("SELECT COUNT(*) FROM schema_version") == (len(MIGRATIONS),)
```

- [ ] **Step 2: Run them and see them fail**

Run: `.venv/Scripts/python -m pytest tests/test_db.py -q -k migrat`
Expected: `ImportError: cannot import name 'migrate'`.

- [ ] **Step 3: Implement `migrations.py` and export `migrate`, `MIGRATIONS` from `threatlens/db/__init__.py`**

`applied_at` is `datetime.now(timezone.utc).isoformat()`.

- [ ] **Step 4: Run all of `test_db.py`**

Run: `.venv/Scripts/python -m pytest tests/test_db.py -q`
Expected: all SQLite cases pass; Postgres cases skipped.

- [ ] **Step 5: Commit**

```bash
git add backend/threatlens/db backend/tests/test_db.py
git commit -m "Numbered migrations with schema_version, run on start-up"
```

---

### Task 3: Move alerts and the baseline onto the database

**Files:**
- Modify: `backend/threatlens/store.py`, `backend/threatlens/api.py`
- Test: `backend/tests/test_db.py`, existing `backend/tests/test_baseline.py::test_api_baseline_lifecycle`, `backend/tests/test_rag_pipeline.py::test_api_end_to_end`

**Interfaces:**
- Consumes: `Database`, `database_url`, `migrate` (Tasks 1–2); `Baseline.to_dict()`, `Baseline.from_dict()`, `Baseline.load(path)` (existing, `threatlens/detect/baseline.py`).
- Produces:
  - `DEFAULT_SITE = "default"` in `store.py` (stage 2 replaces it with real site ids).
  - `AlertStore(db: Database)`: same public methods and behaviour as today (`upsert_many(alerts) -> int` keeps analyst state of stored alerts, `save`, `get`, `list` sorted by severity then first_seen, `clear`). `upsert_many` uses `INSERT … ON CONFLICT (id) DO NOTHING`; `save` uses `ON CONFLICT (id) DO UPDATE SET data = excluded.data`.
  - `BaselineStore(db: Database)`: `get(site_id: str = DEFAULT_SITE) -> Baseline | None` (a row that fails `Baseline.from_dict` returns `None` and logs a warning), `save(baseline: Baseline, site_id: str = DEFAULT_SITE) -> None` (upsert, `updated_at` = UTC ISO), `delete(site_id: str = DEFAULT_SITE) -> None`.
  - `import_legacy_baseline(path: Path, store: BaselineStore) -> bool`: if `path` exists and the store has no `DEFAULT_SITE` row, load it with `Baseline.load`, save it, rename the file to `baseline.json.imported`, return `True`. A file `Baseline.load` rejects (`ValueError`, `KeyError`, `json.JSONDecodeError`) is left in place, a warning is logged, returns `False`. Otherwise `False`.
  - `api.py` lifespan: `db = Database(database_url(settings), settings.db_pool_max)`; `migrate(db)`; `state["db"]`, `state["store"] = AlertStore(db)`, `state["baselines"] = BaselineStore(db)`; `import_legacy_baseline(settings.data_dir / "baseline.json", state["baselines"])`; `state["baseline"] = state["baselines"].get()`; on shutdown `db.close()`. `_learn_text` and `DELETE /api/baseline` go through `state["baselines"]`; `_baseline_path` is removed.
  - `/api/health` gains `"database": {"backend": db.dialect, "ok": db.ping()}`.

- [ ] **Step 1: Write the failing tests** (in `test_db.py`)

```python
def test_alert_store_keeps_analyst_state(db):
    migrate(db); store = AlertStore(db)
    a = make_alert("x1")                      # helper building a minimal valid Alert
    assert store.upsert_many([a]) == 1
    a.status = "confirmed"; store.save(a)
    assert store.upsert_many([make_alert("x1")]) == 0
    assert store.get("x1").status == "confirmed"
    store.clear(); assert store.list() == []

def test_baseline_store_roundtrip(db):
    migrate(db); bs = BaselineStore(db)
    assert bs.get() is None
    b = Baseline(); [b.learn("/p?id=%d" % i) for i in range(25)]
    bs.save(b); assert bs.get().to_dict() == b.to_dict()
    bs.delete(); assert bs.get() is None

def test_legacy_baseline_imported_once(tmp_path, db):
    migrate(db); bs = BaselineStore(db)
    b = Baseline(); [b.learn("/p?id=%d" % i) for i in range(25)]; b.save(tmp_path / "baseline.json")
    assert import_legacy_baseline(tmp_path / "baseline.json", bs) is True
    assert (tmp_path / "baseline.json.imported").exists() and not (tmp_path / "baseline.json").exists()
    assert bs.get().to_dict() == b.to_dict()
    assert import_legacy_baseline(tmp_path / "baseline.json", bs) is False

def test_corrupt_legacy_baseline_skipped(tmp_path, db):
    migrate(db); (tmp_path / "baseline.json").write_text("{not json")
    assert import_legacy_baseline(tmp_path / "baseline.json", BaselineStore(db)) is False
    assert (tmp_path / "baseline.json").exists()

def test_api_baseline_survives_restart(tmp_path, monkeypatch):
    # THREATLENS_DATA=tmp_path, DATABASE_URL unset; reload config/api as test_api_baseline_lifecycle does
    # 1st TestClient: POST /api/baseline with data/samples/normal_traffic.log -> learned True
    # 2nd TestClient (new lifespan): GET /api/baseline -> learned True, same "paths" count
    # GET /api/health -> body["database"] == {"backend": "sqlite", "ok": True}
```

- [ ] **Step 2: Run them and see them fail**

Run: `.venv/Scripts/python -m pytest tests/test_db.py -q`
Expected: `ImportError: cannot import name 'BaselineStore'`.

- [ ] **Step 3: Implement the stores and the `api.py` wiring described in Interfaces**

- [ ] **Step 4: Run the whole suite**

Run: `.venv/Scripts/python -m pytest -q`
Expected: 77 existing + the new tests pass; Postgres cases skipped.

- [ ] **Step 5: Commit**

```bash
git add backend/threatlens/store.py backend/threatlens/api.py backend/tests/test_db.py
git commit -m "Store alerts and the learned baseline in the database"
```

---

### Task 4: Verify on Postgres and document

**Files:**
- Modify: `README.md`
- Test: whole suite against Postgres

- [ ] **Step 1: Start a throwaway Postgres**

Run: `docker run -d --rm --name tl-pg-test -e POSTGRES_PASSWORD=test -p 55432:5432 postgres:16`
Expected: container id printed; `docker exec tl-pg-test pg_isready` reports "accepting connections" within ~10 s.

- [ ] **Step 2: Run the full suite on Postgres**

Run: `TEST_DATABASE_URL=postgresql://postgres:test@127.0.0.1:55432/postgres .venv/Scripts/python -m pytest -q`
Expected: every test passes, none of the `test_db.py` Postgres cases skipped (check with `-rs`: no "TEST_DATABASE_URL" skips), including `test_concurrent_migrate_applies_once`.

- [ ] **Step 3: Run the app on Postgres once**

Run uvicorn with `DATABASE_URL=postgresql://postgres:test@127.0.0.1:55432/postgres` on a spare port (8001), `POST /api/ingest/sample`, then restart it and `GET /api/alerts`.
Expected: alerts survive the restart; `/api/health` shows `"database": {"backend": "postgres", "ok": true}`. Then `docker stop tl-pg-test`.

- [ ] **Step 4: Document in README**

In the configuration section: `DATABASE_URL` (unset = SQLite file in `THREATLENS_DATA`; set to a Postgres URL in production, `sslmode=require` added for remote hosts), `DB_POOL_MAX` (default 4). In the test section: how to run the suite on Postgres with the Docker command above, and the warning that `TEST_DATABASE_URL` tables are dropped. Test count updated to the new total.

- [ ] **Step 5: Run the evaluation smoke check** (detection untouched)

Run: `.venv/Scripts/python eval/run_eval.py | grep "Detection "`
Expected: `Detection   P=1.0 R=1.0 F1=1.0 on 66 cases`.

- [ ] **Step 6: Commit**

```bash
git add README.md
git commit -m "Docs: DATABASE_URL and running the tests on Postgres"
```
