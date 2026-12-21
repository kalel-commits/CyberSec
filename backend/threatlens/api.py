"""HTTP API. Run with:  uvicorn threatlens.api:app --reload  (from backend/)."""
from __future__ import annotations

import ipaddress
import json
import logging
import time
import zlib
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Request, Response, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .auth import Access, Accounts, Site, Sites, User
from .config import BACKEND_DIR, REPO_DIR, settings
from .db import Database, database_url, migrate
from .detect.baseline import Baseline
from .events import EventBus, TooManyStreams, event_stream
from .live import Pipeline
from .notify.channels import Channels
from .maintenance import Maintenance
from . import logs
from .notify import messages as notify_messages
from .notify.notifier import Notifier, safe_error
from .llm.providers import LLMError, get_provider
from .models import Alert
from .pipeline import triage
from .rag.index import KnowledgeBase
from .store import DEFAULT_SITE, AlertStore, BaselineStore, import_legacy_baseline

log = logging.getLogger("threatlens")

SAMPLE_LOG = REPO_DIR / "data" / "samples" / "access.log"
SAMPLE_NORMAL = REPO_DIR / "data" / "samples" / "normal_traffic.log"
EVAL_RESULTS = BACKEND_DIR / "eval" / "results.json"
EXTERNAL_RESULTS = BACKEND_DIR / "eval" / "results_external.json"
ML_RESULTS = BACKEND_DIR / "eval" / "results_ml.json"
FRONTEND_DIST = REPO_DIR / "frontend" / "dist"

SESSION_COOKIE = "tl_session"
CSRF_HEADER, CSRF_VALUE = "x-requested-with", "threatlens"
LOGIN_MAX_FAILURES, LOGIN_WINDOW_S = 10, 15 * 60
# However many addresses an attacker rotates through, one account takes at most this many wrong passwords an hour.
LOGIN_ACCOUNT_MAX_FAILURES, LOGIN_ACCOUNT_WINDOW_S = 100, 3600
HITS_MAX = 50_000  # rate-limit entries kept in memory; beyond it the least recently seen are forgotten
PROVIDER_CHECK_S = 60  # how long a "is the LLM reachable" answer is reused by /api/health
DEMO_SITE_NAME = "Demo shop"

state: dict = {}


# ---- start-up --------------------------------------------------------------------------------------

def bootstrap(db: Database) -> None:
    """Create the accounts the environment asks for. Safe to run on every start."""
    accounts, sites = Accounts(db), Sites(db)
    admin = None
    if settings.admin_username and settings.admin_password:
        admin = accounts.by_username(settings.admin_username)
        if admin is None:  # first start only: a password changed later is never overwritten from env
            admin = accounts.create_user(settings.admin_username, settings.admin_password, "admin")
            log.info("Created admin account %r", admin.username)
        elif admin.role != "admin":  # the name belongs to a customer: give them nothing
            log.warning("ADMIN_USERNAME %r belongs to a non-admin account; ignoring it", admin.username)
            admin = None
    elif not accounts.list():
        log.warning("No accounts exist. Set ADMIN_USERNAME and ADMIN_PASSWORD, or run "
                    "`python -m threatlens.admin create-user NAME --role admin`.")
    if admin is not None:
        sites.assign_default(admin.id)
    if settings.demo_username and settings.demo_password:
        demo = accounts.by_username(settings.demo_username)
        if demo is None:
            accounts.create_user(settings.demo_username, settings.demo_password, "demo")
        elif demo.role == "demo" and accounts.authenticate(settings.demo_username, settings.demo_password) is None:
            accounts.set_password(demo.id, settings.demo_password)  # public by design: keep it as configured
        if not sites.demo():
            sites.create(admin.id if admin else None, DEMO_SITE_NAME, is_demo=True)
        for site in sites.demo():
            if not state["store"].list([site.id]):  # seed once, so the public demo has something to show
                _learn_text(site.id, SAMPLE_NORMAL.read_text(encoding="utf-8"))
                _ingest_text(site.id, SAMPLE_LOG.read_text(encoding="utf-8"))
            state["store"].reset_statuses(site.id)  # undo visitors' decisions on every start
    accounts.purge_expired_sessions()


@asynccontextmanager
async def lifespan(_: FastAPI):
    logs.configure(settings.log_json)
    state["kb"] = KnowledgeBase.load()
    # Fails start-up with a DatabaseError (password redacted) if the database can't be reached.
    db = Database(database_url(settings), settings.db_pool_max)
    migrate(db)
    state["db"] = db
    state["store"] = AlertStore(db)
    state["bus"] = bus = EventBus()
    state["channels"] = Channels(db, settings.secret_key)
    state["notifier"] = notifier = Notifier(db, Sites(db), state["channels"], Accounts(db), settings)

    def on_change(kind: str, alert: Alert, live: bool) -> None:
        bus.publish(alert.site_id or "", kind, alert.model_dump(mode="json"))
        notifier.offer(alert, live)
    state["store"].on_change = on_change
    state["baselines"] = BaselineStore(db)
    state["accounts"] = Accounts(db)
    state["sites"] = Sites(db)
    state["pipeline"] = Pipeline(db, state["store"], state["sites"], state["baselines"], settings.max_evidence_lines,
                                 settings.baseline_learn_days, settings.baseline_learn_min_requests)
    if import_legacy_baseline(settings.data_dir / "baseline.json", state["baselines"]):
        state["sites"].set_baseline_state(DEFAULT_SITE, "active", None)  # it was in use before the upgrade
    bootstrap(db)
    state["notifier"].start()
    state["maintenance"] = Maintenance(db, state["store"], state["sites"], settings)
    state["maintenance"].start()  # cleanup now and hourly, silent-agent check every minute
    state["provider_error"] = None
    try:
        state["provider"] = get_provider()
    except (LLMError, ImportError) as exc:  # e.g. LLM_PROVIDER=grok without XAI_API_KEY
        state["provider"], state["provider_error"] = None, str(exc)
    yield
    state["bus"].close()
    state["maintenance"].stop()
    state["notifier"].stop()
    db.close()


app = FastAPI(title="ThreatLens", version="0.2.0", lifespan=lifespan,
              docs_url="/docs" if settings.api_docs else None, redoc_url=None,
              openapi_url="/openapi.json" if settings.api_docs else None)

# Scripts, styles and data only from ThreatLens itself; never framed (clickjacking); no plugins. The UI has no
# inline scripts, so none are allowed: an XSS that slipped past React's escaping still couldn't run.
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")


async def security_headers(request: Request, call_next):
    response = await call_next(request)
    h = response.headers
    h.setdefault("Content-Security-Policy", CSP)
    h.setdefault("X-Content-Type-Options", "nosniff")
    h.setdefault("X-Frame-Options", "DENY")
    h.setdefault("Referrer-Policy", "no-referrer")  # alert links carry ids: don't hand them to other sites
    if request.url.path.startswith("/api/"):
        h.setdefault("Cache-Control", "no-store")  # site keys, alerts: never kept by a browser or proxy cache
    https = request.url.scheme == "https" or (settings.trust_proxy and request.headers.get("x-forwarded-proto") == "https")
    if https:
        h.setdefault("Strict-Transport-Security", "max-age=31536000")
    return response


# ---- request guards ---------------------------------------------------------------------------------

def client_ip(request: Request, trust_proxy: bool | None = None) -> str:
    """The caller's IP. Behind a proxy, the last X-Forwarded-For hop is the one the proxy added: earlier
    entries come from the client and can be forged."""
    if settings.trust_proxy if trust_proxy is None else trust_proxy:
        # Every header line counts: a proxy may add its own line rather than append to the client's.
        joined = ",".join(request.headers.getlist("x-forwarded-for"))
        hops = [h.strip() for h in joined.split(",") if h.strip()]
        if hops:
            return hops[-1]
    return request.client.host if request.client else "unknown"


# OWASP LLM10 Unbounded Consumption: per-client sliding-window limits.
_hits: dict[tuple[str, str], deque[float]] = defaultdict(deque)


def limit_key(ip: str) -> str:
    """The address limits count by. An IPv6 /64 is one customer line (anyone holding one can use all 2^64
    addresses in it), so it counts as one address."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if addr.version == 6:
        if addr.ipv4_mapped:
            return str(addr.ipv4_mapped)
        return str(ipaddress.ip_network(f"{addr}/64", strict=False))
    return str(addr)


def _forget_old_hits(now: float) -> None:
    """Keep the table bounded: drop addresses idle for a minute, then, under a flood of addresses, the least
    recently seen (their limits restart, which an attacker with that many addresses has anyway)."""
    for key in [k for k, w in _hits.items() if not w or now - w[-1] > 60]:
        del _hits[key]
    if len(_hits) > HITS_MAX:
        for key, _ in sorted(_hits.items(), key=lambda kv: kv[1][-1])[: len(_hits) - HITS_MAX // 2]:
            del _hits[key]


def _limited(client: str, bucket: str, per_min: int) -> bool:
    now = time.monotonic()
    if len(_hits) > HITS_MAX:
        _forget_old_hits(now)
    window = _hits[(limit_key(client), bucket)]
    while window and now - window[0] > 60:
        window.popleft()
    if len(window) >= per_min:
        return True
    window.append(now)
    return False


@app.middleware("http")
async def guard_requests(request: Request, call_next):
    path = request.url.path
    if path.startswith("/api/"):
        # CSRF defence in depth (the session cookie is already SameSite=Strict): a cross-site form can't set
        # custom headers. The agent API (/api/v1/) authenticates with a key, not a cookie.
        if request.method not in ("GET", "HEAD", "OPTIONS") and not path.startswith("/api/v1/") \
                and request.headers.get(CSRF_HEADER) != CSRF_VALUE:
            return JSONResponse({"detail": "Missing X-Requested-With header"}, status_code=403)
        client = client_ip(request)
        is_triage = path.endswith("/triage")
        limit = settings.triage_rate_limit_per_min if is_triage else settings.rate_limit_per_min
        if _limited(client, "triage" if is_triage else "api", limit):
            return JSONResponse({"detail": "Rate limit exceeded, try again in a minute."}, status_code=429)
    return await call_next(request)


# Registered last, so it is the outermost layer: the early 403/429 answers above get the headers too.
app.middleware("http")(security_headers)


def current_user(request: Request) -> User:
    user = state["accounts"].user_for_session(request.cookies.get(SESSION_COOKIE, ""))
    if user is None:
        raise HTTPException(401, "Login required")
    return user


def get_access(user: User = Depends(current_user)) -> Access:
    return Access(user, state["sites"])


def require_role(*roles: str):
    def check(user: User = Depends(current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(403, "Not allowed for this account")
        return user
    return check


# ---- login -----------------------------------------------------------------------------------------

_login_failures: dict[str, deque[float]] = defaultdict(deque)
_demo_triage: deque[float] = deque()


def _recent_failures(key: str, span: float = LOGIN_WINDOW_S) -> int:
    window, now = _login_failures.get(key), time.monotonic()
    if window is None:
        return 0
    while window and now - window[0] > span:
        window.popleft()
    if not window:
        del _login_failures[key]  # keep the table from growing with every IP and username ever seen
        return 0
    return len(window)


def _login_blocked(ip_key: str, user_key: str, account_key: str) -> bool:
    """An IP that keeps guessing is blocked. A username under attack doesn't lock its owner out: it only stops
    IPs that have already guessed wrong, so a clean IP (the real user) can still sign in. But an attacker with
    many addresses gets one guess from each: so each account also has a ceiling per hour across all addresses
    (this one does lock the account for the rest of the hour; 100 guesses an hour can't crack a 12+ character
    password, and a restart clears it)."""
    if _recent_failures(account_key, LOGIN_ACCOUNT_WINDOW_S) >= LOGIN_ACCOUNT_MAX_FAILURES:
        return True
    ip_failures = _recent_failures(ip_key)
    return ip_failures >= LOGIN_MAX_FAILURES or (_recent_failures(user_key) >= LOGIN_MAX_FAILURES and ip_failures > 0)


class Credentials(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)


@app.get("/api/auth/config")
def auth_config():
    show = settings.demo_login_hint and settings.demo_username and settings.demo_password
    return {"demo": {"username": settings.demo_username, "password": settings.demo_password} if show else None}


@app.post("/api/auth/login")
def login(body: Credentials, request: Request, response: Response):
    name = body.username.strip().lower()
    keys = (f"ip:{limit_key(client_ip(request))}", f"user:{name}", f"account:{name}")
    if _login_blocked(*keys):
        raise HTTPException(429, "Too many failed logins, try again in 15 minutes.")
    # Count the attempt before checking it, so a burst of parallel guesses can't all pass the check above.
    attempt = time.monotonic()
    for k in keys:
        _login_failures[k].append(attempt)
    user = state["accounts"].authenticate(body.username, body.password)
    if user is None:
        raise HTTPException(401, "Wrong username or password")
    for k in keys:  # it wasn't a failure after all
        if attempt in _login_failures.get(k, ()):
            _login_failures[k].remove(attempt)
    token = state["accounts"].create_session(user.id, settings.session_hours)
    https = request.url.scheme == "https" or (settings.trust_proxy and request.headers.get("x-forwarded-proto") == "https")
    response.set_cookie(SESSION_COOKIE, token, max_age=settings.session_hours * 3600, httponly=True,
                        samesite="strict", secure=https, path="/")
    return {"username": user.username, "role": user.role}


@app.post("/api/auth/logout")
def logout(request: Request, response: Response):
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        state["accounts"].delete_session(token)
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"ok": True}


@app.get("/api/auth/me")
def me(user: User = Depends(current_user)):
    return {"username": user.username, "role": user.role}


# ---- users (admin) ---------------------------------------------------------------------------------

class NewUser(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)
    role: Literal["owner", "admin"] = "owner"


def _user_out(u: User) -> dict:
    return {"id": u.id, "username": u.username, "role": u.role, "disabled": u.disabled}


@app.get("/api/users")
def list_users(_: User = Depends(require_role("admin"))):
    return [_user_out(u) for u in state["accounts"].list()]


@app.post("/api/users")
def create_user(body: NewUser, _: User = Depends(require_role("admin"))):
    try:
        return _user_out(state["accounts"].create_user(body.username, body.password, body.role))
    except ValueError as exc:
        raise HTTPException(400, str(exc))


def _set_disabled(user_id: str, disabled: bool, admin: User) -> dict:
    if user_id == admin.id:
        raise HTTPException(400, "You can't disable your own account")
    if state["accounts"].get(user_id) is None:
        raise HTTPException(404, "User not found")
    state["accounts"].set_disabled(user_id, disabled)
    return _user_out(state["accounts"].get(user_id))


@app.post("/api/users/{user_id}/disable")
def disable_user(user_id: str, admin: User = Depends(require_role("admin"))):
    return _set_disabled(user_id, True, admin)


@app.post("/api/users/{user_id}/enable")
def enable_user(user_id: str, admin: User = Depends(require_role("admin"))):
    return _set_disabled(user_id, False, admin)


# ---- sites -----------------------------------------------------------------------------------------

class NewSite(BaseModel):
    name: str = Field(max_length=200)


def _site_out(site: Site, acc: Access) -> dict:
    writable = acc.user.role != "demo" and (not site.is_demo or acc.user.role == "admin")
    learned = state["pipeline"].baseline(site.id)
    return {**asdict(site), "writable": writable, "learned_requests": learned.requests if learned else 0}


@app.get("/api/sites")
def list_sites(acc: Access = Depends(get_access)):
    return [_site_out(s, acc) for s in acc.visible()]


@app.post("/api/sites")
def create_site(body: NewSite, user: User = Depends(require_role("owner", "admin"))):
    try:
        site, key = state["sites"].create(user.id, body.name)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return {"site": _site_out(site, Access(user, state["sites"])), "key": key}


@app.post("/api/sites/{site_id}/rotate-key")
def rotate_site_key(site_id: str, acc: Access = Depends(get_access)):
    acc.writable(site_id)
    return {"key": state["sites"].rotate_key(site_id)}


@app.post("/api/sites/{site_id}/revoke-key")
def revoke_site_key(site_id: str, acc: Access = Depends(get_access)):
    acc.writable(site_id)
    state["sites"].revoke_key(site_id)
    return _site_out(state["sites"].get(site_id), acc)


@app.post("/api/sites/{site_id}/relearn")
def relearn_site_baseline(site_id: str, acc: Access = Depends(get_access)):
    """Forget the site's baseline and learn normal traffic again from its agent (the learning period restarts)."""
    acc.writable(site_id)
    state["pipeline"].relearn(site_id)
    return _site_out(state["sites"].get(site_id), acc)


def _read_site(acc: Access, site_id: str | None) -> Site:
    """The site a read refers to: the one named, else the user's manual-upload site (demo: the first demo site)."""
    if site_id:
        return acc.site(site_id)
    if acc.user.role == "demo":
        visible = acc.visible()
        if not visible:
            raise HTTPException(404, "Site not found")
        return visible[0]
    return state["sites"].manual_site(acc.user.id)


def _write_site(acc: Access, site_id: str | None) -> Site:
    if acc.user.role == "demo":
        raise HTTPException(403, "Not allowed for this account")
    return acc.writable(site_id) if site_id else state["sites"].manual_site(acc.user.id)


# ---- baselines and ingest --------------------------------------------------------------------------

def _baseline(site_id: str) -> Baseline | None:
    return state["pipeline"].baseline(site_id)


def _baseline_info(site_id: str) -> dict:
    b, site = _baseline(site_id), state["sites"].get(site_id)
    info = {"site_id": site_id, "state": site.baseline_state if site else "learning"}
    return {**info, "learned": False} if b is None else {**info, "learned": True, **b.summary()}


def _learn_text(site_id: str, text: str) -> dict:
    _, used, skipped = state["pipeline"].learn_text(site_id, text)
    return {**_baseline_info(site_id), "used": used, "skipped": skipped}


def _ingest_text(site_id: str, text: str) -> dict:
    lines = text.splitlines()
    result = state["pipeline"].process(state["sites"].get(site_id), lines, "upload")
    return {"site_id": site_id, "lines": len(lines), "parsed": result["parsed"], "alerts": result["alerts"],
            "new_alerts": result["alerts_created"], "updated_alerts": result["alerts_updated"]}


async def _read_upload(file: UploadFile) -> str:
    data = await file.read(settings.max_upload_bytes + 1)
    if len(data) > settings.max_upload_bytes:
        raise HTTPException(413, f"File larger than {settings.max_upload_bytes} bytes")
    return data.decode("utf-8", errors="replace")


def stream_limit_key(user: User, ip: str) -> str:
    """What the per-user stream limit counts by. Every public demo visitor shares one account, so demo
    streams are counted per visitor IP; otherwise one visitor's tabs could take live updates from everyone."""
    return f"demo-ip:{limit_key(ip)}" if user.role == "demo" else user.id


@app.get("/api/stream")
async def stream(request: Request, site_id: str | None = None, acc: Access = Depends(get_access)):
    """Server-Sent Events: alert.created, alert.updated and site.seen for the sites this user may see."""
    if site_id:
        await run_in_threadpool(acc.site, site_id)  # 404 when not visible
        ids: set[str] | None = {site_id}
    elif acc.user.role == "admin":
        ids = None  # every site, including ones created after subscribing
    else:
        ids = set(await run_in_threadpool(acc.visible_ids))
    try:
        sub = state["bus"].subscribe(ids, stream_limit_key(acc.user, client_ip(request)))
    except TooManyStreams:
        raise HTTPException(429, "Too many open live streams") from None
    token = request.cookies.get(SESSION_COOKIE, "")

    async def session_valid() -> bool:
        user = await run_in_threadpool(state["accounts"].user_for_session, token)
        return user is not None and user.id == acc.user.id

    return StreamingResponse(event_stream(sub, session_valid, request.is_disconnected),
                             media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


_provider_check: dict = {"at": float("-inf"), "ok": None}


@app.get("/api/health")
def health():
    # Public: process, database, knowledge base, and only which provider (never its error text or model, and
    # its reachability is checked at most once a minute: each check is a call to a paid API).
    provider = state["provider"]
    info = {"name": provider.name if provider else "offline"}
    if hasattr(provider, "available"):
        now = time.monotonic()
        if now - _provider_check["at"] > PROVIDER_CHECK_S:
            _provider_check.update(at=now, ok=bool(provider.available()))
        info["available"] = _provider_check["ok"]
    elif state["provider_error"]:
        info["available"] = False
    db_ok = state["db"].ping()
    body = {"status": "ok" if db_ok else "degraded", "provider": info, "knowledge_base": state["kb"].status(),
            "database": {"backend": state["db"].dialect, "ok": db_ok}}
    # 503 tells the host's health check (and an uptime pinger) that ThreatLens can't store alerts right now.
    return body if db_ok else JSONResponse(body, status_code=503)


@app.get("/api/status")
def status(user: User = Depends(require_role("admin"))):
    """For the admin: is every agent sending, are notifications going out, is the database filling up."""
    maintenance, sites, accounts = state["maintenance"], state["sites"], state["accounts"]
    silent = {s.id for s in maintenance.silent_sites(alerting=False)}
    owners = {u.id: u.username for u in accounts.list()}
    site_rows = [{
        "id": s.id, "name": s.name, "owner": owners.get(s.owner_id or ""), "is_demo": s.is_demo,
        "has_key": s.key_prefix is not None, "last_seen_at": s.last_seen_at, "lines_received": s.lines_received,
        "lines_per_min": maintenance.lines_per_min(s.id), "dropped_lines": s.dropped_lines,
        "agent_version": s.agent_version, "baseline_state": s.baseline_state, "silent": s.id in silent,
    } for s in sites.all()]
    since = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(timespec="seconds")
    counts = dict(state["db"].fetchall(
        "SELECT status, COUNT(*) FROM notifications WHERE created_at >= ? GROUP BY status", (since,)))
    size = state["db"].size_bytes()
    quota = int(settings.db_quota_mb * 1024 * 1024)
    return {
        "sites": site_rows,
        "notifications": {"queue": state["notifier"].queue.qsize(), "sent_24h": int(counts.get("sent", 0)),
                          "failed_24h": int(counts.get("failed", 0))},
        "database": {"backend": state["db"].dialect, "bytes": size, "quota_bytes": quota,
                     "warning": size is not None and quota > 0 and size > 0.8 * quota},
        "cleanup": maintenance.last_cleanup,
        "streams": state["bus"].count(),
    }


@app.post("/api/ingest")
async def ingest(file: UploadFile, site_id: str | None = None, acc: Access = Depends(get_access)):
    site = _write_site(acc, site_id)
    text = await _read_upload(file)
    return await run_in_threadpool(_ingest_text, site.id, text)  # detection and the site lock: off the event loop


@app.post("/api/ingest/sample")
def ingest_sample(site_id: str | None = None, acc: Access = Depends(get_access)):
    site = _write_site(acc, site_id)
    if _baseline(site.id) is None:  # demo: learn the shop's normal week first, as a real deployment would
        _learn_text(site.id, SAMPLE_NORMAL.read_text(encoding="utf-8"))
    return _ingest_text(site.id, SAMPLE_LOG.read_text(encoding="utf-8"))


# ---- the agent API (site key, not a session) ----------------------------------------------------------

class IngestBatch(BaseModel):
    lines: list[str]
    dropped: int = Field(default=0, ge=0, le=10**12)
    agent: str | None = Field(default=None, max_length=64)


_BAD_KEY = JSONResponse({"detail": "Invalid site key"}, status_code=401, headers={"WWW-Authenticate": "Bearer"})


async def _read_body(request: Request) -> bytes:
    """The request body, refusing (413) one over the size limit, or that inflates past the limit when gzipped,
    without ever holding more than the limit in memory."""
    limit = settings.ingest_max_body
    if int(request.headers.get("content-length") or 0) > limit:
        raise HTTPException(413, "Batch too large")
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > limit:
            raise HTTPException(413, "Batch too large")
    encoding = request.headers.get("content-encoding", "identity").lower()
    if encoding == "identity":
        return bytes(body)
    if encoding != "gzip":
        raise HTTPException(415, "Use gzip or no Content-Encoding")
    inflater, out = zlib.decompressobj(16 + zlib.MAX_WBITS), bytearray()
    try:
        data = bytes(body)
        while data and not inflater.eof:
            out += inflater.decompress(data, settings.ingest_max_inflated + 1 - len(out))
            if len(out) > settings.ingest_max_inflated:
                raise HTTPException(413, "Batch too large when decompressed")
            data = inflater.unconsumed_tail
    except zlib.error:
        raise HTTPException(422, "Body is not valid gzip") from None
    return bytes(out)


@app.post("/api/v1/ingest")
async def agent_ingest(request: Request):
    """Log lines from the ThreatLens agent (or any shipper): `Authorization: Bearer <site key>`, JSON body
    `{"lines": [...], "dropped": 0, "agent": "name/version"}`, optionally gzip-compressed."""
    auth = request.headers.get("authorization", "")
    site = state["sites"].site_for_key(auth[7:].strip()) if auth[:7].lower() == "bearer " else None
    if site is None:
        return _BAD_KEY
    if _limited(site.id, "ingest", settings.ingest_batches_per_min):
        return JSONResponse({"detail": "Too many batches for this site, slow down."}, status_code=429)
    raw = await _read_body(request)
    try:
        batch = IngestBatch.model_validate_json(raw)
    except ValueError:
        raise HTTPException(422, "Body must be JSON: {\"lines\": [string, ...], \"dropped\": int, \"agent\": string}") from None
    if len(batch.lines) > settings.ingest_max_lines:
        raise HTTPException(413, f"At most {settings.ingest_max_lines} lines per batch")
    lines = [line[: settings.max_line_chars] for line in batch.lines]
    result = await run_in_threadpool(state["pipeline"].process, site, lines, "agent")
    await run_in_threadpool(state["sites"].record_contact, site.id, len(lines), batch.dropped, batch.agent)
    await run_in_threadpool(state["maintenance"].agent_back, site.id)
    state["maintenance"].record_lines(site.id, len(lines))
    seen = await run_in_threadpool(state["sites"].get, site.id)
    state["bus"].publish(site.id, "site.seen", {
        "site_id": seen.id, "last_seen_at": seen.last_seen_at, "lines_received": seen.lines_received,
        "dropped_lines": seen.dropped_lines, "agent_version": seen.agent_version})
    return result


@app.get("/api/baseline")
def get_baseline(site_id: str | None = None, acc: Access = Depends(get_access)):
    if not site_id and acc.user.role != "demo":  # a read never creates the manual-upload site
        manual = state["sites"].find_manual(acc.user.id)
        if manual is None:
            return {"site_id": None, "state": "learning", "learned": False}
        return _baseline_info(manual.id)
    return _baseline_info(_read_site(acc, site_id).id)


@app.post("/api/baseline")
async def learn_from_upload(file: UploadFile, site_id: str | None = None, acc: Access = Depends(get_access)):
    """Learn normal traffic from a log (attacks and error responses in it are left out)."""
    site = _write_site(acc, site_id)
    text = await _read_upload(file)
    return await run_in_threadpool(_learn_text, site.id, text)


@app.delete("/api/baseline")
def reset_baseline(site_id: str | None = None, acc: Access = Depends(get_access)):
    site = _write_site(acc, site_id)
    state["pipeline"].relearn(site.id)  # an agent site starts learning again; an upload makes it active
    return _baseline_info(site.id)


# ---- alerts ----------------------------------------------------------------------------------------

@app.get("/api/alerts", response_model=list[Alert])
def list_alerts(site_id: str | None = None, acc: Access = Depends(get_access)):
    return state["store"].list([acc.site(site_id).id] if site_id else acc.visible_ids())


@app.delete("/api/alerts")
def clear_alerts(site_id: str, acc: Access = Depends(get_access)):
    state["store"].clear(acc.writable(site_id).id)
    return {"cleared": True}


def _alert(alert_id: str, acc: Access) -> Alert:
    alert = state["store"].get(alert_id, acc.visible_ids())
    if alert is None:
        raise HTTPException(404, "Alert not found")
    return alert


@app.get("/api/alerts/{alert_id}")
def get_alert(alert_id: str, acc: Access = Depends(get_access)):
    alert = _alert(alert_id, acc)
    # notify: "sent" | "failed" | "suppressed" | "dropped" | None, so a broken webhook is visible
    return {**alert.model_dump(mode="json"), "notify": state["notifier"].status(alert.id)}


# ---- notification channels -------------------------------------------------------------------------

NotifyKind = Literal["discord", "slack", "email"]


class ChannelIn(BaseModel):
    target: str = Field(max_length=500)


def _email_available() -> bool:
    return bool(settings.smtp_host and settings.smtp_from)


@app.get("/api/notify")
def list_channels(user: User = Depends(require_role("owner", "admin"))):
    body = {"channels": state["channels"].list(user.id), "email_available": _email_available(),
            "secret_key_set": bool(settings.secret_key)}
    if user.role == "admin":  # used for the admin's own sites when a kind isn't set here
        body["env_defaults"] = [k for k, v in (("discord", settings.notify_discord_webhook),
                                               ("slack", settings.notify_slack_webhook),
                                               ("email", settings.notify_email_to if _email_available() else None)) if v]
    return body


@app.put("/api/notify/{kind}")
def set_channel(kind: NotifyKind, body: ChannelIn, user: User = Depends(require_role("owner", "admin"))):
    if kind == "email" and not _email_available():
        raise HTTPException(400, "Email isn't configured on this server (SMTP_HOST, SMTP_FROM)")
    try:
        state["channels"].set(user.id, kind, body.target)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None  # messages never contain the target
    return list_channels(user)


@app.delete("/api/notify/{kind}")
def delete_channel(kind: NotifyKind, user: User = Depends(require_role("owner", "admin"))):
    state["channels"].delete(user.id, kind)
    return list_channels(user)


@app.post("/api/notify/{kind}/test")
def test_channel(kind: NotifyKind, user: User = Depends(require_role("owner", "admin"))):
    """Send one test message now (one attempt). The answer says only whether it worked, never the target."""
    if _limited(user.id, "notify-test", 5):  # each test is a real message: don't let it become a mail cannon
        raise HTTPException(429, "Too many test messages, try again in a minute.")
    target = state["channels"].targets(user.id).get(kind)
    if target is None:
        raise HTTPException(404, f"No {kind} channel set")
    try:
        state["notifier"].deliver(kind, target, notify_messages.test(kind, user.username))
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": safe_error(exc)}
    return {"ok": True}


@app.post("/api/alerts/{alert_id}/triage", response_model=Alert)
def triage_alert(alert_id: str, acc: Access = Depends(get_access)):
    alert = _alert(alert_id, acc)
    if acc.user.role == "demo":  # everyone shares the demo login, so the budget is global, not per IP
        now = time.monotonic()
        while _demo_triage and now - _demo_triage[0] > 3600:
            _demo_triage.popleft()
        if len(_demo_triage) >= settings.demo_triage_per_hour:
            raise HTTPException(429, "The public demo's AI triage budget is used up for this hour.")
        _demo_triage.append(now)
    alert.triage = triage(alert, state["kb"], state["provider"])
    if alert.status == "new":
        alert.status = "triaged"
    state["store"].save(alert)
    return alert


class Decision(BaseModel):
    decision: Literal["confirmed", "false_positive"]


@app.post("/api/alerts/{alert_id}/decision", response_model=Alert)
def decide(alert_id: str, body: Decision, acc: Access = Depends(get_access)):
    """Human-in-the-loop (OWASP LLM06): only an analyst closes an alert."""
    alert = _alert(alert_id, acc)
    alert.status = body.decision
    state["store"].save(alert)
    return alert


# ---- knowledge base and evaluation -----------------------------------------------------------------

@app.get("/api/kb/search")
def kb_search(q: str, k: int = 5, _: User = Depends(current_user)):
    k = max(1, min(k, 10))
    return [{"id": h.doc["id"], "title": h.doc["title"], "source": h.doc["source"], "text": h.doc["text"],
             "score": h.score, "bm25_rank": h.bm25_rank, "dense_rank": h.dense_rank}
            for h in state["kb"].search(q[:500], k)]


@app.get("/api/kb/{doc_id}")
def kb_doc(doc_id: str, _: User = Depends(current_user)):
    doc = state["kb"].get(doc_id)
    if doc is None:
        raise HTTPException(404, "Document not found")
    return doc


@app.get("/api/metrics")
def metrics(_: User = Depends(current_user)):
    if not EVAL_RESULTS.exists():
        return {"available": False}
    out = {"available": True, **json.loads(EVAL_RESULTS.read_text(encoding="utf-8"))}
    if EXTERNAL_RESULTS.exists():
        external = json.loads(EXTERNAL_RESULTS.read_text(encoding="utf-8"))
        for mode in ("url_only", "url_and_body"):  # examples are long; the UI only needs numbers
            external.get("csic2010", {}).get(mode, {}).pop("false_positive_examples", None)
        out["external"] = external
    if ML_RESULTS.exists():
        out["ml"] = json.loads(ML_RESULTS.read_text(encoding="utf-8"))
    return out


@app.api_route("/api/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"], include_in_schema=False)
def api_not_found(path: str):
    raise HTTPException(404, "Not found")


if FRONTEND_DIST.exists():
    app.mount("/assets", StaticFiles(directory=FRONTEND_DIST / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        return FileResponse(FRONTEND_DIST / "index.html")
