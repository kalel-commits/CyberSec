"""HTTP API. Run with:  uvicorn threatlens.api:app --reload  (from backend/)."""
from __future__ import annotations

import json
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from typing import Literal

from fastapi import FastAPI, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .config import BACKEND_DIR, REPO_DIR, settings
from .db import Database, database_url, migrate
from .detect.owasp_rules import detect, learn_baseline
from .ingest.parser import parse_lines
from .llm.providers import LLMError, get_provider
from .models import Alert
from .pipeline import triage
from .rag.index import KnowledgeBase
from .store import AlertStore, BaselineStore, import_legacy_baseline

SAMPLE_LOG = REPO_DIR / "data" / "samples" / "access.log"
SAMPLE_NORMAL = REPO_DIR / "data" / "samples" / "normal_traffic.log"
EVAL_RESULTS = BACKEND_DIR / "eval" / "results.json"
EXTERNAL_RESULTS = BACKEND_DIR / "eval" / "results_external.json"
ML_RESULTS = BACKEND_DIR / "eval" / "results_ml.json"
FRONTEND_DIST = REPO_DIR / "frontend" / "dist"

state: dict = {}


@asynccontextmanager
async def lifespan(_: FastAPI):
    state["kb"] = KnowledgeBase.load()
    # Fails start-up with a DatabaseError (password redacted) if the database can't be reached.
    db = Database(database_url(settings), settings.db_pool_max)
    migrate(db)
    state["db"] = db
    state["store"] = AlertStore(db)
    state["baselines"] = BaselineStore(db)
    import_legacy_baseline(settings.data_dir / "baseline.json", state["baselines"])
    state["baseline"] = state["baselines"].get()
    state["provider_error"] = None
    try:
        state["provider"] = get_provider()
    except (LLMError, ImportError) as exc:  # e.g. LLM_PROVIDER=grok without XAI_API_KEY
        state["provider"], state["provider_error"] = None, str(exc)
    yield
    db.close()


app = FastAPI(title="ThreatLens", version="0.1.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"], allow_methods=["*"], allow_headers=["*"])

# OWASP LLM10 Unbounded Consumption: per-client sliding-window limits.
_hits: dict[tuple[str, str], deque[float]] = defaultdict(deque)


def _limited(client: str, bucket: str, per_min: int) -> bool:
    now, window = time.monotonic(), _hits[(client, bucket)]
    while window and now - window[0] > 60:
        window.popleft()
    if len(window) >= per_min:
        return True
    window.append(now)
    return False


@app.middleware("http")
async def rate_limit(request: Request, call_next):
    if request.url.path.startswith("/api/"):
        client = request.client.host if request.client else "unknown"
        is_triage = request.url.path.endswith("/triage")
        limit = settings.triage_rate_limit_per_min if is_triage else settings.rate_limit_per_min
        if _limited(client, "triage" if is_triage else "api", limit):
            return JSONResponse({"detail": "Rate limit exceeded, try again in a minute."}, status_code=429)
    return await call_next(request)


def _baseline_info() -> dict:
    b = state.get("baseline")
    return {"learned": False} if b is None else {"learned": True, **b.summary()}


def _learn_text(text: str) -> dict:
    baseline, used, skipped = learn_baseline(list(parse_lines(text.splitlines())), state.get("baseline"))
    state["baselines"].save(baseline)
    state["baseline"] = baseline
    return {**_baseline_info(), "used": used, "skipped": skipped}


def _ingest_text(text: str) -> dict:
    events = list(parse_lines(text.splitlines()))
    alerts = detect(events, max_evidence=settings.max_evidence_lines, baseline=state.get("baseline"))
    added = state["store"].upsert_many(alerts)
    return {"lines": len(text.splitlines()), "parsed": len(events), "alerts": len(alerts), "new_alerts": added}


@app.get("/api/health")
def health():
    provider = state["provider"]
    info = {"name": provider.name, "model": provider.model} if provider else {"name": "offline", "model": "rules+retrieval"}
    if hasattr(provider, "available"):
        info["available"] = provider.available()
    if state["provider_error"]:
        info["error"] = state["provider_error"]
    db_ok = state["db"].ping()
    body = {"status": "ok" if db_ok else "degraded", "provider": info, "knowledge_base": state["kb"].status(),
            "baseline": _baseline_info(), "database": {"backend": state["db"].dialect, "ok": db_ok}}
    # 503 tells the host's health check (and an uptime pinger) that ThreatLens can't store alerts right now.
    return body if db_ok else JSONResponse(body, status_code=503)


@app.post("/api/ingest")
async def ingest(file: UploadFile):
    data = await file.read(settings.max_upload_bytes + 1)
    if len(data) > settings.max_upload_bytes:
        raise HTTPException(413, f"File larger than {settings.max_upload_bytes} bytes")
    return _ingest_text(data.decode("utf-8", errors="replace"))


@app.post("/api/ingest/sample")
def ingest_sample():
    if state.get("baseline") is None:  # demo: learn the shop's normal week first, as a real deployment would
        _learn_text(SAMPLE_NORMAL.read_text(encoding="utf-8"))
    return _ingest_text(SAMPLE_LOG.read_text(encoding="utf-8"))


@app.get("/api/baseline")
def get_baseline():
    return _baseline_info()


@app.post("/api/baseline")
async def learn_from_upload(file: UploadFile):
    """Learn normal traffic from a log (attacks and error responses in it are left out)."""
    data = await file.read(settings.max_upload_bytes + 1)
    if len(data) > settings.max_upload_bytes:
        raise HTTPException(413, f"File larger than {settings.max_upload_bytes} bytes")
    return _learn_text(data.decode("utf-8", errors="replace"))


@app.delete("/api/baseline")
def reset_baseline():
    state["baseline"] = None
    state["baselines"].delete()
    return _baseline_info()


@app.get("/api/alerts", response_model=list[Alert])
def list_alerts():
    return state["store"].list()


@app.delete("/api/alerts")
def clear_alerts():
    state["store"].clear()
    return {"cleared": True}


@app.get("/api/alerts/{alert_id}", response_model=Alert)
def get_alert(alert_id: str):
    alert = state["store"].get(alert_id)
    if alert is None:
        raise HTTPException(404, "Alert not found")
    return alert


@app.post("/api/alerts/{alert_id}/triage", response_model=Alert)
def triage_alert(alert_id: str):
    alert = get_alert(alert_id)
    alert.triage = triage(alert, state["kb"], state["provider"])
    if alert.status == "new":
        alert.status = "triaged"
    state["store"].save(alert)
    return alert


class Decision(BaseModel):
    decision: Literal["confirmed", "false_positive"]


@app.post("/api/alerts/{alert_id}/decision", response_model=Alert)
def decide(alert_id: str, body: Decision):
    """Human-in-the-loop (OWASP LLM06): only an analyst closes an alert."""
    alert = get_alert(alert_id)
    alert.status = body.decision
    state["store"].save(alert)
    return alert


@app.get("/api/kb/search")
def kb_search(q: str, k: int = 5):
    k = max(1, min(k, 10))
    return [{"id": h.doc["id"], "title": h.doc["title"], "source": h.doc["source"], "text": h.doc["text"],
             "score": h.score, "bm25_rank": h.bm25_rank, "dense_rank": h.dense_rank}
            for h in state["kb"].search(q[:500], k)]


@app.get("/api/kb/{doc_id}")
def kb_doc(doc_id: str):
    doc = state["kb"].get(doc_id)
    if doc is None:
        raise HTTPException(404, "Document not found")
    return doc


@app.get("/api/metrics")
def metrics():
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


if FRONTEND_DIST.exists():
    app.mount("/assets", StaticFiles(directory=FRONTEND_DIST / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        return FileResponse(FRONTEND_DIST / "index.html")
