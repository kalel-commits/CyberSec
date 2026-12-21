"""The demo kit's attack script: every attack it sends is caught, and its shoppers raise nothing."""
from __future__ import annotations

import importlib.util
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from threatlens.auth import Accounts, Sites
from threatlens.db import Database, migrate
from threatlens.live import Pipeline
from threatlens.store import AlertStore, BaselineStore

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("demo_attack", ROOT / "demo" / "attack.py")
attack = importlib.util.module_from_spec(_spec)
sys.modules["demo_attack"] = attack  # dataclasses look their module up there
_spec.loader.exec_module(attack)


@pytest.fixture
def shop(tmp_path):
    db = Database(f"sqlite:///{tmp_path / 'demo.db'}")
    migrate(db)
    owner = Accounts(db).create_user("admin", "admin-password-123", "admin")
    sites = Sites(db)
    site = sites.create(owner.id, "Live demo shop")[0]
    store = AlertStore(db)
    pipeline = Pipeline(db, store, sites, BaselineStore(db))
    pipeline.learn_text(site.id, (ROOT / "data" / "samples" / "normal_traffic.log").read_text(encoding="utf-8"))
    yield pipeline, store, sites.get(site.id)
    db.close()


def replay(shop, plan) -> list:
    """Send the plan through ThreatLens as the demo Nginx would log it, in agent-sized batches."""
    pipeline, store, site = shop
    start = datetime(2026, 12, 21, 10, 0, tzinfo=timezone.utc)
    lines = [attack.as_log_line(req, start + timedelta(seconds=i / 3)) for i, req in enumerate(plan)]
    for i in range(0, len(lines), 50):
        pipeline.process(site, lines[i:i + 50], "agent", now=start.timestamp() + i / 3)
    return store.list([site.id])


def test_every_attack_is_detected(shop):
    alerts = replay(shop, attack.build_plan(seed=1))
    rules = {a.rule_id for a in alerts}
    assert {"WEB-SQLI", "WEB-XSS", "WEB-TRAVERSAL", "WEB-CMDI", "WEB-SSRF", "WEB-SCANNER", "WEB-SENSITIVE-FILE",
            "WEB-BRUTEFORCE", "ML-BASELINE"} <= rules
    (brute,) = [a for a in alerts if a.rule_id == "WEB-BRUTEFORCE"]
    assert brute.severity == "critical" and brute.title == "Brute force followed by successful login"
    plan = attack.build_plan(seed=1)
    (odd,) = [r.ip for r in plan if r.label == "anomaly"]
    assert any(a.rule_id == "ML-BASELINE" and a.src_ip == odd for a in alerts)  # no signature: the baseline's catch
    attackers = {r.ip for r in plan if r.label != "normal"}
    assert {a.src_ip for a in alerts if a.rule_id != "WEB-SCANNER"} <= attackers  # no shopper blamed


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_normal_browsing_raises_nothing(shop, seed):
    assert replay(shop, attack.build_plan(seed=seed, rounds=3, attacks=False)) == []


def test_plan_is_reproducible():
    assert attack.build_plan(seed=5) == attack.build_plan(seed=5)
    assert attack.build_plan(seed=5) != attack.build_plan(seed=6)


@pytest.mark.parametrize("seed", range(20))
def test_each_attacker_keeps_its_order(seed):
    plan = attack.build_plan(seed=seed)
    brute = [r for r in plan if r.label == "brute force"]
    assert [r.headers["X-Demo-Password"] for r in brute] == [f"guess{i}" for i in range(8)] + [attack.DEMO_PASSWORD]
    assert [r.path for r in plan if r.label == "secrets probe"] == ["/.env", "/.git/config"]


def test_setup_explains_a_rejected_admin_password(monkeypatch, capsys):
    """The admin password is set on the first start only: after an override in demo/.env, say what to do."""
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"status": "ok"}')

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self.send_response(401)
            self.end_headers()
            self.wfile.write(b'{"detail": "Wrong username or password"}')

        def log_message(self, *args):
            pass
    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    spec = importlib.util.spec_from_file_location("demo_setup", ROOT / "demo" / "setup.py")
    setup = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(setup)
    monkeypatch.setattr(setup, "URL", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setenv("ADMIN_USERNAME", "admin")
    monkeypatch.setenv("ADMIN_PASSWORD", "changed-later-password")
    try:
        with pytest.raises(SystemExit) as exc:
            setup.main()
    finally:
        server.shutdown()
    assert "first start" in str(exc.value) and "down -v" in str(exc.value)
