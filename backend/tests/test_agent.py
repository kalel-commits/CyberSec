"""The log agent (agent/threatlens_agent.py): following files, batching, failures, redaction."""
from __future__ import annotations

import gzip
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "agent"))

import threatlens_agent as ta  # noqa: E402

LINE = '192.0.2.{i} - - [20/Dec/2026:10:00:00 +0000] "GET /p?id={i} HTTP/1.1" 200 10 "-" "Mozilla/5.0"'


def lines(n: int, start: int = 0) -> str:
    return "".join(LINE.format(i=i) + "\n" for i in range(start, start + n))


class Recorder:
    """A fake sender: records bodies and answers with the statuses it is given (then 200)."""

    def __init__(self, *statuses: int):
        self.bodies: list[dict] = []
        self.statuses = list(statuses)

    def __call__(self, body: dict) -> int:
        status = self.statuses.pop(0) if self.statuses else 200
        if status == 200:
            self.bodies.append(body)
        return status

    @property
    def sent(self) -> list[str]:
        return [line for b in self.bodies for line in b["lines"]]


@pytest.fixture
def log(tmp_path):
    path = tmp_path / "access.log"
    path.write_text(lines(3), encoding="utf-8")
    return path


def make(log, tmp_path, sender, **kw):
    return ta.Agent([str(log)], sender, str(tmp_path / "state.json"), **kw)


def append(path: Path, text: str, mode: str = "a") -> None:
    with open(path, mode, encoding="utf-8", newline="") as f:
        f.write(text)


def test_starts_at_end_unless_from_start(log, tmp_path):
    rec = Recorder()
    agent = make(log, tmp_path, rec)
    agent.step(0)
    append(log, lines(2, 10))
    agent.step(10)
    assert rec.sent == [LINE.format(i=10), LINE.format(i=11)]
    rec2 = Recorder()
    agent2 = ta.Agent([str(log)], rec2, str(tmp_path / "other.json"), from_start=True)
    agent2.step(10)
    assert len(rec2.sent) == 5


def test_partial_line_waits_for_newline(log, tmp_path):
    rec = Recorder()
    agent = make(log, tmp_path, rec)
    agent.step(0)
    append(log, LINE.format(i=7)[:20])
    agent.step(10)
    assert rec.sent == []
    append(log, LINE.format(i=7)[20:] + "\n")
    agent.step(20)
    assert rec.sent == [LINE.format(i=7)]


def test_rotation_reads_rest_of_old_file(log, tmp_path):
    rec = Recorder()
    agent = make(log, tmp_path, rec)
    agent.step(0)
    append(log, lines(2, 20))          # written to the old file...
    os.replace(log, tmp_path / "access.log.1")  # ...then rotated before the agent read them
    append(log, lines(1, 30), "w")
    agent.step(10)
    agent.step(20)
    assert rec.sent == [LINE.format(i=20), LINE.format(i=21), LINE.format(i=30)]


def test_truncation_restarts_at_zero(log, tmp_path):
    rec = Recorder()
    agent = make(log, tmp_path, rec)
    agent.step(0)
    append(log, lines(1, 40), "w")  # copytruncate-style: same file, shorter
    agent.step(10)
    assert rec.sent == [LINE.format(i=40)]


def test_restart_resumes_from_state(log, tmp_path):
    rec = Recorder()
    agent = make(log, tmp_path, rec)
    agent.step(0)
    append(log, lines(2, 50))
    agent.step(10)
    append(log, lines(2, 60))
    down = Recorder(0, 0, 0)  # read but never sent before the "crash"
    crashed = make(log, tmp_path, down)
    crashed.step(20)
    assert down.sent == []
    rec3 = Recorder()
    restarted = make(log, tmp_path, rec3)
    restarted.step(30)
    assert rec3.sent == [LINE.format(i=60), LINE.format(i=61)]  # nothing lost, nothing repeated


def test_batches_by_size_and_interval(log, tmp_path):
    rec = Recorder()
    agent = make(log, tmp_path, rec)
    agent.step(0)
    append(log, lines(1200, 100))
    agent.step(0.5)
    assert [len(b["lines"]) for b in rec.bodies] == [500, 500]  # full batches go at once
    agent.step(1)
    assert len(rec.bodies) == 2  # the 200 left wait for the interval
    agent.step(6)
    assert [len(b["lines"]) for b in rec.bodies] == [500, 500, 200]
    assert all(b["agent"] == f"threatlens-agent/{ta.VERSION}" for b in rec.bodies)


def test_heartbeat_after_60s_idle(log, tmp_path):
    rec = Recorder()
    agent = make(log, tmp_path, rec)
    agent.step(0)
    agent.step(30)
    assert rec.bodies == []
    agent.step(61)
    assert rec.bodies == [{"lines": [], "dropped": 0, "agent": f"threatlens-agent/{ta.VERSION}"}]
    agent.step(90)
    assert len(rec.bodies) == 1


def test_backoff_and_buffer_cap(log, tmp_path):
    rec = Recorder(*([0] * 8))
    agent = make(log, tmp_path, rec, buffer_max=1000)
    agent.step(0)
    append(log, lines(600, 1000))
    t, waits = 0.0, []
    for _ in range(8):
        t = max(t + 0.5, agent.backoff_until)
        before = agent.backoff_until
        agent.step(t)
        waits.append(round(agent.backoff_until - t))
    assert waits[:7] == [1, 2, 4, 8, 16, 32, 60]
    assert agent.dropped == 0 and len(agent.buffer) == 600
    append(log, lines(700, 5000))  # 1,300 lines waiting > cap of 1,000: the oldest 300 go
    agent.step(agent.backoff_until)
    assert len(rec.sent) == 1000 and rec.sent[0] == LINE.format(i=1300)
    assert rec.bodies[0]["dropped"] == 300 and agent.dropped == 0
    del before


def test_401_keeps_retrying_slowly(log, tmp_path, caplog):
    rec = Recorder(401, 401)
    agent = make(log, tmp_path, rec)
    agent.step(0)
    append(log, lines(1, 9))
    agent.step(10)
    assert agent.backoff_until - 10 == 60
    agent.step(70)
    assert sum("key rejected" in r.message for r in caplog.records) == 1
    agent.step(130)
    assert rec.sent == [LINE.format(i=9)]


def test_bad_bytes_and_long_lines(log, tmp_path):
    rec = Recorder()
    agent = make(log, tmp_path, rec)
    agent.step(0)
    with open(log, "ab") as f:
        f.write(b"\xff\xfe bad bytes\n" + b"a" * 5000 + b"\n")
    agent.step(10)
    assert rec.sent[0] == "�� bad bytes" and len(rec.sent[1]) == 2000


def test_redacts_before_sending(log, tmp_path):
    rec = Recorder()
    agent = make(log, tmp_path, rec)
    agent.step(0)
    append(log, '192.0.2.1 - - [20/Dec/2026:10:00:00 +0000] "GET /login?user=bob&password=hunter2secret HTTP/1.1" 200 1 "-" "x"\n')
    agent.step(10)
    assert "hunter2secret" not in json.dumps(rec.bodies) and "password=[REDACTED]" in rec.sent[0]


def test_redaction_rules_match_server():
    from threatlens.guard import redact as server
    assert [(n, p.pattern, r) for n, p, r in ta._RULES] == [(n, p.pattern, r) for n, p, r in server._RULES]


def test_refuses_plain_http(tmp_path):
    assert ta.main(["--url", "http://example.com", "--key", "tl_x", "--file", "x.log", "--once"]) == 2
    assert ta.check_url("http://localhost:8000", allow_http=False) is None
    assert ta.check_url("http://threatlens:8000", allow_http=True) is None
    assert ta.check_url("https://example.com", allow_http=False) is None
    assert "https" in ta.check_url("http://example.com", allow_http=False)


def test_key_never_logged(log, tmp_path, caplog):
    import logging
    caplog.set_level(logging.DEBUG)
    ta.main(["--url", "https://127.0.0.1:9", "--key", "tl_supersecretkeyvalue", "--file", str(log),
             "--state", str(tmp_path / "s.json"), "--once", "--from-start"])
    assert "supersecretkeyvalue" not in caplog.text


def test_http_sender_gzip_and_header():
    received = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            received.update(auth=self.headers["Authorization"], enc=self.headers["Content-Encoding"],
                            body=json.loads(gzip.decompress(raw)))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.handle_request, daemon=True)
    thread.start()
    status = ta.HttpSender(f"http://127.0.0.1:{server.server_port}", "tl_abc")({"lines": ["x"], "dropped": 0, "agent": "a"})
    thread.join(5)
    server.server_close()
    assert status == 200 and received == {"auth": "Bearer tl_abc", "enc": "gzip",
                                          "body": {"lines": ["x"], "dropped": 0, "agent": "a"}}
    assert ta.HttpSender("http://127.0.0.1:9", "tl_abc", timeout=2)({"lines": []}) == 0  # nothing listening


def test_agent_against_real_api(log, tmp_path, monkeypatch):
    import importlib

    from fastapi.testclient import TestClient
    monkeypatch.setenv("THREATLENS_DATA", str(tmp_path / "data"))
    for k in ("DATABASE_URL", "ADMIN_USERNAME", "ADMIN_PASSWORD", "DEMO_USERNAME", "DEMO_PASSWORD"):
        monkeypatch.delenv(k, raising=False)
    import threatlens.api as api
    import threatlens.config as config
    importlib.reload(config)
    importlib.reload(api)
    with TestClient(api.app) as client:
        owner = api.state["accounts"].create_user("alice", "alice-password-1", "owner")
        site, key = api.state["sites"].create(owner.id, "Shop")

        def send(body: dict) -> int:
            return client.post("/api/v1/ingest", content=gzip.compress(json.dumps(body).encode()),
                               headers={"Authorization": f"Bearer {key}", "Content-Encoding": "gzip",
                                        "Content-Type": "application/json"}).status_code
        agent = make(log, tmp_path, send)
        agent.step(0)
        append(log, '203.0.113.5 - - [20/Dec/2026:10:00:00 +0000] "GET /p?id=1%27%20UNION%20SELECT%20pass%20FROM%20users-- HTTP/1.1" 200 1 "-" "x"\n')
        agent.step(10)
        assert [a.rule_id for a in api.state["store"].list([site.id])] == ["WEB-SQLI"]
        assert api.state["sites"].get(site.id).agent_version == f"threatlens-agent/{ta.VERSION}"


def test_service_unit_is_hardened():
    unit = (REPO / "agent" / "threatlens-agent.service").read_text(encoding="utf-8")
    for directive in ("User=threatlens", "Group=adm", "EnvironmentFile=/etc/threatlens-agent.env", "Restart=always",
                      "NoNewPrivileges=yes", "ProtectSystem=strict", "ReadWritePaths=/var/lib/threatlens-agent",
                      "ProtectHome=yes", "PrivateTmp=yes", "MemoryMax=128M", "CPUQuota=20%", "Nice=10"):
        assert directive in unit, directive
    [exec_line] = [line for line in unit.splitlines() if line.startswith("ExecStart=")]
    assert "--key" not in exec_line and "tl_" not in exec_line
