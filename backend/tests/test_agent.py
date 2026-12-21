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
    append(log, lines(3, 100))
    agent.step(1)
    assert rec.bodies == []  # under 500 lines: wait for the interval
    agent.step(6)
    assert [len(b["lines"]) for b in rec.bodies] == [3]
    append(log, lines(1200, 200))
    agent.step(6.5)
    assert [len(b["lines"]) for b in rec.bodies] == [3, 1200]  # 500+ waiting: send at once, in one batch
    assert all(b["agent"] == f"threatlens-agent/{ta.VERSION}" for b in rec.bodies)


def test_backlog_uses_big_batches(log, tmp_path):
    rec = Recorder()
    agent = make(log, tmp_path, rec)
    agent.step(0)
    append(log, lines(12000, 100))
    for t in range(1, 6):
        agent.step(t)
    sizes = [len(b["lines"]) for b in rec.bodies]
    assert sum(sizes) == 12000 and max(sizes) <= ta.MAX_BATCH_LINES and len(sizes) <= 4
    assert all(len(json.dumps(b)) <= ta.MAX_BATCH_BYTES + 1000 for b in rec.bodies)
    assert rec.sent == [LINE.format(i=i) for i in range(100, 12100)]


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
        agent.step(t)
        waits.append(round(agent.backoff_until - t))
    assert waits[:7] == [1, 2, 4, 8, 16, 32, 60]
    append(log, lines(700, 5000))  # 1,300 lines waiting > 1,000 in memory: the rest stays in the file
    agent.step(agent.backoff_until)
    assert len(agent.buffer) <= 1000 and agent.dropped == 0
    for i in (1, 7, 14):
        agent.step(agent.backoff_until + i)
    assert rec.sent == [LINE.format(i=i) for i in range(1000, 1600)] + [LINE.format(i=i) for i in range(5000, 5700)]
    assert all(b["dropped"] == 0 for b in rec.bodies)


def test_429_honours_retry_after(log, tmp_path):
    rec = Recorder(429)
    rec.retry_after = 30
    agent = make(log, tmp_path, rec)
    agent.step(0)
    append(log, lines(1, 9))
    agent.step(10)
    assert agent.backoff_until == 40


def test_once_sends_files_bigger_than_a_read(log, tmp_path):
    append(log, lines(40000, 100))  # ~3.5 MB
    rec = Recorder()
    agent = ta.Agent([str(log)], rec, str(tmp_path / "s.json"), from_start=True)
    assert agent.flush(0) is True
    assert len(rec.sent) == 40003


def test_rotation_with_more_than_a_read_unread(log, tmp_path):
    rec = Recorder()
    agent = make(log, tmp_path, rec)
    agent.step(0)
    append(log, lines(30000, 100))  # ~2.6 MB unread when the file is rotated
    os.replace(log, tmp_path / "access.log.1")
    append(log, lines(2, 90000), "w")
    for t in range(1, 10):
        agent.step(t)
    assert sorted(rec.sent) == sorted([LINE.format(i=i) for i in range(100, 30100)] + [LINE.format(i=90000), LINE.format(i=90001)])


def test_lines_written_to_the_old_file_after_rotation(log, tmp_path):
    """nginx keeps writing to the renamed file until it reopens its logs."""
    rec = Recorder()
    agent = make(log, tmp_path, rec)
    agent.step(0)
    os.replace(log, tmp_path / "access.log.1")
    append(log, lines(1, 70), "w")
    agent.step(10)
    append(tmp_path / "access.log.1", lines(2, 60))
    agent.step(20)
    assert sorted(rec.sent) == sorted([LINE.format(i=70), LINE.format(i=60), LINE.format(i=61)])
    agent.step(60)
    agent.step(95)
    assert all(f.old is None for f in agent.followers)  # quiet for 30 s: the old file is let go


def test_restart_before_first_send_loses_nothing(log, tmp_path):
    down = Recorder(0, 0, 0)
    first = make(log, tmp_path, down)
    first.step(0)
    append(log, lines(2, 80))
    first.step(10)
    assert down.sent == []
    rec = Recorder()
    second = make(log, tmp_path, rec)
    second.step(20)
    assert rec.sent == [LINE.format(i=80), LINE.format(i=81)]


def test_copytruncate_regrowth_is_detected(log, tmp_path):
    rec = Recorder()
    agent = make(log, tmp_path, rec)
    agent.step(0)
    append(log, lines(10, 300), "w")  # truncated, then refilled past the old offset before the next read
    agent.step(10)
    assert rec.sent == [LINE.format(i=i) for i in range(300, 310)]


def test_giant_line_is_sent_once(log, tmp_path):
    rec = Recorder()
    agent = make(log, tmp_path, rec)
    agent.step(0)
    with open(log, "ab") as f:
        f.write(b"x" * (ta.READ_CHUNK + 5000) + b"\n" + LINE.format(i=5).encode() + b"\n")
    for t in (10, 20, 30):
        agent.step(t)
    assert rec.sent == ["x" * 2000, LINE.format(i=5)]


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


@pytest.mark.parametrize("raw", [
    "GET /login?new_password=hunter2secret HTTP/1.1", "GET /u?user[password]=hunter2secret&x=1",
    "GET /a?currentPassword=hunter2secret", "GET /t?refresh_token=hunter2secret",
    "GET /s3?X-Amz-Signature=hunter2secret", "GET /r?next=%2Flogin%3Fpassword%3Dhunter2secret%26a%3D1",
    "GET /k?api_key=hunter2secret",
])
def test_redaction_catches_prefixed_names(raw):
    from threatlens.guard.redact import redact
    assert "hunter2secret" not in ta.redact_line(raw) and "hunter2secret" not in redact(raw)[0]


def test_redaction_leaves_ordinary_parameters():
    assert ta.redact_line("GET /p?author=bob&passengers=2&id=1") == "GET /p?author=bob&passengers=2&id=1"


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
    ta.main(["--url", "https://127.0.0.1:9", "--key", "tl_abcdsupersecretkeyvalue", "--file", str(log),
             "--state", str(tmp_path / "s.json"), "--once", "--from-start"])
    assert "abcd" not in caplog.text and "supersecret" not in caplog.text


def test_http_sender_gzip_and_header():
    received = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            received.update(auth=self.headers["Authorization"], enc=self.headers["Content-Encoding"],
                            body=json.loads(gzip.decompress(raw)))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"accepted": 1}')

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


def _serve(handler_cls, requests: int):
    server = HTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=lambda: [server.handle_request() for _ in range(requests)], daemon=True)
    thread.start()
    return server, thread


def test_redirect_is_not_followed():
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append(("POST", self.path))
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(301)
            self.send_header("Location", "/landing")
            self.end_headers()

        def do_GET(self):
            seen.append(("GET", self.path, self.headers.get("Authorization")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"<html>welcome</html>")

        def log_message(self, *args):
            pass

    server, thread = _serve(Handler, 1)
    sender = ta.HttpSender(f"http://127.0.0.1:{server.server_port}", "tl_secretkey", timeout=3)
    status = sender({"lines": ["x"], "dropped": 0, "agent": "a"})
    thread.join(5)
    server.server_close()
    assert status == 301 and seen == [("POST", "/api/v1/ingest")]


def test_a_2xx_that_is_not_threatlens_is_a_failure():
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"<html>parked domain</html>")

        def log_message(self, *args):
            pass

    server, thread = _serve(Handler, 1)
    status = ta.HttpSender(f"http://127.0.0.1:{server.server_port}", "tl_k", timeout=3)({"lines": ["x"]})
    thread.join(5)
    server.server_close()
    assert not 200 <= status < 300


def test_redirect_stops_sending_and_says_why(log, tmp_path, caplog):
    rec = Recorder(301, 301)
    agent = make(log, tmp_path, rec)
    agent.step(0)
    append(log, lines(1, 9))
    agent.step(10)
    agent.step(70)
    assert agent.backoff_until == 130 and sum("redirect" in r.message for r in caplog.records) == 1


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
