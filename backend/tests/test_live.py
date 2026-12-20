"""Live ingest: alerts that merge across batches, the agent API, correlation across batches, baseline learning."""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

import pytest

from threatlens.auth import Accounts, Sites
from threatlens.db import Database, migrate
from threatlens.detect.owasp_rules import detect
from threatlens.ingest.parser import parse_lines
from threatlens.live import merge_alert
from threatlens.models import Alert
from threatlens.store import AlertStore

TABLES = ("correlation_window", "sessions", "sites", "users", "alerts", "baselines", "schema_version")
T0 = datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc)


@pytest.fixture(params=["sqlite", "postgres"])
def db(request, tmp_path):
    if request.param == "sqlite":
        database = Database(f"sqlite:///{tmp_path / 'live.db'}")
    else:
        url = os.getenv("TEST_DATABASE_URL")
        if not url:
            pytest.skip("TEST_DATABASE_URL not set")
        database = Database(url)
        for table in TABLES:
            database.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
    migrate(database)
    yield database
    database.close()


@pytest.fixture
def site(db):
    owner = Accounts(db).create_user("alice", "alice-password-1", "owner")
    return Sites(db).create(owner.id, "Alice shop")[0]


def log(ip: str, path: str, status: int = 200, at: datetime = T0, method: str = "GET") -> str:
    stamp = at.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{stamp}] "{method} {path} HTTP/1.1" {status} 100 "-" "Mozilla/5.0"'


def alerts_for(lines: list[str]) -> list[Alert]:
    return detect(list(parse_lines(lines)))


SQLI = "/products?id=1%27%20UNION%20SELECT%20password%20FROM%20users--"


def make(rule="WEB-SQLI", severity="high", title="SQL injection attempt", status="new", count=1,
         evidence=("a",), statuses=(200,), first=T0, last=T0, details=(), alert_id="d1") -> Alert:
    return Alert(id=alert_id, rule_id=rule, title=title, owasp="A05:2025 Injection", attack=["T1190"],
                 severity=severity, src_ip="203.0.113.5", first_seen=first.isoformat(), last_seen=last.isoformat(),
                 count=count, evidence=list(evidence), statuses=list(statuses), details=list(details), status=status)


def test_merge_rules():
    old = make(count=3, evidence=[f"old{i}" for i in range(7)], statuses=[200], details=["x"], status="confirmed")
    new = make(count=2, evidence=["new1", "new2"], statuses=[500], severity="critical",
               title="SQL injection attempt (successful response)", last=T0 + timedelta(minutes=5), details=["y"],
               alert_id="d2")
    merged = merge_alert(old, new)
    assert merged.count == 5 and merged.evidence[-2:] == ["new1", "new2"] and len(merged.evidence) == 8
    assert merged.severity == "critical" and merged.title.endswith("(successful response)")
    assert merged.statuses == [200, 500] and merged.details == ["x", "y"]
    assert merged.status == "confirmed" and merged.last_seen == new.last_seen and merged.first_seen == old.first_seen
    assert merged.id == old.id
    lower = merge_alert(make(severity="critical", title="T crit"), make(severity="high", title="T high", alert_id="d3"))
    assert lower.severity == "critical" and lower.title == "T crit"  # never goes down
    reopened = merge_alert(make(status="false_positive"), make(alert_id="d4"))
    assert reopened.status == "new"
    assert "Reopened: fired again after being marked a false positive" in reopened.details


def test_same_attack_two_batches_one_alert(db, site):
    store = AlertStore(db)
    first = alerts_for([log("203.0.113.5", SQLI)])
    second = alerts_for([log("203.0.113.5", SQLI + "x", at=T0 + timedelta(minutes=10))])
    assert store.upsert_merged(first, site.id, now=T0.timestamp()) == (1, 0)
    assert store.upsert_merged(second, site.id, now=T0.timestamp()) == (0, 1)
    [alert] = store.list([site.id])
    assert alert.count == 2 and alert.rule_id == "WEB-SQLI"


def test_gap_over_30_minutes_starts_new_alert(db, site):
    store = AlertStore(db)
    store.upsert_merged(alerts_for([log("203.0.113.5", SQLI)]), site.id, now=T0.timestamp())
    later = alerts_for([log("203.0.113.5", SQLI + "x", at=T0 + timedelta(minutes=31))])
    assert store.upsert_merged(later, site.id, now=T0.timestamp()) == (1, 0)
    assert len(store.list([site.id])) == 2


def test_old_lines_do_not_merge_into_current_alert(db, site):
    store = AlertStore(db)
    store.upsert_merged(alerts_for([log("203.0.113.5", SQLI)]), site.id, now=T0.timestamp())
    replay = alerts_for([log("203.0.113.5", SQLI + "y", at=T0 - timedelta(days=3))])
    assert store.upsert_merged(replay, site.id, now=T0.timestamp()) == (1, 0)


def test_identical_upload_twice_does_not_double(db, site):
    store = AlertStore(db)
    batch = alerts_for([log("203.0.113.5", SQLI), log("198.51.100.23", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E")])
    assert store.upsert_merged(batch, site.id, now=T0.timestamp()) == (2, 0)
    assert store.upsert_merged(alerts_for([log("203.0.113.5", SQLI),
                                           log("198.51.100.23", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E")]),
                               site.id, now=T0.timestamp()) == (0, 0)
    assert sorted(a.count for a in store.list([site.id])) == [1, 1]


def test_campaign_merges_across_ips(db, site):
    store = AlertStore(db)
    one = alerts_for([log(f"198.51.100.{i}", "/wp-login.php", 404) for i in range(3)])
    two = alerts_for([log(f"203.0.113.{i}", "/wp-login.php", 404, at=T0 + timedelta(minutes=5)) for i in range(4)])
    store.upsert_merged(one, site.id, now=T0.timestamp())
    assert store.upsert_merged(two, site.id, now=T0.timestamp()) == (0, 1)
    [alert] = store.list([site.id])
    assert alert.rule_id == "WEB-CMS-PROBE" and alert.count == 7


def test_upload_api_does_not_double_on_reupload(tmp_path, monkeypatch, sign_in):
    import importlib

    from fastapi.testclient import TestClient

    monkeypatch.setenv("THREATLENS_DATA", str(tmp_path))
    monkeypatch.delenv("DATABASE_URL", raising=False)
    import threatlens.api as api
    import threatlens.config as config
    importlib.reload(config)
    importlib.reload(api)
    with TestClient(api.app) as client:
        sign_in(client)
        first = client.post("/api/ingest/sample").json()
        counts = sorted(a["count"] for a in client.get("/api/alerts").json())
        again = client.post("/api/ingest/sample").json()
        assert first["new_alerts"] > 0 and again["new_alerts"] == 0 and again["updated_alerts"] == 0
        assert sorted(a["count"] for a in client.get("/api/alerts").json()) == counts
