import json

import pytest

from threatlens.detect.baseline import MIN_OBSERVATIONS, Baseline
from threatlens.detect.owasp_rules import detect
from threatlens.ingest.parser import parse_line


def trained() -> Baseline:
    b = Baseline()
    for i in range(60):
        b.learn(f"/products?id={i}&sort={['price', 'name', 'new'][i % 3]}&q=red+shoes+{i}")
        b.learn("/login", body=f"user=user{i}&pwd=Secret{i}")
    return b


def line(path: str, ip: str = "198.51.100.9") -> str:
    return f'{ip} - - [16/Dec/2026:10:00:00 +0000] "GET {path} HTTP/1.1" 200 100 "-" "Mozilla/5.0"'


def test_normal_values_fit():
    b = trained()
    assert b.check("/products?id=7&sort=name&q=blue+shirt") == []
    assert b.check("/login", body="user=alice&pwd=Hunter22") == []


@pytest.mark.parametrize("path, expected", [
    ("/products?id=7'", "characters never seen"),          # quote in a numeric parameter
    ("/products?id=abc", "letters"),                        # letters where only digits were seen
    ("/products?id=12345678901234567890", "longer than normal"),        # far longer than any normal id
    ("/products?id=1&-d%20allow_url_include%3DOn=1", "malformed"),  # PHP-CGI argument injection
])
def test_anomalies_are_explained(path, expected):
    reasons = trained().check(path)
    assert reasons and any(expected in r for r in reasons)


def test_new_well_formed_parameters_are_normal():
    # Real sites constantly get new harmless parameters (share links, ad tracking); seen on secrepo.com logs.
    b = trained()
    assert b.check("/products?id=1&utm_source=newsletter&fbclid=IwAR0x") == []
    assert b.check("/login", body="user=admin&pwdA=x") == []  # trade-off: CSIC-style renamed parameters pass
    assert b.check("/products?id=1&sort=random") == []       # a new value of a short list alone is not flagged
    assert b.check("/products?id=1&amp;sort=name") == []     # HTML-escaped link (seen on real logs)


def test_rarely_seen_pages_and_parameters_are_not_judged():
    b = Baseline()
    for i in range(MIN_OBSERVATIONS - 1):
        b.learn(f"/new-page?x={i}")
    assert b.check("/new-page?x=<script>") == []     # not enough evidence: no false alarm
    assert b.check("/never-seen?x='") == []


def test_free_form_parameter_is_not_an_enum():
    assert trained().check("/products?id=1&q=green+hat+99") == []


def test_attacker_controlled_names_are_truncated():
    reasons = trained().check("/products?id=1&" + "a" * 500 + "=1")
    assert reasons and len(reasons[0]) < 150


def test_json_round_trip_keeps_decisions(tmp_path):
    b = trained()
    path = tmp_path / "baseline.json"
    b.save(path)
    again = Baseline.load(path)
    for probe in ("/products?id=7'", "/products?id=3&sort=name&q=x", "/login?pwdA=1"):
        assert again.check(probe) == b.check(probe)
    assert again.summary()["requests"] == b.summary()["requests"] == 120
    assert Baseline.load(tmp_path / "missing.json") is None


def test_unknown_format_version_is_refused():
    data = trained().to_dict() | {"version": 99}
    with pytest.raises(ValueError):
        Baseline.from_dict(json.loads(json.dumps(data)))


def test_detect_raises_baseline_alert_with_reasons():
    ev = parse_line(line("/products?id=7abc"), 1)
    alerts = detect([ev], baseline=trained())
    assert [a.rule_id for a in alerts] == ["ML-BASELINE"]
    assert alerts[0].severity == "medium" and alerts[0].details


def test_signatures_take_precedence_over_baseline():
    ev = parse_line(line("/products?id=1%27%20UNION%20SELECT%20password%20FROM%20users--"), 1)
    ids = {a.rule_id for a in detect([ev], baseline=trained())}
    assert "WEB-SQLI" in ids and "ML-BASELINE" not in ids


def test_no_baseline_means_no_change():
    ev = parse_line(line("/products?id=7abc"), 1)
    assert detect([ev]) == []


def test_learning_skips_attacks_and_errors():
    from threatlens.detect.owasp_rules import learn_baseline
    events = [parse_line(line(p), i) for i, p in enumerate(
        ["/products?id=1", "/products?id=1%27%20OR%201=1--", "/products?id=2"], 1)]
    events.append(parse_line(line("/products?id=zzz").replace(" 200 ", " 500 "), 4))
    b, used, skipped = learn_baseline(events)
    assert (used, skipped) == (2, 2)
    assert b.params["/products"]["id"].classes == {"9"}


def test_api_baseline_lifecycle(tmp_path, monkeypatch, sign_in):
    import importlib

    from fastapi.testclient import TestClient

    monkeypatch.setenv("THREATLENS_DATA", str(tmp_path))
    import threatlens.api as api
    import threatlens.config as config
    importlib.reload(config)
    importlib.reload(api)
    with TestClient(api.app) as client:
        sign_in(client)
        assert client.get("/api/baseline").json()["learned"] is False
        client.post("/api/ingest/sample")  # learns the demo shop's normal week first
        info = client.get("/api/baseline").json()
        assert info["learned"] and info["requests"] > 1000
        rules = {a["rule_id"]: a for a in client.get("/api/alerts").json()}
        assert "ML-BASELINE" in rules and any("qty" in d for d in rules["ML-BASELINE"]["details"])
        assert client.get("/api/baseline").json()["learned"]  # kept in the database now, not baseline.json
        normal = "".join(line(f"/products?id={i}") + "\n" for i in range(5))
        learned = client.post("/api/baseline", files={"file": ("n.log", normal)}).json()
        assert learned["used"] == 5
        assert client.delete("/api/baseline").json()["learned"] is False
    with TestClient(api.app) as client:  # the reset is persisted too
        sign_in(client)
        assert client.get("/api/baseline").json()["learned"] is False
