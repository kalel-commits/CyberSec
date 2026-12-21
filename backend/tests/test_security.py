"""Findings of the stage-9 security review (docs/security-review.md), each pinned by a test."""
from __future__ import annotations

import importlib

import pytest


@pytest.fixture
def api(tmp_path, monkeypatch):
    env = {"THREATLENS_DATA": str(tmp_path), "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "admin-password-123",
           "RATE_LIMIT_PER_MIN": "10000", "SECRET_KEY": "test-secret-key-for-security"}
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    for k in ("DATABASE_URL", "TRUST_PROXY", "API_DOCS", "DEMO_USERNAME", "DEMO_PASSWORD"):
        monkeypatch.delenv(k, raising=False)
    import threatlens.api as api_module
    import threatlens.config as config
    importlib.reload(config)
    importlib.reload(api_module)
    return api_module


@pytest.fixture
def client(api):
    from fastapi.testclient import TestClient
    with TestClient(api.app) as c:
        c.headers["X-Requested-With"] = "threatlens"
        yield c


def test_security_headers(client):
    for path in ("/api/health", "/api/alerts", "/"):
        h = client.get(path).headers
        csp = h.get("content-security-policy", "")
        assert "default-src 'self'" in csp and "frame-ancestors 'none'" in csp and "object-src 'none'" in csp, path
        assert "unsafe-inline" not in csp.split("style-src")[0], path  # no inline scripts allowed
        assert h.get("x-content-type-options") == "nosniff", path
        assert h.get("x-frame-options") == "DENY", path
        assert h.get("referrer-policy") == "no-referrer", path  # links carry alert ids: don't leak them onward
        assert "strict-transport-security" not in h, path  # plain http: HSTS would mean nothing


def test_hsts_behind_an_https_proxy(api, monkeypatch):
    import threatlens.config as config
    monkeypatch.setenv("TRUST_PROXY", "1")
    importlib.reload(config)
    importlib.reload(api)
    from fastapi.testclient import TestClient
    with TestClient(api.app) as c:
        h = c.get("/api/health", headers={"X-Forwarded-Proto": "https"}).headers
    assert h.get("strict-transport-security", "").startswith("max-age=")


def test_api_docs_off_by_default(client):
    for path in ("/docs", "/redoc", "/openapi.json"):
        r = client.get(path)
        assert r.status_code == 404 or "swagger" not in r.text.lower() and "openapi" not in r.text[:200].lower(), path
