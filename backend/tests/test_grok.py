import json

import httpx
import pytest

from threatlens.llm import providers
from threatlens.llm.providers import GrokProvider, LLMError


class FakeResponse:
    def __init__(self, status: int, payload: dict):
        self.status_code, self._payload, self.text = status, payload, json.dumps(payload)

    def json(self):
        return self._payload


def test_grok_sends_schema_and_returns_content(monkeypatch):
    seen = {}

    def fake_post(url, json, timeout, headers):
        seen.update(url=url, body=json, headers=headers)
        return FakeResponse(200, {"choices": [{"finish_reason": "stop", "message": {"content": '{"ok": true}'}}]})

    monkeypatch.setattr(providers.httpx, "post", fake_post)
    p = GrokProvider(api_key="test-key", model="grok-test", base_url="https://api.example/v1")
    assert p.generate("sys", "user", {"type": "object"}) == '{"ok": true}'
    assert seen["url"] == "https://api.example/v1/chat/completions"
    assert seen["headers"]["Authorization"] == "Bearer test-key"
    assert seen["body"]["response_format"]["json_schema"]["schema"] == {"type": "object"}


def test_grok_error_does_not_leak_key(monkeypatch):
    monkeypatch.setattr(providers.httpx, "post", lambda *a, **k: FakeResponse(401, {"error": "bad key"}))
    with pytest.raises(LLMError) as exc:
        GrokProvider(api_key="secret-key-123", model="m").generate("s", "u", {})
    assert "secret-key-123" not in str(exc.value) and "401" in str(exc.value)


def test_grok_network_error(monkeypatch):
    def boom(*a, **k):
        raise httpx.ConnectError("down")
    monkeypatch.setattr(providers.httpx, "post", boom)
    with pytest.raises(LLMError):
        GrokProvider(api_key="k", model="m").generate("s", "u", {})


def test_grok_requires_key(monkeypatch):
    monkeypatch.setattr(providers, "settings", type("S", (), {"xai_api_key": "", "grok_model": "m", "xai_base_url": "u"})())
    with pytest.raises(LLMError):
        GrokProvider()


def test_dotenv_parsing(tmp_path, monkeypatch):
    from threatlens import config
    env = tmp_path / ".env"
    env.write_text('A_TL=ollama   # comment\nB_TL="has # hash"\nC_TL=\n# D_TL=x\n', encoding="utf-8")
    for k in ("A_TL", "B_TL", "C_TL", "D_TL"):
        monkeypatch.delenv(k, raising=False)
    config._load_dotenv(env)
    import os
    assert os.environ["A_TL"] == "ollama" and os.environ["B_TL"] == "has # hash" and os.environ["C_TL"] == ""
    assert "D_TL" not in os.environ


def test_groq_falls_back_to_json_mode(monkeypatch):
    calls = []

    def fake_post(url, json, timeout, headers):
        calls.append(json["response_format"]["type"])
        if json["response_format"]["type"] == "json_schema":
            return FakeResponse(400, {"error": {"message": "response_format json_schema not supported"}})
        return FakeResponse(200, {"choices": [{"finish_reason": "stop", "message": {"content": "{}"}}]})

    monkeypatch.setattr(providers.httpx, "post", fake_post)
    p = providers.GroqProvider(api_key="k", model="some/model")
    assert p.generate("s", "u", {}) == "{}" and calls == ["json_schema", "json_object"]
    assert p.base_url == "https://api.groq.com/openai/v1"


def test_rate_limit_retried_once_when_server_gives_short_wait(monkeypatch):
    replies = [FakeResponse(429, {"error": "rate"}), FakeResponse(200, {"choices": [{"finish_reason": "stop", "message": {"content": "{}"}}]})]
    replies[0].headers = {"retry-after": "0"}
    monkeypatch.setattr(providers.httpx, "post", lambda *a, **k: replies.pop(0))
    assert providers.GroqProvider(api_key="k", model="m").generate("s", "u", {}) == "{}"


def test_rate_limit_not_retried_when_wait_is_long(monkeypatch):
    r = FakeResponse(429, {"error": "rate"})
    r.headers = {"retry-after": "120"}
    monkeypatch.setattr(providers.httpx, "post", lambda *a, **k: r)
    with pytest.raises(LLMError):
        providers.GroqProvider(api_key="k", model="m").generate("s", "u", {})
