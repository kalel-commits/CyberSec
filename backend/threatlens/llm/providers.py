"""LLM providers. Each returns raw JSON text; guard.output validates it."""
from __future__ import annotations

from typing import Any, Protocol

import httpx

from ..config import settings


class LLMError(Exception):
    pass


class Provider(Protocol):
    name: str
    model: str

    def generate(self, system: str, user: str, schema: dict[str, Any]) -> str: ...


class OllamaProvider:
    """Local model through Ollama. Free, and logs never leave the machine (LLM02)."""
    name = "ollama"

    def __init__(self, url: str | None = None, model: str | None = None):
        self.url = (url or settings.ollama_url).rstrip("/")
        self.model = model or settings.ollama_model

    def generate(self, system: str, user: str, schema: dict[str, Any]) -> str:
        body: dict[str, Any] = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "format": schema,  # Ollama constrains decoding to this JSON schema
            "stream": False,
            "think": False,
            "options": {"temperature": 0, "num_predict": settings.llm_max_tokens},
        }
        try:
            r = httpx.post(f"{self.url}/api/chat", json=body, timeout=settings.llm_timeout_s)
            if r.status_code == 400 and "think" in r.text:
                body.pop("think")  # model without a thinking toggle
                r = httpx.post(f"{self.url}/api/chat", json=body, timeout=settings.llm_timeout_s)
            if r.status_code >= 400:
                raise LLMError(f"Ollama error {r.status_code}: {r.text[:200]}")
            return r.json()["message"]["content"]
        except (httpx.HTTPError, KeyError, ValueError) as exc:
            raise LLMError(f"Ollama call failed: {exc}") from exc

    def available(self) -> bool:
        """True only if Ollama can actually load the model's metadata (catches missing/corrupt blobs)."""
        try:
            return httpx.post(f"{self.url}/api/show", json={"model": self.model}, timeout=5).status_code == 200
        except httpx.HTTPError:
            return False


class AnthropicProvider:
    """Claude through the official SDK, with JSON-schema output and refusal fallbacks."""
    name = "anthropic"

    def __init__(self, model: str | None = None):
        import anthropic  # imported lazily so the dependency stays optional

        self._anthropic = anthropic
        self.model = model or settings.anthropic_model
        self.client = anthropic.Anthropic(timeout=settings.llm_timeout_s)

    def generate(self, system: str, user: str, schema: dict[str, Any]) -> str:
        a = self._anthropic
        try:
            response = self.client.beta.messages.create(
                model=self.model,
                max_tokens=settings.llm_max_tokens,
                system=system,
                messages=[{"role": "user", "content": user}],
                output_config={"effort": "medium", "format": {"type": "json_schema", "schema": schema}},
                # Security content can trip safety classifiers; let the API retry on a fallback model.
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
            )
        except a.RateLimitError as exc:
            raise LLMError("Claude rate limit hit") from exc
        except a.APIStatusError as exc:
            raise LLMError(f"Claude API error {exc.status_code}") from exc
        except a.APIConnectionError as exc:
            raise LLMError("Could not reach the Claude API") from exc
        if response.stop_reason == "refusal":
            raise LLMError("Claude declined this request")
        text = next((b.text for b in response.content if b.type == "text"), None)
        if text is None:
            raise LLMError(f"No text in Claude response (stop_reason={response.stop_reason})")
        return text


class GrokProvider:
    """xAI Grok through its chat-completions endpoint with JSON-schema output."""
    name = "grok"

    def __init__(self, api_key: str | None = None, model: str | None = None, base_url: str | None = None):
        self.api_key = api_key or settings.xai_api_key
        if not self.api_key:
            raise LLMError("XAI_API_KEY is not set")
        self.model = model or settings.grok_model
        self.base_url = (base_url or settings.xai_base_url).rstrip("/")

    def _post(self, body: dict[str, Any]) -> httpx.Response:
        return httpx.post(f"{self.base_url}/chat/completions", json=body, timeout=settings.llm_timeout_s,
                          headers={"Authorization": f"Bearer {self.api_key}"})

    def generate(self, system: str, user: str, schema: dict[str, Any]) -> str:
        body: dict[str, Any] = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "max_tokens": settings.llm_max_tokens,
            "temperature": 0,
            "response_format": {"type": "json_schema",
                                "json_schema": {"name": "triage", "schema": schema, "strict": True}},
        }
        try:
            r = self._post(body)
            if r.status_code >= 400:
                # Never echo the request (it carries the key); the error body is safe to show.
                raise LLMError(f"Grok error {r.status_code}: {r.text[:200]}")
            choice = r.json()["choices"][0]
        except (httpx.HTTPError, KeyError, IndexError, ValueError) as exc:
            raise LLMError(f"Grok call failed: {type(exc).__name__}") from exc
        if choice.get("finish_reason") == "length":
            raise LLMError("Grok response was cut off (max_tokens)")
        content = (choice.get("message") or {}).get("content")
        if not content:
            raise LLMError("Grok returned no content")
        return content

    def available(self) -> bool:
        try:
            r = httpx.get(f"{self.base_url}/models", timeout=5, headers={"Authorization": f"Bearer {self.api_key}"})
            return r.status_code == 200 and any(m.get("id") == self.model for m in r.json().get("data", []))
        except (httpx.HTTPError, ValueError):
            return False


def get_provider(name: str | None = None) -> Provider | None:
    """Return the configured provider, or None for offline mode."""
    name = (name or settings.llm_provider).lower()
    if name == "ollama":
        return OllamaProvider()
    if name == "anthropic":
        return AnthropicProvider()
    if name == "grok":
        return GrokProvider()
    return None
