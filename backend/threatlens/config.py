"""Runtime settings, read once from environment variables (see .env.example)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
BACKEND_DIR = PACKAGE_DIR.parent
REPO_DIR = BACKEND_DIR.parent
CORPUS_DIR = PACKAGE_DIR / "rag" / "corpus"


def _bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    # LLM provider: "ollama" (local, free), "anthropic" (Claude API) or "offline" (no model).
    llm_provider: str = field(default_factory=lambda: os.getenv("LLM_PROVIDER", "ollama").lower())
    ollama_url: str = field(default_factory=lambda: os.getenv("OLLAMA_URL", "http://localhost:11434"))
    ollama_model: str = field(default_factory=lambda: os.getenv("OLLAMA_MODEL", "qwen3.5:latest"))
    anthropic_model: str = field(default_factory=lambda: os.getenv("ANTHROPIC_MODEL", "claude-opus-5-5"))
    llm_timeout_s: float = field(default_factory=lambda: float(os.getenv("LLM_TIMEOUT_S", "90")))
    llm_max_tokens: int = field(default_factory=lambda: int(os.getenv("LLM_MAX_TOKENS", "4000")))

    # Retrieval
    dense_enabled: bool = field(default_factory=lambda: _bool("DENSE_RETRIEVAL", True))
    embed_model: str = field(default_factory=lambda: os.getenv("EMBED_MODEL", "BAAI/bge-small-en-v1.5"))
    top_k: int = field(default_factory=lambda: int(os.getenv("RAG_TOP_K", "5")))

    # Storage
    data_dir: Path = field(default_factory=lambda: Path(os.getenv("THREATLENS_DATA", str(REPO_DIR / ".data"))))

    # Limits (OWASP LLM10 Unbounded Consumption)
    max_upload_bytes: int = field(default_factory=lambda: int(os.getenv("MAX_UPLOAD_BYTES", str(5 * 1024 * 1024))))
    max_evidence_lines: int = 8
    max_line_chars: int = 2000
    rate_limit_per_min: int = field(default_factory=lambda: int(os.getenv("RATE_LIMIT_PER_MIN", "60")))
    triage_rate_limit_per_min: int = field(default_factory=lambda: int(os.getenv("TRIAGE_RATE_LIMIT_PER_MIN", "10")))


settings = Settings()
