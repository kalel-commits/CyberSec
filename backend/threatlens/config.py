"""Runtime settings, read once from environment variables (see .env.example)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
BACKEND_DIR = PACKAGE_DIR.parent
REPO_DIR = BACKEND_DIR.parent
CORPUS_DIR = PACKAGE_DIR / "rag" / "corpus"


def _load_dotenv(path: Path) -> None:
    """Minimal .env reader: KEY=VALUE lines; real environment variables win."""
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if value[:1] in {'"', "'"} and value.count(value[0]) >= 2:
            value = value[1 : value.index(value[0], 1)]  # quoted: keep everything inside the quotes
        else:
            value = value.split(" #", 1)[0].strip()  # unquoted: drop an inline comment
        os.environ.setdefault(key.strip(), value)


if os.getenv("THREATLENS_SKIP_DOTENV") != "1":
    _load_dotenv(REPO_DIR / ".env")


def _bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    # LLM provider: "ollama" (local, free), "groq", "grok" (xAI), "anthropic" (Claude API) or "offline" (no model).
    llm_provider: str = field(default_factory=lambda: os.getenv("LLM_PROVIDER", "ollama").lower())
    ollama_url: str = field(default_factory=lambda: os.getenv("OLLAMA_URL", "http://127.0.0.1:11434"))
    ollama_model: str = field(default_factory=lambda: os.getenv("OLLAMA_MODEL", "qwen3.5:latest"))
    anthropic_model: str = field(default_factory=lambda: os.getenv("ANTHROPIC_MODEL", "claude-opus-5-5"))
    xai_api_key: str = field(default_factory=lambda: os.getenv("XAI_API_KEY", ""), repr=False)
    xai_base_url: str = field(default_factory=lambda: os.getenv("XAI_BASE_URL", "https://api.x.ai/v1"))
    grok_model: str = field(default_factory=lambda: os.getenv("GROK_MODEL", "grok-4-1-fast-non-reasoning"))
    groq_api_key: str = field(default_factory=lambda: os.getenv("GROQ_API_KEY", ""), repr=False)
    groq_base_url: str = field(default_factory=lambda: os.getenv("GROQ_BASE_URL", "https://api.groq.com/openai/v1"))
    groq_model: str = field(default_factory=lambda: os.getenv("GROQ_MODEL") or "openai/gpt-oss-120b")
    llm_timeout_s: float = field(default_factory=lambda: float(os.getenv("LLM_TIMEOUT_S", "90")))
    llm_max_tokens: int = field(default_factory=lambda: int(os.getenv("LLM_MAX_TOKENS", "4000")))

    # Retrieval
    dense_enabled: bool = field(default_factory=lambda: _bool("DENSE_RETRIEVAL", True))
    embed_model: str = field(default_factory=lambda: os.getenv("EMBED_MODEL", "BAAI/bge-small-en-v1.5"))
    top_k: int = field(default_factory=lambda: int(os.getenv("RAG_TOP_K", "5")))

    # Storage
    data_dir: Path = field(default_factory=lambda: Path(os.getenv("THREATLENS_DATA", str(REPO_DIR / ".data"))))
    # Unset: a SQLite file in data_dir. Production: a Postgres URL (never printed; see db.redact_url).
    database_url: str = field(repr=False, default_factory=lambda: os.getenv("DATABASE_URL", ""))
    db_pool_max: int = field(default_factory=lambda: int(os.getenv("DB_POOL_MAX", "4")))
    # Retention: alerts are deleted this many days after their last change; dismissed ones sooner. Above 80% of
    # DB_QUOTA_MB (Neon's free plan: 512) dismissed alerts are kept 7 days.
    retain_alerts_days: int = field(default_factory=lambda: int(os.getenv("RETAIN_ALERTS_DAYS", "90")))
    retain_dismissed_days: int = field(default_factory=lambda: int(os.getenv("RETAIN_DISMISSED_DAYS", "30")))
    # Interactive API docs (/docs, /openapi.json): off unless asked for, so production doesn't publish its map.
    api_docs: bool = field(default_factory=lambda: os.getenv("API_DOCS", "0") == "1")
    log_json: bool = field(default_factory=lambda: os.getenv("LOG_JSON", "0") == "1")
    db_quota_mb: float = field(default_factory=lambda: float(os.getenv("DB_QUOTA_MB", "512")))

    # Accounts. The admin is created on first start (its password is never overwritten afterwards); the demo
    # account's password is public by design and reset to this value on every start.
    admin_username: str = field(default_factory=lambda: os.getenv("ADMIN_USERNAME", ""))
    admin_password: str = field(repr=False, default_factory=lambda: os.getenv("ADMIN_PASSWORD", ""))
    demo_username: str = field(default_factory=lambda: os.getenv("DEMO_USERNAME", ""))
    demo_password: str = field(repr=False, default_factory=lambda: os.getenv("DEMO_PASSWORD", ""))
    demo_login_hint: bool = field(default_factory=lambda: _bool("DEMO_LOGIN_HINT", False))
    session_hours: int = field(default_factory=lambda: int(os.getenv("SESSION_HOURS", "12")))
    # The public demo shares one LLM quota: AI triage runs by demo users, all together, per hour.
    demo_triage_per_hour: int = field(default_factory=lambda: int(os.getenv("DEMO_TRIAGE_PER_HOUR", "20")))
    # Behind a reverse proxy (Render): take the client IP from the last X-Forwarded-For hop.
    trust_proxy: bool = field(default_factory=lambda: _bool("TRUST_PROXY", False))

    # Alert routing. SECRET_KEY encrypts stored webhook URLs; PUBLIC_URL makes links in messages.
    secret_key: str | None = field(repr=False, default_factory=lambda: os.getenv("SECRET_KEY") or None)
    public_url: str | None = field(default_factory=lambda: os.getenv("PUBLIC_URL") or None)
    notify_min_severity: str = field(default_factory=lambda: os.getenv("NOTIFY_MIN_SEVERITY", "high").lower())
    # Defaults for the admin's own sites (owners set their channels on the Sites page).
    notify_discord_webhook: str | None = field(repr=False, default_factory=lambda: os.getenv("NOTIFY_DISCORD_WEBHOOK") or None)
    notify_slack_webhook: str | None = field(repr=False, default_factory=lambda: os.getenv("NOTIFY_SLACK_WEBHOOK") or None)
    notify_email_to: str | None = field(default_factory=lambda: os.getenv("NOTIFY_EMAIL_TO") or None)
    smtp_host: str | None = field(default_factory=lambda: os.getenv("SMTP_HOST") or None)
    smtp_port: int = field(default_factory=lambda: int(os.getenv("SMTP_PORT", "587")))
    smtp_user: str | None = field(default_factory=lambda: os.getenv("SMTP_USER") or None)
    smtp_password: str | None = field(repr=False, default_factory=lambda: os.getenv("SMTP_PASSWORD") or None)
    smtp_from: str | None = field(default_factory=lambda: os.getenv("SMTP_FROM") or None)

    # Limits (OWASP LLM10 Unbounded Consumption)
    max_upload_bytes: int = field(default_factory=lambda: int(os.getenv("MAX_UPLOAD_BYTES", str(5 * 1024 * 1024))))
    max_evidence_lines: int = 8
    max_line_chars: int = 2000
    # Agent ingest API: compressed body, decompressed body, lines per batch, batches per site per minute.
    ingest_max_body: int = 1024 * 1024
    ingest_max_inflated: int = 8 * 1024 * 1024
    ingest_max_lines: int = 5000
    # A new site's learning period: both must pass before its baseline scores requests.
    baseline_learn_days: float = field(default_factory=lambda: float(os.getenv("BASELINE_LEARN_DAYS", "7")))
    baseline_learn_min_requests: int = field(
        default_factory=lambda: int(os.getenv("BASELINE_LEARN_MIN_REQUESTS", "20000")))
    ingest_batches_per_min: int = field(default_factory=lambda: int(os.getenv("INGEST_BATCHES_PER_MIN", "120")))
    rate_limit_per_min: int = field(default_factory=lambda: int(os.getenv("RATE_LIMIT_PER_MIN", "60")))
    triage_rate_limit_per_min: int = field(default_factory=lambda: int(os.getenv("TRIAGE_RATE_LIMIT_PER_MIN", "10")))


settings = Settings()
