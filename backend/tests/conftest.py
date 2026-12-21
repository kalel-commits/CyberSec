import os
import sys
from pathlib import Path

# Tests never download embedding models and never call a real LLM.
os.environ["THREATLENS_SKIP_DOTENV"] = "1"  # a developer's .env must not change test behaviour
os.environ.setdefault("DENSE_RETRIEVAL", "0")
os.environ.setdefault("LLM_PROVIDER", "offline")

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest  # noqa: E402

from threatlens.rag.index import KnowledgeBase  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
SAMPLE_LOG = REPO / "data" / "samples" / "access.log"


@pytest.fixture(scope="session")
def kb() -> KnowledgeBase:
    return KnowledgeBase.load(dense=False)


@pytest.fixture(scope="session")
def sample_lines() -> list[str]:
    return SAMPLE_LOG.read_text(encoding="utf-8").splitlines()


TEST_ADMIN = ("admin", "admin-password-123")


@pytest.fixture
def sign_in(monkeypatch):
    """Configure a start-up admin; returns a function that signs a TestClient in as it, with the CSRF header."""
    monkeypatch.setenv("ADMIN_USERNAME", TEST_ADMIN[0])
    monkeypatch.setenv("ADMIN_PASSWORD", TEST_ADMIN[1])

    def _sign_in(client):
        client.headers["X-Requested-With"] = "threatlens"
        r = client.post("/api/auth/login", json={"username": TEST_ADMIN[0], "password": TEST_ADMIN[1]})
        assert r.status_code == 200, r.text
        return client
    return _sign_in


def reset_postgres(database) -> None:
    """An empty test database: every table of earlier runs gone, whatever migrations added."""
    database.execute("DROP SCHEMA public CASCADE")
    database.execute("CREATE SCHEMA public")
