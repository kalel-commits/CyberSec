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
