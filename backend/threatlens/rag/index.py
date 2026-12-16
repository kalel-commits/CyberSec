"""Hybrid retrieval over the security knowledge base.

Sparse: BM25 (exact terms like 'T1190', 'jndi', 'information_schema' matter
a lot in security text). Dense: fastembed (BGE-small, ONNX, CPU) vectors in
an embedded Qdrant collection, for paraphrases. The two rankings are merged
with Reciprocal Rank Fusion. If the dense stack isn't installed or can't load
its model, retrieval falls back to BM25 alone and says so in `status()`.
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any

from rank_bm25 import BM25Okapi

from ..config import CORPUS_DIR, settings
from ..guard import integrity

log = logging.getLogger(__name__)

_TOKEN = re.compile(r"[a-z0-9]+(?:[._:][a-z0-9]+)*")
RRF_K = 60


def tokenize(text: str) -> list[str]:
    tokens = _TOKEN.findall(text.lower())
    # Also index the parts of dotted/coloned IDs: "t1059.004" -> "t1059", "004".
    extra = [p for t in tokens if any(c in t for c in "._:") for p in re.split(r"[._:]", t)]
    return tokens + extra


@dataclass
class Hit:
    doc: dict[str, Any]
    score: float
    bm25_rank: int | None
    dense_rank: int | None


@dataclass
class KnowledgeBase:
    docs: list[dict[str, Any]] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    dense_error: str | None = None
    _bm25: BM25Okapi | None = None
    _qdrant: Any = None
    _embedder: Any = None

    @classmethod
    def load(cls, corpus_dir=CORPUS_DIR, dense: bool | None = None) -> "KnowledgeBase":
        kb = cls()
        trusted, kb.problems = integrity.verify(corpus_dir)
        for path in trusted:
            for doc in json.loads(path.read_text(encoding="utf-8")):
                doc["file"] = path.name
                kb.docs.append(doc)
        for p in kb.problems:
            log.warning("knowledge base: %s", p)
        kb._bm25 = BM25Okapi([tokenize(kb._doc_text(d)) for d in kb.docs]) if kb.docs else None
        if settings.dense_enabled if dense is None else dense:
            kb._init_dense()
        return kb

    @staticmethod
    def _doc_text(doc: dict[str, Any]) -> str:
        return " ".join([doc["title"], doc["text"], " ".join(doc.get("tags", [])), " ".join(doc.get("attack", []))])

    def _init_dense(self) -> None:
        try:
            from fastembed import TextEmbedding
            from qdrant_client import QdrantClient
            from qdrant_client.models import Distance, PointStruct, VectorParams

            self._embedder = TextEmbedding(model_name=settings.embed_model)
            vectors = list(self._embedder.embed([self._doc_text(d) for d in self.docs]))
            self._qdrant = QdrantClient(location=":memory:")
            self._qdrant.create_collection("kb", vectors_config=VectorParams(size=len(vectors[0]), distance=Distance.COSINE))
            self._qdrant.upsert("kb", points=[
                PointStruct(id=i, vector=v.tolist(), payload={"doc_id": d["id"]})
                for i, (d, v) in enumerate(zip(self.docs, vectors))
            ])
        except Exception as exc:  # optional dependency / model download failure
            self.dense_error = f"{type(exc).__name__}: {exc}"
            self._qdrant = self._embedder = None
            log.warning("dense retrieval disabled, using BM25 only (%s)", self.dense_error)

    @property
    def dense_ready(self) -> bool:
        return self._qdrant is not None

    def get(self, doc_id: str) -> dict[str, Any] | None:
        return next((d for d in self.docs if d["id"] == doc_id), None)

    def known_techniques(self) -> set[str]:
        return {t for d in self.docs for t in d.get("attack", [])}

    def search(self, query: str, k: int | None = None, pool: int = 20) -> list[Hit]:
        k = k or settings.top_k
        if not self.docs or not query.strip():
            return []
        scores = self._bm25.get_scores(tokenize(query))
        bm25_order = [i for i in sorted(range(len(self.docs)), key=lambda i: -scores[i]) if scores[i] > 0][:pool]
        dense_order: list[int] = []
        if self.dense_ready:
            qv = next(iter(self._embedder.query_embed(query))).tolist()
            res = self._qdrant.query_points("kb", query=qv, limit=pool).points
            dense_order = [p.id for p in res]

        fused: dict[int, float] = {}
        for order in (bm25_order, dense_order):
            for rank, i in enumerate(order):
                fused[i] = fused.get(i, 0.0) + 1.0 / (RRF_K + rank + 1)
        ranked = sorted(fused, key=lambda i: -fused[i])[:k]
        return [Hit(doc=self.docs[i], score=round(fused[i], 5),
                    bm25_rank=bm25_order.index(i) + 1 if i in bm25_order else None,
                    dense_rank=dense_order.index(i) + 1 if i in dense_order else None)
                for i in ranked]

    def status(self) -> dict[str, Any]:
        return {
            "documents": len(self.docs),
            "sources": sorted({d["source"] for d in self.docs}),
            "integrity_problems": self.problems,
            "retrieval": "hybrid (BM25 + dense, RRF)" if self.dense_ready else "BM25 only",
            "dense_error": self.dense_error,
        }
