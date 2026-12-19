"""Lightweight Qdrant-backed policy/runbook RAG service (CPU-only, <200 MB RAM)."""
import hashlib
import math
import os
import re
from contextlib import asynccontextmanager
from pathlib import Path
from typing import List

from fastapi import FastAPI
from pydantic import BaseModel
from qdrant_client import QdrantClient
from qdrant_client.models import Distance, PointStruct, VectorParams

QDRANT_URL = os.environ.get("QDRANT_URL", "http://secops-qdrant:6333")
COLLECTION = os.environ.get("RAG_COLLECTION", "secops_policies")
POLICIES_DIR = Path(os.environ.get("POLICIES_DIR", "/policies"))
VECTOR_DIM = 384

TOKEN_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.\-:]*")
STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "are", "was", "were",
    "have", "has", "not", "but", "into", "can", "will", "all", "any", "its",
}


def embed_text(text: str) -> List[float]:
    """Deterministic hashed token + bigram vector (zero model download, fast, repeatable)."""
    vec = [0.0] * VECTOR_DIM
    tokens = [t.lower() for t in TOKEN_RE.findall(text) if len(t) > 1]
    filtered = [t for t in tokens if t not in STOPWORDS]
    features = list(filtered) + [
        f"{filtered[i]}_{filtered[i+1]}" for i in range(len(filtered) - 1)
    ]
    # Also boost base words split on punctuation (e.g. rocky9, RA-2026-001)
    for t in filtered:
        if "-" in t:
            features.extend(p for p in t.split("-") if len(p) > 1)
    for feat in features:
        h = int.from_bytes(hashlib.blake2b(feat.encode(), digest_size=8).digest(), "little")
        idx = h % VECTOR_DIM
        sign = 1.0 if ((h >> 32) & 1) == 0 else -1.0
        vec[idx] += sign
    norm = math.sqrt(sum(x * x for x in vec))
    return [x / norm for x in vec] if norm > 0 else vec


def chunk_markdown(path: Path, text: str, max_chars: int = 1200) -> List[str]:
    sections = re.split(r"(?m)(?=^#{1,3}\s+)", text)
    chunks: List[str] = []
    for sec in sections:
        sec = sec.strip()
        if not sec:
            continue
        if len(sec) <= max_chars:
            chunks.append(sec)
        else:
            for i in range(0, len(sec), max_chars - 150):
                chunks.append(sec[i : i + max_chars])
    return chunks or [text[:max_chars]]


def get_client() -> QdrantClient:
    return QdrantClient(url=QDRANT_URL, timeout=10)


def reindex_all() -> dict:
    client = get_client()
    if client.collection_exists(COLLECTION):
        client.delete_collection(COLLECTION)
    client.create_collection(
        collection_name=COLLECTION,
        vectors_config=VectorParams(size=VECTOR_DIM, distance=Distance.COSINE),
    )
    points: List[PointStruct] = []
    files_indexed = 0
    pid = 1
    for p in sorted(POLICIES_DIR.rglob("*")):
        if not p.is_file() or p.suffix.lower() not in {".md", ".yaml", ".yml", ".txt"}:
            continue
        rel = str(p.relative_to(POLICIES_DIR))
        content = p.read_text(encoding="utf-8", errors="replace")
        chunks = chunk_markdown(p, content)
        for ci, chunk in enumerate(chunks):
            points.append(
                PointStruct(
                    id=pid,
                    vector=embed_text(f"{rel}\n{chunk}"),
                    payload={
                        "doc_path": rel,
                        "chunk_index": ci,
                        "text": chunk,
                        "tokens": sorted(set(t.lower() for t in TOKEN_RE.findall(f"{rel} {chunk}") if t.lower() not in STOPWORDS)),
                    },
                )
            )
            pid += 1
        files_indexed += 1
    if points:
        client.upsert(collection_name=COLLECTION, points=points)
    return {"files_indexed": files_indexed, "chunks_indexed": len(points)}


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        res = reindex_all()
        print(f"secops-ragd startup reindex: {res}", flush=True)
    except Exception as e:
        print(f"secops-ragd startup warning: {e}", flush=True)
    yield


app = FastAPI(title="secops-ragd", lifespan=lifespan)


class SearchRequest(BaseModel):
    query: str
    top_k: int = 4


@app.get("/health")
def health():
    try:
        client = get_client()
        exists = client.collection_exists(COLLECTION)
        count = client.count(COLLECTION).count if exists else 0
        return {"status": "ok", "collection": COLLECTION, "chunks": count}
    except Exception as e:
        return {"status": "degraded", "error": str(e)}


@app.post("/reindex")
def reindex():
    return reindex_all()


@app.post("/search")
def search(req: SearchRequest):
    client = get_client()
    q_vec = embed_text(req.query)
    q_tokens = {t.lower() for t in TOKEN_RE.findall(req.query) if len(t) > 1 and t.lower() not in STOPWORDS}
    hits = client.search(
        collection_name=COLLECTION,
        query_vector=q_vec,
        limit=max(req.top_k * 3, 10),
    )
    scored = []
    for h in hits:
        payload = h.payload or {}
        doc_tokens = set(payload.get("tokens", []))
        overlap = len(q_tokens & doc_tokens) / max(len(q_tokens), 1)
        hybrid_score = round(0.55 * float(h.score) + 0.45 * overlap, 4)
        scored.append(
            {
                "doc_path": payload.get("doc_path", ""),
                "chunk_index": payload.get("chunk_index", 0),
                "score": hybrid_score,
                "vector_score": round(float(h.score), 4),
                "keyword_overlap": round(overlap, 4),
                "text": payload.get("text", ""),
            }
        )
    scored.sort(key=lambda x: x["score"], reverse=True)
    return {"query": req.query, "results": scored[: req.top_k]}
