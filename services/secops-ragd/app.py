"""CyberFlight RAGD — Qdrant-backed policy & runbook hybrid search.

Supports dense semantic embeddings (e.g. bge-m3 via local Ollama /api/embeddings)
with automatic fallback to deterministic 384-dim hashed vectors when no embedding
endpoint is reachable.
"""
import hashlib
import hmac
import math
import os
import re
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Dict, List, Optional

import httpx
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel
from qdrant_client import QdrantClient
from qdrant_client.models import Distance, PointStruct, VectorParams

QDRANT_URL = os.environ.get("QDRANT_URL", "http://secops-qdrant:6333")
COLLECTION = os.environ.get("RAG_COLLECTION", "cyberflight_policies")
POLICIES_DIR = Path(os.environ.get("POLICIES_DIR", "/policies"))
EMBED_BASE_URL = os.environ.get("EMBED_BASE_URL", "").rstrip("/")
EMBED_MODEL = os.environ.get("EMBED_MODEL", "bge-m3:latest")
EMBED_TIMEOUT = float(os.environ.get("EMBED_TIMEOUT_SECONDS", "15"))
RAGD_API_TOKEN = os.environ.get("RAGD_API_TOKEN", "").strip()
HASH_DIM = 384

TOKEN_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.\-:]*")
STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "are", "was", "were",
    "have", "has", "not", "but", "into", "can", "will", "all", "any", "its",
}

_state: Dict[str, object] = {
    "embedding_mode": "local-hash-hybrid",
    "embedding_model": "blake2b-hash-384",
    "vector_dim": HASH_DIM,
    "files": {},
    "chunks": 0,
}


def embed_hash(text: str) -> List[float]:
    vec = [0.0] * HASH_DIM
    tokens = [t.lower() for t in TOKEN_RE.findall(text) if len(t) > 1]
    filtered = [t for t in tokens if t not in STOPWORDS]
    features = list(filtered) + [
        f"{filtered[i]}_{filtered[i+1]}" for i in range(len(filtered) - 1)
    ]
    for t in filtered:
        if "-" in t:
            features.extend(p for p in t.split("-") if len(p) > 1)
    for feat in features:
        h = int.from_bytes(hashlib.blake2b(feat.encode(), digest_size=8).digest(), "little")
        idx = h % HASH_DIM
        sign = 1.0 if ((h >> 32) & 1) == 0 else -1.0
        vec[idx] += sign
    norm = math.sqrt(sum(x * x for x in vec))
    return [x / norm for x in vec] if norm > 0 else vec


def embed_remote(text: str) -> Optional[List[float]]:
    if not EMBED_BASE_URL:
        return None
    try:
        with httpx.Client(timeout=EMBED_TIMEOUT) as client:
            r = client.post(
                f"{EMBED_BASE_URL}/api/embeddings",
                json={"model": EMBED_MODEL, "prompt": text[:4000]},
            )
            r.raise_for_status()
            emb = r.json().get("embedding")
            if isinstance(emb, list) and len(emb) >= 64:
                return [float(x) for x in emb]
    except Exception:
        return None
    return None


def probe_embedding_backend() -> tuple[str, str, int]:
    test_vec = embed_remote("CyberFlight policy embedding probe")
    if test_vec:
        mode = f"{EMBED_MODEL.split(':')[0]}-hybrid"
        return mode, EMBED_MODEL, len(test_vec)
    return "local-hash-hybrid", "blake2b-hash-384", HASH_DIM


def embed_text(text: str, use_remote: bool) -> List[float]:
    if use_remote:
        vec = embed_remote(text)
        if vec is not None:
            return vec
    return embed_hash(text)


def chunk_markdown(text: str, max_chars: int = 1200) -> List[str]:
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
    return QdrantClient(url=QDRANT_URL, timeout=15)


def reindex_all() -> dict:
    mode, model_name, dim = probe_embedding_backend()
    use_remote = mode != "local-hash-hybrid"
    client = get_client()
    if client.collection_exists(COLLECTION):
        client.delete_collection(COLLECTION)
    client.create_collection(
        collection_name=COLLECTION,
        vectors_config=VectorParams(size=dim, distance=Distance.COSINE),
    )

    points: List[PointStruct] = []
    files_map: Dict[str, int] = {}
    pid = 1
    for p in sorted(POLICIES_DIR.rglob("*")):
        if not p.is_file() or p.suffix.lower() not in {".md", ".yaml", ".yml", ".txt"}:
            continue
        rel = str(p.relative_to(POLICIES_DIR))
        content = p.read_text(encoding="utf-8", errors="replace")
        chunks = chunk_markdown(content)
        for ci, chunk in enumerate(chunks):
            vec = embed_text(f"{rel}\n{chunk}", use_remote=use_remote)
            if len(vec) != dim:
                # Safety fallback if remote call failed mid-reindex
                use_remote = False
                mode, model_name, dim = "local-hash-hybrid", "blake2b-hash-384", HASH_DIM
                return reindex_hash_only(client, files_map)
            points.append(
                PointStruct(
                    id=pid,
                    vector=vec,
                    payload={
                        "doc_path": rel,
                        "chunk_index": ci,
                        "text": chunk,
                        "tokens": sorted(
                            set(
                                t.lower()
                                for t in TOKEN_RE.findall(f"{rel} {chunk}")
                                if t.lower() not in STOPWORDS
                            )
                        ),
                    },
                )
            )
            pid += 1
        files_map[rel] = len(chunks)

    if points:
        client.upsert(collection_name=COLLECTION, points=points)

    _state.update(
        {
            "embedding_mode": mode,
            "embedding_model": model_name,
            "vector_dim": dim,
            "files": files_map,
            "chunks": len(points),
        }
    )
    return {
        "service": "CyberFlight RAGD",
        "collection": COLLECTION,
        "embedding_mode": mode,
        "embedding_model": model_name,
        "vector_dim": dim,
        "files_indexed": len(files_map),
        "chunks_indexed": len(points),
    }


def reindex_hash_only(client: QdrantClient, files_map: Dict[str, int]) -> dict:
    if client.collection_exists(COLLECTION):
        client.delete_collection(COLLECTION)
    client.create_collection(
        collection_name=COLLECTION,
        vectors_config=VectorParams(size=HASH_DIM, distance=Distance.COSINE),
    )
    points: List[PointStruct] = []
    files_map.clear()
    pid = 1
    for p in sorted(POLICIES_DIR.rglob("*")):
        if not p.is_file() or p.suffix.lower() not in {".md", ".yaml", ".yml", ".txt"}:
            continue
        rel = str(p.relative_to(POLICIES_DIR))
        chunks = chunk_markdown(p.read_text(encoding="utf-8", errors="replace"))
        for ci, chunk in enumerate(chunks):
            points.append(
                PointStruct(
                    id=pid,
                    vector=embed_hash(f"{rel}\n{chunk}"),
                    payload={
                        "doc_path": rel,
                        "chunk_index": ci,
                        "text": chunk,
                        "tokens": sorted(
                            set(
                                t.lower()
                                for t in TOKEN_RE.findall(f"{rel} {chunk}")
                                if t.lower() not in STOPWORDS
                            )
                        ),
                    },
                )
            )
            pid += 1
        files_map[rel] = len(chunks)
    if points:
        client.upsert(collection_name=COLLECTION, points=points)
    _state.update(
        {
            "embedding_mode": "local-hash-hybrid",
            "embedding_model": "blake2b-hash-384",
            "vector_dim": HASH_DIM,
            "files": files_map,
            "chunks": len(points),
        }
    )
    return {
        "service": "CyberFlight RAGD",
        "collection": COLLECTION,
        "embedding_mode": "local-hash-hybrid",
        "embedding_model": "blake2b-hash-384",
        "vector_dim": HASH_DIM,
        "files_indexed": len(files_map),
        "chunks_indexed": len(points),
    }


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        res = reindex_all()
        print(f"CyberFlight RAGD startup reindex: {res}", flush=True)
    except Exception as e:
        print(f"CyberFlight RAGD startup warning: {e}", flush=True)
    yield


app = FastAPI(title="CyberFlight RAGD", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


class SearchRequest(BaseModel):
    query: str
    top_k: int = 4


@app.get("/health")
def health():
    try:
        client = get_client()
        exists = client.collection_exists(COLLECTION)
        count = client.count(COLLECTION).count if exists else 0
        return {
            "status": "ok",
            "service": "CyberFlight RAGD",
            "collection": COLLECTION,
            "embedding_mode": _state["embedding_mode"],
            "embedding_model": _state["embedding_model"],
            "vector_dim": _state["vector_dim"],
            "chunks": count,
            "files": len(_state["files"]),
        }
    except Exception as e:
        return {"status": "degraded", "service": "CyberFlight RAGD", "error": str(e)}


@app.get("/docs")
@app.get("/policies")
def list_docs():
    return {
        "service": "CyberFlight RAGD",
        "collection": COLLECTION,
        "embedding_mode": _state["embedding_mode"],
        "files": [{"path": k, "chunks": v} for k, v in sorted(_state["files"].items())],
    }


@app.post("/reindex")
def reindex(request: Request):
    if RAGD_API_TOKEN:
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer ") or not hmac.compare_digest(auth[7:].strip(), RAGD_API_TOKEN):
            raise HTTPException(status_code=401, detail="Unauthorized")
    return reindex_all()


@app.post("/search")
def search(req: SearchRequest):
    client = get_client()
    use_remote = _state["embedding_mode"] != "local-hash-hybrid"
    q_tokens = {
        t.lower()
        for t in TOKEN_RE.findall(req.query)
        if len(t) > 1 and t.lower() not in STOPWORDS
    }
    degraded = False
    search_mode = "hybrid"
    q_vec = embed_remote(req.query) if use_remote else embed_hash(req.query)
    if q_vec is None or len(q_vec) != int(_state["vector_dim"]):
        if use_remote:
            # Explicit keyword-only fallback instead of silent zero-vector search
            degraded = True
            search_mode = "keyword-fallback"
            scrolled, _ = client.scroll(collection_name=COLLECTION, limit=200, with_payload=True, with_vectors=False)
            scored = []
            for h in scrolled:
                payload = h.payload or {}
                doc_tokens = set(payload.get("tokens", []))
                overlap = len(q_tokens & doc_tokens) / max(len(q_tokens), 1)
                scored.append(
                    {
                        "doc_path": payload.get("doc_path", ""),
                        "chunk_index": payload.get("chunk_index", 0),
                        "score": round(overlap, 4),
                        "vector_score": None,
                        "keyword_overlap": round(overlap, 4),
                        "text": payload.get("text", ""),
                    }
                )
            scored.sort(key=lambda x: x["score"], reverse=True)
            return {
                "service": "CyberFlight RAGD",
                "embedding_mode": _state["embedding_mode"],
                "search_mode": search_mode,
                "degraded": degraded,
                "query": req.query,
                "results": scored[: req.top_k],
            }
        q_vec = embed_hash(req.query)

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
        vec_w = 0.65 if use_remote else 0.55
        kw_w = 1.0 - vec_w
        hybrid_score = round(vec_w * float(h.score) + kw_w * overlap, 4)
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
    return {
        "service": "CyberFlight RAGD",
        "embedding_mode": _state["embedding_mode"],
        "search_mode": search_mode,
        "degraded": degraded,
        "query": req.query,
        "results": scored[: req.top_k],
    }
