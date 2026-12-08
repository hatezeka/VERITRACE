"""Genuine semantic and hybrid retrieval (B03.01).

* ``LoopbackEmbeddingProvider`` calls an OpenAI-compatible ``/v1/embeddings``
  endpoint on a loopback IP literal, with proxies disabled and every redirect
  refused (the same opener as the chat provider). Model identity, revision and
  file SHA-256 are declared by the operator and recorded verbatim.
* ``DenseRetriever`` ranks chunks by cosine similarity of L2-normalised
  embeddings. It reuses the lexical retriever's tenant indexes, its
  authorize-before-ranking universe and its hydration recheck, so the
  authorization boundary is identical to BM25: unauthorized chunks are never
  scored. A chunk vector depends only on that chunk's text, so no statistic
  crosses scopes.
* ``HybridRetriever`` fuses BM25 and dense rankings with reciprocal-rank
  fusion (RRF, k=60) over the same authorized universe.

No embedding is ever simulated outside tests: ``ScriptedEmbeddingProvider``
in the test suite is labelled ``simulated``.
"""
from __future__ import annotations

import json
import math
import urllib.error
from dataclasses import dataclass, field
from typing import Any

from .contracts import AuthorizationContext, sha256_hex
from .providers import RedirectRefused, _is_loopback, loopback_opener
from .retrieval import (
    EmbeddingProvider,
    LexicalRetriever,
    RetrievalFilters,
    RetrievalResult,
    SemanticRetrievalUnavailable,
)

DENSE_VERSION = "b03-dense-1"
HYBRID_VERSION = "b03-hybrid-rrf-1"
RRF_K = 60


@dataclass(frozen=True)
class EmbeddingIdentity:
    provider: str
    model_id: str
    repository: str
    revision: str
    file_name: str
    file_sha256: str
    licence: str
    hosting: str
    dimensions: int
    query_prefix: str
    document_prefix: str
    simulated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


class LoopbackEmbeddingProvider(EmbeddingProvider):
    """Embeddings from a loopback OpenAI-compatible server; never follows redirects."""

    max_batch = 32
    max_text_chars = 6_000

    def __init__(self, base_url: str, identity: EmbeddingIdentity, *, http_timeout: float = 120.0) -> None:
        if not _is_loopback(base_url):
            raise SemanticRetrievalUnavailable("only http loopback IP endpoints are permitted")
        if identity.simulated:
            raise SemanticRetrievalUnavailable("identity must describe a genuine model")
        self.base_url = base_url.rstrip("/")
        self._identity = identity
        self.http_timeout = http_timeout
        self.calls = 0

    def identity(self) -> dict[str, Any]:
        return {**self._identity.to_dict(), "available": True}

    def embed_role(self, texts: list[str], role: str) -> list[list[float]]:
        prefix = self._identity.query_prefix if role == "query" else self._identity.document_prefix
        out: list[list[float]] = []
        for i in range(0, len(texts), self.max_batch):
            batch = texts[i : i + self.max_batch]
            if any(not isinstance(t, str) or len(t) > self.max_text_chars for t in batch):
                raise SemanticRetrievalUnavailable("EMBEDDING_INPUT_INVALID")
            out.extend(self._post([prefix + t for t in batch]))
        return out

    def embed(self, texts: list[str]) -> list[list[float]]:
        return self.embed_role(texts, "document")

    def _post(self, inputs: list[str]) -> list[list[float]]:
        import urllib.request

        payload = json.dumps({"model": self._identity.model_id, "input": inputs}).encode("utf-8")
        req = urllib.request.Request(self.base_url + "/v1/embeddings", data=payload, headers={"Content-Type": "application/json"}, method="POST")
        limit = 64 * 1024 + len(inputs) * self._identity.dimensions * 32
        try:
            with loopback_opener().open(req, timeout=self.http_timeout) as resp:
                raw = resp.read(limit + 1)
        except RedirectRefused as exc:
            raise SemanticRetrievalUnavailable(f"REDIRECT_REFUSED {exc.code}") from None
        except (urllib.error.URLError, OSError) as exc:
            raise SemanticRetrievalUnavailable(f"EMBEDDING_ENDPOINT_UNAVAILABLE:{type(exc).__name__}") from None
        self.calls += 1
        if len(raw) > limit:
            raise SemanticRetrievalUnavailable("EMBEDDING_RESPONSE_TOO_LARGE")
        try:
            data = json.loads(raw.decode("utf-8"))["data"]
            rows = sorted(data, key=lambda d: d["index"])
            vecs = [[float(x) for x in r["embedding"]] for r in rows]
        except (ValueError, KeyError, TypeError, AttributeError):
            raise SemanticRetrievalUnavailable("EMBEDDING_RESPONSE_MALFORMED") from None
        if len(vecs) != len(inputs) or [r["index"] for r in rows] != list(range(len(inputs))):
            raise SemanticRetrievalUnavailable("EMBEDDING_RESPONSE_MISALIGNED")
        for v in vecs:
            if len(v) != self._identity.dimensions or not all(math.isfinite(x) for x in v):
                raise SemanticRetrievalUnavailable("EMBEDDING_DIMENSION_OR_VALUE_INVALID")
        return vecs


def _normalise(v: list[float]) -> tuple[float, ...]:
    n = math.sqrt(sum(x * x for x in v))
    if n == 0.0:
        raise SemanticRetrievalUnavailable("EMBEDDING_ZERO_VECTOR")
    return tuple(x / n for x in v)


@dataclass
class _VectorStore:
    # (tenant, chunk_id) -> (text sha256, unit vector); content-addressed so edits re-embed
    vectors: dict[tuple[str, str], tuple[str, tuple[float, ...]]] = field(default_factory=dict)


class DenseRetriever:
    """Cosine ranking over the lexical retriever's authorized universe."""

    def __init__(self, lexical: LexicalRetriever, provider: EmbeddingProvider) -> None:
        self.lexical = lexical
        self.store = lexical.store
        self.limits = lexical.limits
        self.provider = provider
        self._vs = _VectorStore()
        self.embedded_chunks = 0

    def incomplete_documents(self, auth: AuthorizationContext) -> dict[str, str]:
        return self.lexical.incomplete_documents(auth)

    def _role_embed(self, texts: list[str], role: str) -> list[list[float]]:
        fn = getattr(self.provider, "embed_role", None)
        return fn(texts, role) if fn else self.provider.embed(texts)

    def _ensure_vectors(self, tenant: str, chunk_ids: list[str]) -> None:
        idx = self.lexical._indexes.get(tenant)
        if idx is None:
            return
        todo = []
        for cid in chunk_ids:
            ch = idx.chunks[cid]
            digest = sha256_hex(ch.text.encode("utf-8"))
            cur = self._vs.vectors.get((tenant, cid))
            if cur is None or cur[0] != digest:
                todo.append((cid, digest, ch.text))
        if not todo:
            return
        vecs = self._role_embed([t for _, _, t in todo], "document")
        for (cid, digest, _), v in zip(todo, vecs):
            self._vs.vectors[(tenant, cid)] = (digest, _normalise(v))
        self.embedded_chunks += len(todo)

    def rank(self, auth: AuthorizationContext, query: str, k: int, filters: RetrievalFilters) -> tuple[RetrievalResult | None, list[tuple[str, float, tuple[str, ...], str | None]], frozenset[str], int]:
        lex = self.lexical
        if not isinstance(query, str) or not query.strip() or len(query) > self.limits.max_query_chars or not 1 <= k <= 100:
            return RetrievalResult("INVALID_QUERY", [], [], 0, 0, 0, [], [], retriever=DENSE_VERSION), [], frozenset(), 0
        if lex.index_stale():
            lex.build()
        allowed, unavailable, _ = lex._authorized_universe(auth, filters)
        if not allowed:
            return RetrievalResult("NO_AUTHORIZED_EVIDENCE", [], [], 0, 0, unavailable, [], [], retriever=DENSE_VERSION), [], allowed, unavailable
        # Authorization BEFORE ranking: only chunks in the scope's universe are embedded and scored.
        self._ensure_vectors(auth.tenant_id, sorted(allowed))
        q = _normalise(self._role_embed([query], "query")[0])
        idx = lex._indexes[auth.tenant_id]
        scores = {cid: sum(a * b for a, b in zip(q, self._vs.vectors[(auth.tenant_id, cid)][1])) for cid in allowed}

        def order(cid: str) -> tuple[float, str, int, int]:
            ch = idx.chunks[cid]
            return (-scores[cid], ch.document_id, ch.document_version, ch.index)

        out: list[tuple[str, float, tuple[str, ...], str | None]] = []
        seen: set[str] = set()
        for cid in sorted(scores, key=order):
            norm = sha256_hex(" ".join(idx.chunks[cid].text.casefold().split()).encode("utf-8"))
            if norm in seen:
                continue
            seen.add(norm)
            out.append((cid, scores[cid], (), None))
            if len(out) >= k:
                break
        return None, out, allowed, unavailable

    def search(self, auth: AuthorizationContext, query: str, *, k: int | None = None, filters: RetrievalFilters | None = None, use_cache: bool = False) -> RetrievalResult:
        filters = filters or RetrievalFilters()
        k = self.limits.top_k if k is None else k
        try:
            early, ranked, allowed, unavailable = self.rank(auth, query, k, filters)
        except SemanticRetrievalUnavailable as exc:
            return RetrievalResult("SEMANTIC_UNAVAILABLE", [], [], 0, 0, 0, [], [{"chunkId": "<none>", "reason": str(exc)}], retriever=DENSE_VERSION)
        if early is not None:
            return early
        if self.lexical.before_hydration is not None:
            self.lexical.before_hydration()
        hits, rejections = self.lexical._hydrate(auth, ranked)
        return RetrievalResult("OK" if hits else "EMPTY", hits, [], 0, len(allowed), unavailable, [], rejections, retriever=DENSE_VERSION)


class HybridRetriever:
    """Reciprocal-rank fusion of BM25 and dense rankings within one authorized universe."""

    def __init__(self, lexical: LexicalRetriever, dense: DenseRetriever, *, depth: int = 50, rrf_k: int = RRF_K) -> None:
        self.lexical = lexical
        self.dense = dense
        self.store = lexical.store
        self.limits = lexical.limits
        self.depth = depth
        self.rrf_k = rrf_k

    def incomplete_documents(self, auth: AuthorizationContext) -> dict[str, str]:
        return self.lexical.incomplete_documents(auth)

    def search(self, auth: AuthorizationContext, query: str, *, k: int | None = None, filters: RetrievalFilters | None = None, use_cache: bool = False) -> RetrievalResult:
        filters = filters or RetrievalFilters()
        k = self.limits.top_k if k is None else k
        lex_res = self.lexical.search(auth, query, k=min(self.depth, 100), filters=filters, use_cache=False)
        if lex_res.status in ("INVALID_QUERY", "NO_AUTHORIZED_EVIDENCE"):
            lex_res.retriever = HYBRID_VERSION
            return lex_res
        try:
            early, dense_ranked, allowed, unavailable = self.dense.rank(auth, query, min(self.depth, 100), filters)
        except SemanticRetrievalUnavailable as exc:
            return RetrievalResult("SEMANTIC_UNAVAILABLE", [], [], 0, 0, 0, [], [{"chunkId": "<none>", "reason": str(exc)}], retriever=HYBRID_VERSION)
        if early is not None:
            early.retriever = HYBRID_VERSION
            return early
        fused: dict[str, float] = {}
        terms: dict[str, tuple[str, ...]] = {}
        for rank, h in enumerate(lex_res.hits, start=1):
            fused[h.chunk.chunk_id] = fused.get(h.chunk.chunk_id, 0.0) + 1.0 / (self.rrf_k + rank)
            terms[h.chunk.chunk_id] = h.matched_terms
        for rank, (cid, _s, _t, _d) in enumerate(dense_ranked, start=1):
            fused[cid] = fused.get(cid, 0.0) + 1.0 / (self.rrf_k + rank)
        fused = {cid: s for cid, s in fused.items() if cid in allowed}  # defence in depth
        idx = self.lexical._indexes[auth.tenant_id]

        def order(cid: str) -> tuple[float, str, int, int]:
            ch = idx.chunks[cid]
            return (-fused[cid], ch.document_id, ch.document_version, ch.index)

        ranked = [(cid, fused[cid], terms.get(cid, ()), None) for cid in sorted(fused, key=order)[:k]]
        if self.lexical.before_hydration is not None:
            self.lexical.before_hydration()
        hits, rejections = self.lexical._hydrate(auth, ranked)
        return RetrievalResult(
            "OK" if hits else "EMPTY", hits, lex_res.query_terms, lex_res.dropped_query_terms, len(allowed), unavailable,
            lex_res.collapsed_duplicates, lex_res.hydration_rejections + rejections, retriever=HYBRID_VERSION,
        )
