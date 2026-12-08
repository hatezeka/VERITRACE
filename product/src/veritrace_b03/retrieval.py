"""Deterministic, authorization-aware lexical retrieval (Okapi BM25).

Design decisions (prototype):

* **Separate tenant indexes.** One inverted index per tenant partition, as the
  canonical business rule "Separate tenant indexes and caches" requires.
* **Authorize before ranking.** The candidate set is intersected with the
  caller's authorized, available chunk set *before* any score is computed.
* **Scope-local statistics.** N, df and avgdl are computed over the authorized
  candidate universe only, so scores cannot reveal unauthorized content.
* **Recheck at hydration.** Every ranked hit is re-fetched through the
  ``EvidenceStore`` with the same authorization and compared by digest.
* **Scope-partitioned cache.** Cache keys include the authorization scope
  digest and the store generation; cached hits are rehydrated anyway.

BM25 variant: score = sum_t idf(t) * tf*(k1+1) / (tf + k1*(1-b+b*dl/avgdl))
with idf(t) = ln(1 + (N - df + 0.5)/(df + 0.5)) (non-negative form, as used by
Lucene). Parameters k1=1.2, b=0.75 are fixed defaults, not tuned.
"""
from __future__ import annotations

import math
import re
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from .chunking import Chunk, chunk_document
from .contracts import AnalysisLimits, AuthorizationContext, Availability, ValidationError, canonical_json, sha256_hex
from .documents import EvidenceDocument, EvidenceStore, is_authorized

TOKENIZER_VERSION = "b03-tok-2"
RETRIEVER_VERSION = "b03-bm25-1"
_TOKEN = re.compile(r"[0-9a-z]+(?:[._\-/:@][0-9a-z]+)*")
STOPWORDS = frozenset(
    "a an and are as at be by did do does for from has have how in is it its of on or that the this to was were what when where which who why with".split()
)


def light_stem(tok: str) -> str:
    """Minimal deterministic suffix stripping for purely alphabetic tokens."""

    if not tok.isalpha():
        return tok
    for suf in ("ing", "ed", "es", "s"):
        if tok.endswith(suf) and len(tok) - len(suf) >= 4:
            return tok[: -len(suf)]
    return tok


def tokenize(text: str) -> list[str]:
    """Casefolded, lightly stemmed tokens; compound tokens (``cve-2026-0001``) also yield parts."""

    out: list[str] = []
    for m in _TOKEN.finditer(text.casefold()):
        tok = light_stem(m.group(0))
        if tok in STOPWORDS:
            continue
        out.append(tok)
        if any(c in tok for c in "._-/:@"):
            for part in re.split(r"[._\-/:@]", tok):
                if part and part not in STOPWORDS and part != tok:
                    out.append(part)
    return out


@dataclass(frozen=True)
class RetrievalFilters:
    source_types: frozenset[str] | None = None
    classifications: frozenset[str] | None = None
    document_ids: frozenset[str] | None = None
    observed_from: str | None = None  # inclusive, RFC 3339 Z strings compare lexically
    observed_to: str | None = None
    current_versions_only: bool = True

    def key(self) -> dict[str, Any]:
        return {
            "sourceTypes": sorted(self.source_types) if self.source_types else None,
            "classes": sorted(self.classifications) if self.classifications else None,
            "docs": sorted(self.document_ids) if self.document_ids else None,
            "from": self.observed_from,
            "to": self.observed_to,
            "current": self.current_versions_only,
        }

    def admits(self, doc: EvidenceDocument) -> bool:
        if self.source_types is not None and doc.source.source_type not in self.source_types:
            return False
        if self.classifications is not None and doc.classification not in self.classifications:
            return False
        if self.document_ids is not None and doc.document_id not in self.document_ids:
            return False
        if self.observed_from is not None and doc.observed_at < self.observed_from:
            return False
        if self.observed_to is not None and doc.observed_at > self.observed_to:
            return False
        return True


@dataclass(frozen=True)
class Hit:
    rank: int
    score: float
    chunk: Chunk
    document: EvidenceDocument
    matched_terms: tuple[str, ...]
    duplicate_of: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rank": self.rank,
            "score": round(self.score, 9),
            "chunkId": self.chunk.chunk_id,
            "documentId": self.chunk.document_id,
            "documentVersion": self.chunk.document_version,
            "start": self.chunk.start,
            "end": self.chunk.end,
            "byteStart": self.chunk.byte_start,
            "byteEnd": self.chunk.byte_end,
            "matchedTerms": list(self.matched_terms),
            "integrity": self.document.integrity.value,
            "sourceId": self.document.source.source_id,
            "attribution": self.document.source.attribution,
        }


@dataclass
class RetrievalResult:
    status: str  # OK | EMPTY | NO_AUTHORIZED_EVIDENCE | INVALID_QUERY | INDEX_UNAVAILABLE
    hits: list[Hit]
    query_terms: list[str]
    dropped_query_terms: int
    authorized_universe: int
    excluded_unavailable: int
    collapsed_duplicates: list[dict[str, str]]
    hydration_rejections: list[dict[str, str]]
    cache_hit: bool = False
    retriever: str = RETRIEVER_VERSION
    trace: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "retriever": self.retriever,
            "queryTerms": self.query_terms,
            "droppedQueryTerms": self.dropped_query_terms,
            "authorizedUniverse": self.authorized_universe,
            "excludedUnavailable": self.excluded_unavailable,
            "collapsedDuplicates": self.collapsed_duplicates,
            "hydrationRejections": self.hydration_rejections,
            "cacheHit": self.cache_hit,
            "hits": [h.to_dict() for h in self.hits],
        }


@dataclass
class _TenantIndex:
    tenant_id: str
    chunks: dict[str, Chunk] = field(default_factory=dict)
    lengths: dict[str, int] = field(default_factory=dict)
    tf: dict[str, Counter] = field(default_factory=dict)
    postings: dict[str, set[str]] = field(default_factory=dict)
    chunk_doc: dict[str, tuple[str, int]] = field(default_factory=dict)
    doc_chunks: dict[tuple[str, int], list[str]] = field(default_factory=dict)
    incomplete_docs: dict[tuple[str, int], str] = field(default_factory=dict)


class RetrievalCache:
    """Bounded LRU cache partitioned by authorization scope digest."""

    def __init__(self, capacity: int = 256) -> None:
        self.capacity = capacity
        self._data: OrderedDict[str, tuple[str, list[tuple[str, float, tuple[str, ...], str | None]]]] = OrderedDict()

    @staticmethod
    def make_key(scope_key: str, generation: int, query: str, filters: RetrievalFilters, k: int) -> str:
        return sha256_hex(canonical_json({"s": scope_key, "g": generation, "q": query, "f": filters.key(), "k": k}))

    def get(self, key: str, scope_key: str) -> list[tuple[str, float, tuple[str, ...], str | None]] | None:
        entry = self._data.get(key)
        if entry is None:
            return None
        if entry[0] != scope_key:  # defence in depth: key already includes scope
            return None
        self._data.move_to_end(key)
        return entry[1]

    def put(self, key: str, scope_key: str, value: list[tuple[str, float, tuple[str, ...], str | None]]) -> None:
        self._data[key] = (scope_key, value)
        self._data.move_to_end(key)
        while len(self._data) > self.capacity:
            self._data.popitem(last=False)

    def __len__(self) -> int:
        return len(self._data)


class LexicalRetriever:
    """BM25 retriever over tenant-partitioned indexes built from an EvidenceStore."""

    def __init__(
        self,
        store: EvidenceStore,
        limits: AnalysisLimits | None = None,
        *,
        k1: float = 1.2,
        b: float = 0.75,
        cache: RetrievalCache | None = None,
    ) -> None:
        self.store = store
        self.limits = limits or AnalysisLimits()
        self.k1 = k1
        self.b = b
        self.cache = cache if cache is not None else RetrievalCache()
        self._indexes: dict[str, _TenantIndex] = {}
        self._built_generation = -1
        self._universe_cache: OrderedDict[str, tuple[frozenset[str], int, float]] = OrderedDict()
        # Test hook: called between ranking and hydration (simulates concurrent revocation).
        self.before_hydration: Callable[[], None] | None = None

    # ------------------------------------------------------------------ index
    def build(self) -> dict[str, Any]:
        self._indexes = {}
        self._universe_cache.clear()
        stats = {"tenants": 0, "documents": 0, "chunks": 0, "incompleteDocuments": 0}
        for tenant in self.store.tenants():
            idx = _TenantIndex(tenant)
            for doc in self.store.tenant_documents(tenant):
                self._index_document(idx, doc)
                stats["documents"] += 1
            stats["chunks"] += len(idx.chunks)
            stats["incompleteDocuments"] += len(idx.incomplete_docs)
            self._indexes[tenant] = idx
            stats["tenants"] += 1
        self._built_generation = self.store.generation
        return stats

    def _index_document(self, idx: _TenantIndex, doc: EvidenceDocument) -> None:
        report = chunk_document(doc, self.limits)
        if not report.complete:
            idx.incomplete_docs[(doc.document_id, doc.version)] = report.reason or "INCOMPLETE"
        ids = []
        for ch in report.chunks:
            toks = tokenize(ch.text)
            c = Counter(toks)
            idx.chunks[ch.chunk_id] = ch
            idx.lengths[ch.chunk_id] = len(toks)
            idx.tf[ch.chunk_id] = c
            idx.chunk_doc[ch.chunk_id] = (doc.document_id, doc.version)
            for t in c:
                idx.postings.setdefault(t, set()).add(ch.chunk_id)
            ids.append(ch.chunk_id)
        idx.doc_chunks[(doc.document_id, doc.version)] = ids

    def index_stale(self) -> bool:
        return self._built_generation != self.store.generation

    def incomplete_documents(self, auth: AuthorizationContext) -> dict[str, str]:
        idx = self._indexes.get(auth.tenant_id)
        if idx is None:
            return {}
        out = {}
        for (did, v), reason in idx.incomplete_docs.items():
            if self.store.get(auth, did, v) is not None:
                out[f"{did}@v{v}"] = reason
        return out

    # ------------------------------------------------------------------ query
    def _authorized_universe(self, auth: AuthorizationContext, filters: RetrievalFilters) -> tuple[frozenset[str], int, float]:
        ukey = sha256_hex(canonical_json({"s": auth.scope_key(), "g": self.store.generation, "f": filters.key()}))
        hit = self._universe_cache.get(ukey)
        if hit is not None:
            return hit
        docs = {}
        unavailable = 0
        visible = self.store.authorized_documents(auth)
        latest: dict[str, int] = {}
        for doc in visible:
            latest[doc.document_id] = max(latest.get(doc.document_id, 0), doc.version)
        for doc in visible:
            if not filters.admits(doc):
                continue
            # "Current" is judged among versions visible to this scope only (no disclosure).
            if filters.current_versions_only and doc.version != latest[doc.document_id]:
                continue
            if doc.availability is not Availability.AVAILABLE:
                unavailable += 1
                continue
            docs[(doc.document_id, doc.version)] = doc
        idx = self._indexes.get(auth.tenant_id)
        allowed: set[str] = set()
        if idx is not None:
            for key in docs:
                allowed.update(idx.doc_chunks.get(key, ()))
        avgdl = (sum(idx.lengths[c] for c in allowed) / len(allowed)) if (idx is not None and allowed) else 0.0
        result = (frozenset(allowed), unavailable, avgdl)
        self._universe_cache[ukey] = result
        while len(self._universe_cache) > 64:
            self._universe_cache.popitem(last=False)
        return result

    def search(
        self,
        auth: AuthorizationContext,
        query: str,
        *,
        k: int | None = None,
        filters: RetrievalFilters | None = None,
        use_cache: bool = True,
    ) -> RetrievalResult:
        filters = filters or RetrievalFilters()
        k = self.limits.top_k if k is None else k
        if not isinstance(query, str) or not query.strip() or len(query) > self.limits.max_query_chars:
            return RetrievalResult("INVALID_QUERY", [], [], 0, 0, 0, [], [])
        if not 1 <= k <= 100:
            return RetrievalResult("INVALID_QUERY", [], [], 0, 0, 0, [], [])
        if self.index_stale():
            # Never serve from an index that disagrees with the store (e.g. revocation).
            self.build()
        terms_all = list(dict.fromkeys(tokenize(query)))
        terms = terms_all[: self.limits.max_query_terms]
        dropped = len(terms_all) - len(terms)
        if not terms:
            return RetrievalResult("INVALID_QUERY", [], [], dropped, 0, 0, [], [])
        allowed, unavailable, avgdl = self._authorized_universe(auth, filters)
        if not allowed:
            return RetrievalResult("NO_AUTHORIZED_EVIDENCE", [], terms, dropped, 0, unavailable, [], [])
        scope_key = auth.scope_key()
        ckey = RetrievalCache.make_key(scope_key, self.store.generation, " ".join(terms), filters, k)
        cached = self.cache.get(ckey, scope_key) if use_cache else None
        ranked: list[tuple[str, float, tuple[str, ...], str | None]]
        collapsed: list[dict[str, str]] = []
        if cached is not None:
            ranked = cached
            cache_hit = True
        else:
            ranked, collapsed = self._rank(auth.tenant_id, terms, allowed, avgdl, k)
            if use_cache:
                self.cache.put(ckey, scope_key, ranked)
            cache_hit = False
        if self.before_hydration is not None:
            self.before_hydration()
        hits, rejections = self._hydrate(auth, ranked)
        status = "OK" if hits else "EMPTY"
        res = RetrievalResult(status, hits, terms, dropped, len(allowed), unavailable, collapsed, rejections, cache_hit)
        return res

    def _rank(self, tenant: str, terms: list[str], allowed: frozenset[str], avgdl: float, k: int) -> tuple[list[tuple[str, float, tuple[str, ...], str | None]], list[dict[str, str]]]:
        idx = self._indexes[tenant]
        n = len(allowed)
        scores: dict[str, float] = {}
        matched: dict[str, list[str]] = {}
        for t in terms:
            post = idx.postings.get(t)
            if not post:
                continue
            cand = post & allowed  # authorization applied BEFORE scoring
            df = len(cand)
            if df == 0:
                continue
            idf = math.log(1.0 + (n - df + 0.5) / (df + 0.5))
            for cid in cand:
                tf = idx.tf[cid][t]
                dl = idx.lengths[cid]
                denom = tf + self.k1 * (1.0 - self.b + self.b * (dl / avgdl if avgdl else 0.0))
                scores[cid] = scores.get(cid, 0.0) + idf * tf * (self.k1 + 1.0) / denom
                matched.setdefault(cid, []).append(t)

        def order(cid: str) -> tuple[float, str, int, int]:
            ch = idx.chunks[cid]
            return (-scores[cid], ch.document_id, ch.document_version, ch.index)

        ordered = sorted(scores, key=order)
        out: list[tuple[str, float, tuple[str, ...], str | None]] = []
        seen_text: dict[str, str] = {}
        collapsed: list[dict[str, str]] = []
        for cid in ordered:
            ch = idx.chunks[cid]
            norm = sha256_hex(" ".join(ch.text.casefold().split()).encode("utf-8"))
            if norm in seen_text:
                collapsed.append({"chunkId": cid, "duplicateOf": seen_text[norm]})
                continue
            seen_text[norm] = cid
            out.append((cid, scores[cid], tuple(matched[cid]), None))
            if len(out) >= k:
                break
        return out, collapsed

    def _hydrate(self, auth: AuthorizationContext, ranked: Iterable[tuple[str, float, tuple[str, ...], str | None]]) -> tuple[list[Hit], list[dict[str, str]]]:
        idx = self._indexes.get(auth.tenant_id)
        hits: list[Hit] = []
        rejections: list[dict[str, str]] = []
        for cid, score, terms, dup in ranked:
            ch = idx.chunks.get(cid) if idx else None
            if ch is None:
                rejections.append({"chunkId": "<withheld>", "reason": "NOT_VISIBLE"})
                continue
            doc = self.store.get(auth, ch.document_id, ch.document_version)
            if doc is None:
                # Do not echo identifiers of evidence that is no longer visible.
                rejections.append({"chunkId": "<withheld>", "reason": "NOT_VISIBLE"})
                continue
            if doc.availability is not Availability.AVAILABLE:
                rejections.append({"chunkId": cid, "reason": f"AVAILABILITY_{doc.availability.value}"})
                continue
            if not is_authorized(doc, auth) or doc.text[ch.start : ch.end] != ch.text:
                rejections.append({"chunkId": "<withheld>", "reason": "HYDRATION_MISMATCH"})
                continue
            hits.append(Hit(len(hits) + 1, score, ch, doc, terms, dup))
        return hits, rejections


class SemanticRetrievalUnavailable(RuntimeError):
    pass


class EmbeddingProvider:
    """Interface for an authorized embedding model (none is available in B03)."""

    def identity(self) -> dict[str, Any]:  # pragma: no cover - interface
        raise NotImplementedError

    def embed(self, texts: list[str]) -> list[list[float]]:  # pragma: no cover - interface
        raise NotImplementedError


class UnavailableEmbeddingProvider(EmbeddingProvider):
    """Explicitly unavailable: no licensed embedding model was verified (PD-06/PD-07)."""

    reason = "NO_AUTHORIZED_EMBEDDING_MODEL"

    def identity(self) -> dict[str, Any]:
        return {"provider": "none", "available": False, "reason": self.reason}

    def embed(self, texts: list[str]) -> list[list[float]]:
        raise SemanticRetrievalUnavailable(self.reason)


class SemanticRetriever:
    """Semantic retrieval interface retained; never simulates embeddings.

    With an unavailable provider every search returns status
    ``SEMANTIC_UNAVAILABLE``. A future provider must be identity- and
    licence-verified before use; scope filtering must reuse the same
    authorize-before-ranking universe as ``LexicalRetriever``.
    """

    def __init__(self, provider: EmbeddingProvider) -> None:
        self.provider = provider

    def search(self, auth: AuthorizationContext, query: str, k: int = 8) -> dict[str, Any]:
        try:
            self.provider.embed([query])
        except SemanticRetrievalUnavailable as exc:
            return {"status": "SEMANTIC_UNAVAILABLE", "reason": str(exc), "hits": []}
        raise ValidationError("SEMANTIC_NOT_IMPLEMENTED", "no verified embedding model integration exists")
