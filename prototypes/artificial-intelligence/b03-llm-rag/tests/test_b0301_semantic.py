"""B03.01 semantic / hybrid retrieval software tests.

``HashingEmbeddingDouble`` is a deterministic TEST DOUBLE (``simulated=True``):
these tests check authorization, ranking mechanics, fusion and failure
handling. They say nothing about semantic retrieval quality.
"""
import hashlib
import json
import math
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from helpers import auth, raw_doc, store_of
from veritrace_b03.contracts import AnalysisLimits, Availability
from veritrace_b03.documents import parse_document
from veritrace_b03.retrieval import EmbeddingProvider, LexicalRetriever, SemanticRetrievalUnavailable, tokenize
from veritrace_b03.semantic import (
    DENSE_VERSION,
    HYBRID_VERSION,
    DenseRetriever,
    EmbeddingIdentity,
    HybridRetriever,
    LoopbackEmbeddingProvider,
)

DIM = 64


class HashingEmbeddingDouble(EmbeddingProvider):
    """TEST DOUBLE: signed feature hashing of tokens. Not a model."""

    simulated = True

    def __init__(self):
        self.seen: list[tuple[str, str]] = []

    def identity(self):
        return {"provider": "test-double", "simulated": True}

    def embed_role(self, texts, role):
        out = []
        for t in texts:
            self.seen.append((role, t))
            v = [0.0] * DIM
            for tok in tokenize(t):
                h = int.from_bytes(hashlib.sha256(tok.encode()).digest()[:4], "big")
                v[h % DIM] += 1.0 if (h >> 8) & 1 else -1.0
            if not any(v):
                v[0] = 1.0
            out.append(v)
        return out

    def embed(self, texts):
        return self.embed_role(texts, "document")


def _setup(*raws, **kw):
    store = store_of(*raws)
    lex = LexicalRetriever(store, AnalysisLimits())
    lex.build()
    prov = HashingEmbeddingDouble()
    dense = DenseRetriever(lex, prov)
    return store, lex, prov, dense, HybridRetriever(lex, dense, **kw)


def test_dense_ranks_only_authorized_chunks_and_never_embeds_others():
    _, _, prov, dense, _ = _setup(
        raw_doc("a", "Host ws-1 contacted 192.0.2.7 on port 443."),
        raw_doc("b", "Host ws-1 contacted 192.0.2.7 on port 443 again.", tenant="t2"),
        raw_doc("c", "Host ws-1 contacted 192.0.2.7 via proxy.", cases=["c9"]),
        raw_doc("d", "Host ws-1 contacted 192.0.2.7 secretly.", classification="RESTRICTED"),
    )
    res = dense.search(auth(allowed_classifications=frozenset({"PUBLIC", "INTERNAL"})), "Which host contacted 192.0.2.7?")
    assert res.status == "OK" and res.retriever == DENSE_VERSION
    assert {h.document.document_id for h in res.hits} == {"a"}
    embedded_docs = [t for role, t in prov.seen if role == "document"]
    assert all("again" not in t and "proxy" not in t and "secretly" not in t for t in embedded_docs)
    assert ("query", "Which host contacted 192.0.2.7?") in prov.seen


def test_dense_query_role_and_stable_ties():
    _, _, _, dense, _ = _setup(raw_doc("b", "alpha beta."), raw_doc("a", "alpha beta."))
    r = dense.search(auth(), "alpha beta")
    # identical text collapses to the lexicographically first document
    assert [h.document.document_id for h in r.hits] == ["a"]


def test_dense_empty_and_invalid():
    _, _, _, dense, hyb = _setup(raw_doc("a", "alpha."))
    assert dense.search(auth(tenant="nobody"), "alpha").status == "NO_AUTHORIZED_EVIDENCE"
    assert dense.search(auth(), "   ").status == "INVALID_QUERY"
    assert hyb.search(auth(), "").status == "INVALID_QUERY"


def test_dense_revocation_before_hydration_is_rejected():
    store, lex, _, dense, _ = _setup(raw_doc("a", "alpha beta."), raw_doc("b", "alpha gamma."))
    lex.before_hydration = lambda: store.set_availability("t1", "a", 1, Availability.REVOKED)
    r = dense.search(auth(), "alpha beta")
    assert all(h.document.document_id != "a" for h in r.hits)
    assert any(x["reason"].startswith("AVAILABILITY") for x in r.hydration_rejections)


def test_hybrid_fuses_with_rrf_within_scope():
    _, lex, _, dense, hyb = _setup(
        raw_doc("a", "Host ws-1 contacted 192.0.2.7 on port 443."),
        raw_doc("b", "The scheduled task updater was created on ws-1."),
        raw_doc("x", "Host ws-1 contacted 192.0.2.7 on port 443.", tenant="t2"),
    )
    r = hyb.search(auth(), "Which host contacted 192.0.2.7?", k=2)
    assert r.retriever == HYBRID_VERSION and r.status == "OK"
    assert r.hits[0].document.document_id == "a"
    assert all(h.document.tenant_id == "t1" for h in r.hits)
    # RRF score of the top hit: ranked first by both lists -> 2/(60+1)
    assert math.isclose(r.hits[0].score, 2 / 61)


def test_semantic_unavailable_is_reported_not_simulated():
    class Down(EmbeddingProvider):
        def embed(self, texts):
            raise SemanticRetrievalUnavailable("DOWN")

    store = store_of(raw_doc("a", "alpha."))
    lex = LexicalRetriever(store, AnalysisLimits())
    lex.build()
    d = DenseRetriever(lex, Down())
    assert d.search(auth(), "alpha").status == "SEMANTIC_UNAVAILABLE"
    assert HybridRetriever(lex, d).search(auth(), "alpha").status == "SEMANTIC_UNAVAILABLE"


def test_content_addressed_vectors_reembed_on_change():
    store, lex, prov, dense, _ = _setup(raw_doc("a", "alpha."))
    dense.search(auth(), "alpha")
    n = dense.embedded_chunks
    dense.search(auth(), "alpha")
    assert dense.embedded_chunks == n  # cached
    store.register(parse_document(raw_doc("a", "alpha revised.", version=2)))
    dense.search(auth(), "alpha")
    assert dense.embedded_chunks > n


# ---- LoopbackEmbeddingProvider over HTTP ------------------------------------

IDENT = EmbeddingIdentity("local", "emb", "org/repo", "rev", "f.gguf", "0" * 64, "Apache-2.0", "loopback", 3, "search_query: ", "search_document: ")


class _Emb(BaseHTTPRequestHandler):
    mode = "ok"
    bodies: list = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        _Emb.bodies.append((dict(self.headers), body))
        if _Emb.mode == "redirect":
            self.send_response(307)
            self.send_header("Location", "http://198.51.100.9/x")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        n = len(body["input"])
        rows = [{"index": i, "embedding": [1.0, float(i), 0.5]} for i in range(n)]
        if _Emb.mode == "dims":
            rows[0]["embedding"] = [1.0]
        if _Emb.mode == "nan":
            out = json.dumps({"data": rows}).replace("0.5", "NaN").encode()
        elif _Emb.mode == "short":
            out = json.dumps({"data": rows[:-1]}).encode()
        elif _Emb.mode == "junk":
            out = b"{"
        else:
            out = json.dumps({"data": list(reversed(rows))}).encode()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(out)


def _srv():
    s = HTTPServer(("127.0.0.1", 0), _Emb)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def test_loopback_embedding_prefixes_order_and_no_auth_header():
    _Emb.mode = "ok"
    _Emb.bodies.clear()
    s = _srv()
    try:
        p = LoopbackEmbeddingProvider(f"http://127.0.0.1:{s.server_address[1]}", IDENT)
        v = p.embed_role(["a", "b"], "document")
        assert v == [[1.0, 0.0, 0.5], [1.0, 1.0, 0.5]]  # reordered by index
        p.embed_role(["q"], "query")
        h, b = _Emb.bodies[0]
        assert b["input"] == ["search_document: a", "search_document: b"] and "Authorization" not in h
        assert _Emb.bodies[1][1]["input"] == ["search_query: q"]
    finally:
        s.shutdown()


@pytest.mark.parametrize("mode", ["redirect", "dims", "nan", "short", "junk"])
def test_loopback_embedding_rejects_bad_responses(mode):
    _Emb.mode = mode
    s = _srv()
    try:
        p = LoopbackEmbeddingProvider(f"http://127.0.0.1:{s.server_address[1]}", IDENT)
        with pytest.raises(SemanticRetrievalUnavailable):
            p.embed_role(["a", "b"], "document")
    finally:
        s.shutdown()
        _Emb.mode = "ok"


@pytest.mark.parametrize("url", ["http://localhost:1", "http://10.0.0.1:1", "https://127.0.0.1:1", "http://127.0.0.1"])
def test_loopback_embedding_endpoint_validation(url):
    with pytest.raises(SemanticRetrievalUnavailable):
        LoopbackEmbeddingProvider(url, IDENT)


def test_loopback_embedding_refuses_simulated_identity_and_oversize_input():
    with pytest.raises(SemanticRetrievalUnavailable):
        LoopbackEmbeddingProvider("http://127.0.0.1:1", EmbeddingIdentity(**{**IDENT.__dict__, "simulated": True}))
    p = LoopbackEmbeddingProvider("http://127.0.0.1:1", IDENT)
    with pytest.raises(SemanticRetrievalUnavailable):
        p.embed_role(["x" * 7000], "document")
