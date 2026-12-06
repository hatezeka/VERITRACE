import math

import pytest
from helpers import auth, raw_doc, store_of
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from veritrace_b03.contracts import AnalysisLimits, Availability
from veritrace_b03.retrieval import (
    LexicalRetriever,
    RetrievalCache,
    RetrievalFilters,
    SemanticRetriever,
    UnavailableEmbeddingProvider,
    light_stem,
    tokenize,
)

BIG = AnalysisLimits(chunk_max_chars=2000, chunk_overlap_sentences=0)


def oracle_bm25(docs: dict[str, list[str]], query: list[str], k1=1.2, b=0.75) -> dict[str, float]:
    """Independent textbook BM25 (written separately from the implementation)."""

    n = len(docs)
    avg = sum(len(t) for t in docs.values()) / n
    out = {}
    for d, toks in docs.items():
        s = 0.0
        for q in set(query):
            df = sum(1 for t in docs.values() if q in t)
            if df == 0:
                continue
            f = toks.count(q)
            if f == 0:
                continue
            idf = math.log((n - df + 0.5) / (df + 0.5) + 1)
            s += idf * (f * (k1 + 1)) / (f + k1 * (1 - b + b * len(toks) / avg))
        if s > 0:
            out[d] = s
    return out


def test_tokenizer_known_answer():
    assert tokenize("The Host WS-0142 contacted 192.0.2.7!") == ["host", "ws-0142", "ws", "0142", "contact", "192.0.2.7", "192", "0", "2", "7"]
    assert light_stem("beaconed") == "beacon" and light_stem("logs") == "logs" and light_stem("ws-01s") == "ws-01s"


def test_bm25_hand_computed_known_answer():
    # Three single-chunk docs; query "alpha". df=2, N=3, idf=ln(1+(3-2+.5)/(2+.5))=ln(1.6)
    s = store_of(raw_doc("a", "alpha beta."), raw_doc("b", "alpha alpha gamma delta."), raw_doc("c", "beta gamma."))
    r = LexicalRetriever(s, BIG)
    res = r.search(auth(), "alpha")
    lens = {"a": 2, "b": 4, "c": 2}
    avg = sum(lens.values()) / 3
    idf = math.log(1.6)
    exp_a = idf * 1 * 2.2 / (1 + 1.2 * (0.25 + 0.75 * 2 / avg))
    exp_b = idf * 2 * 2.2 / (2 + 1.2 * (0.25 + 0.75 * 4 / avg))
    got = {h.chunk.document_id: h.score for h in res.hits}
    assert set(got) == {"a", "b"}
    assert got["a"] == pytest.approx(exp_a, rel=1e-12)
    assert got["b"] == pytest.approx(exp_b, rel=1e-12)
    assert [h.chunk.document_id for h in res.hits] == sorted(got, key=lambda d: -got[d])


WORDS = st.sampled_from(["alpha", "beta", "gamma", "delta", "host", "ip", "file", "task"])


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(st.lists(st.lists(WORDS, min_size=1, max_size=12), min_size=1, max_size=8), st.lists(WORDS, min_size=1, max_size=3))
def test_bm25_matches_independent_oracle(doc_words, query_words):
    raws = [raw_doc(f"d{i}", " ".join(ws) + ".") for i, ws in enumerate(doc_words)]
    s = store_of(*raws)
    r = LexicalRetriever(s, BIG)
    res = r.search(auth(), " ".join(query_words), k=100, use_cache=False)
    oracle = oracle_bm25({f"d{i}": ws for i, ws in enumerate(doc_words)}, query_words)
    # duplicates of identical text collapse; compare on kept hits
    for h in res.hits:
        assert h.score == pytest.approx(oracle[h.chunk.document_id], rel=1e-9)
    kept = {h.chunk.document_id for h in res.hits}
    collapsed = {c["chunkId"].split("@")[0] for c in res.collapsed_duplicates}
    assert kept | collapsed == set(oracle)
    scores = [h.score for h in res.hits]
    assert scores == sorted(scores, reverse=True)


def test_stable_ranking_ties_break_by_document_id():
    s = store_of(raw_doc("b", "alpha beta."), raw_doc("a", "alpha gamma."), raw_doc("c", "alpha delta."))
    r = LexicalRetriever(s, BIG)
    first = [h.chunk.chunk_id for h in r.search(auth(), "alpha", use_cache=False).hits]
    assert first == ["a@v1#c00000", "b@v1#c00000", "c@v1#c00000"]
    for _ in range(3):
        assert [h.chunk.chunk_id for h in r.search(auth(), "alpha", use_cache=False).hits] == first


def test_duplicates_collapsed():
    s = store_of(raw_doc("a", "Alpha  beta."), raw_doc("b", "alpha beta."), raw_doc("c", "alpha other."))
    res = LexicalRetriever(s, BIG).search(auth(), "alpha beta")
    ids = [h.chunk.document_id for h in res.hits]
    assert ids.count("a") + ids.count("b") == 1
    assert res.collapsed_duplicates and res.collapsed_duplicates[0]["duplicateOf"].startswith("a@")


def test_empty_and_invalid_queries():
    r = LexicalRetriever(store_of(raw_doc()), BIG)
    assert r.search(auth(), "zzzz-not-present-xx").status == "EMPTY"
    assert r.search(auth(), "   ").status == "INVALID_QUERY"
    assert r.search(auth(), "the of and").status == "INVALID_QUERY"
    assert r.search(auth(), "x" * 5000).status == "INVALID_QUERY"
    assert r.search(auth(), "host", k=0).status == "INVALID_QUERY"
    assert r.search(auth(tenant="nobody"), "host").status == "NO_AUTHORIZED_EVIDENCE"


def test_query_term_limit_reports_dropped_terms():
    r = LexicalRetriever(store_of(raw_doc()), AnalysisLimits(max_query_terms=2))
    res = r.search(auth(), "host contacted port file written")
    assert res.query_terms == ["host", "contact"] and res.dropped_query_terms == 3


def test_scope_isolation_tenant_case_class_grant_and_canary():
    canary = "CANARY-FOREIGN-123"
    s = store_of(
        raw_doc("own", "Host ws-1 contacted 192.0.2.7."),
        raw_doc("foreign", f"Host ws-1 contacted {canary} ws-1 ws-1.", tenant="t2"),
        raw_doc("othercase", f"Host ws-1 contacted {canary}.", cases=["c9"]),
        raw_doc("restricted", f"Host ws-1 ws-1 {canary}.", classification="RESTRICTED"),
        raw_doc("ungranted", f"Host ws-1 ws-1 ws-1 {canary}."),
    )
    r = LexicalRetriever(s, BIG)
    a = auth(allowed_classifications=frozenset({"INTERNAL"}), granted_document_ids=frozenset({"own", "foreign", "othercase", "restricted"}))
    res = r.search(a, f"ws-1 contacted {canary}", k=50)
    assert [h.chunk.document_id for h in res.hits] == ["own"]
    assert canary not in str(res.to_dict())
    assert res.authorized_universe == 1


def test_scores_independent_of_unauthorized_content():
    base = [raw_doc("a", "alpha beta."), raw_doc("b", "alpha gamma gamma.")]
    s1 = store_of(*base)
    s2 = store_of(*base, *[raw_doc(f"x{i}", "alpha alpha alpha.", tenant="t1", cases=["other"]) for i in range(20)],
                  *[raw_doc(f"y{i}", "alpha.", tenant="t2") for i in range(20)])
    h1 = {h.chunk.chunk_id: h.score for h in LexicalRetriever(s1, BIG).search(auth(), "alpha").hits}
    h2 = {h.chunk.chunk_id: h.score for h in LexicalRetriever(s2, BIG).search(auth(), "alpha").hits}
    assert h1 == h2


def test_revoked_unavailable_and_conflicting_excluded_and_counted():
    s = store_of(raw_doc("a", "alpha one."), raw_doc("r", "alpha two.", availability="REVOKED"), raw_doc("u", "alpha three.", availability="UNAVAILABLE"))
    res = LexicalRetriever(s, BIG).search(auth(), "alpha")
    assert [h.chunk.document_id for h in res.hits] == ["a"]
    assert res.excluded_unavailable == 2


def test_current_versions_only_and_metadata_filters():
    s = store_of(
        raw_doc("a", "alpha old.", version=1),
        raw_doc("a", "alpha new.", version=2, observed="2026-05-01T00:00:00Z"),
        raw_doc("c", "alpha cti.", source_type="CTI_REPORT", observed="2026-02-01T00:00:00Z"),
    )
    r = LexicalRetriever(s, BIG)
    ids = {(h.chunk.document_id, h.chunk.document_version) for h in r.search(auth(), "alpha").hits}
    assert ids == {("a", 2), ("c", 1)}
    allv = {(h.chunk.document_id, h.chunk.document_version) for h in r.search(auth(), "alpha", filters=RetrievalFilters(current_versions_only=False)).hits}
    assert ("a", 1) in allv
    assert {h.chunk.document_id for h in r.search(auth(), "alpha", filters=RetrievalFilters(source_types=frozenset({"CTI_REPORT"}))).hits} == {"c"}
    assert {h.chunk.document_id for h in r.search(auth(), "alpha", filters=RetrievalFilters(observed_from="2026-03-01T00:00:00Z")).hits} == {"a"}
    assert {h.chunk.document_id for h in r.search(auth(), "alpha", filters=RetrievalFilters(observed_to="2026-03-01T00:00:00Z")).hits} == {"c"}
    assert {h.chunk.document_id for h in r.search(auth(), "alpha", filters=RetrievalFilters(document_ids=frozenset({"c"}))).hits} == {"c"}
    assert r.search(auth(), "alpha", filters=RetrievalFilters(classifications=frozenset({"PUBLIC"}))).status == "NO_AUTHORIZED_EVIDENCE"


def test_newer_unauthorized_version_does_not_hide_or_disclose():
    s = store_of(raw_doc("a", "alpha visible.", version=1), raw_doc("a", "alpha secret.", version=2, classification="RESTRICTED"))
    res = LexicalRetriever(s, BIG).search(auth(allowed_classifications=frozenset({"INTERNAL"})), "alpha")
    assert [(h.chunk.document_id, h.chunk.document_version) for h in res.hits] == [("a", 1)]


def test_revocation_between_ranking_and_hydration_is_rejected():
    s = store_of(raw_doc("a", "alpha one."), raw_doc("b", "alpha two two."))
    r = LexicalRetriever(s, BIG)
    r.build()

    def revoke():
        # simulate a concurrent grant change without letting search rebuild first
        r.store._docs["t1"][("b", 1)] = r.store._docs["t1"][("b", 1)].__class__(**{**r.store._docs["t1"][("b", 1)].__dict__, "availability": Availability.REVOKED})

    r.before_hydration = revoke
    res = r.search(auth(), "alpha", use_cache=False)
    assert [h.chunk.document_id for h in res.hits] == ["a"]
    assert res.hydration_rejections == [{"chunkId": "b@v1#c00000", "reason": "AVAILABILITY_REVOKED"}]


def test_grant_withdrawn_during_hydration_hides_identifier():
    s = store_of(raw_doc("a", "alpha one."), raw_doc("b", "alpha two two."))
    r = LexicalRetriever(s, BIG)
    r.build()
    a = auth()

    def drop():
        del r.store._docs["t1"][("b", 1)]

    r.before_hydration = drop
    res = r.search(a, "alpha", use_cache=False)
    assert res.hydration_rejections == [{"chunkId": "<withheld>", "reason": "NOT_VISIBLE"}]


def test_cache_partitioned_by_scope_and_invalidated_by_store_change():
    s = store_of(raw_doc("a", "alpha one."), raw_doc("b", "alpha two.", cases=["c2"]))
    r = LexicalRetriever(s, BIG)
    r1 = r.search(auth(case="c1"), "alpha")
    r2 = r.search(auth(case="c2"), "alpha")
    assert not r1.cache_hit and not r2.cache_hit
    assert [h.chunk.document_id for h in r2.hits] == ["b"]
    again = r.search(auth(case="c1"), "alpha")
    assert again.cache_hit and [h.chunk.document_id for h in again.hits] == ["a"]
    s.set_availability("t1", "a", 1, Availability.REVOKED)
    after = r.search(auth(case="c1"), "alpha")
    assert not after.cache_hit and after.hits == []


def test_cache_get_rejects_scope_mismatch_and_evicts():
    c = RetrievalCache(capacity=2)
    c.put("k1", "scopeA", [])
    assert c.get("k1", "scopeB") is None
    assert c.get("k1", "scopeA") == []
    c.put("k2", "s", [])
    c.put("k3", "s", [])
    assert len(c) == 2 and c.get("k1", "scopeA") is None


def test_incomplete_documents_reported_per_scope():
    s = store_of(raw_doc("a", "Alpha sentence. " * 50))
    r = LexicalRetriever(s, AnalysisLimits(chunk_max_chars=20, max_chunks_per_document=3))
    r.build()
    assert r.incomplete_documents(auth()) == {"a@v1": "MAX_CHUNKS_PER_DOCUMENT_EXCEEDED"}
    assert r.incomplete_documents(auth(tenant="t2")) == {}
    assert r.incomplete_documents(auth(case="zz")) == {}


def test_semantic_retrieval_reports_unavailable_without_simulation():
    sem = SemanticRetriever(UnavailableEmbeddingProvider())
    out = sem.search(auth(), "alpha")
    assert out == {"status": "SEMANTIC_UNAVAILABLE", "reason": "NO_AUTHORIZED_EMBEDDING_MODEL", "hits": []}
    assert UnavailableEmbeddingProvider().identity()["available"] is False


def test_tie_break_uses_document_id_not_other_keys():
    s = store_of(raw_doc("ba", "alpha one."), raw_doc("ab", "alpha two."))
    hits = LexicalRetriever(s, BIG).search(auth(), "alpha", use_cache=False).hits
    assert hits[0].score == hits[1].score
    assert [h.chunk.document_id for h in hits] == ["ab", "ba"]
