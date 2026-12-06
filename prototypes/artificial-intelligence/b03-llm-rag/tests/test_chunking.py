import time

import pytest
from helpers import raw_doc
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from veritrace_b03.chunking import chunk_document, sentence_spans, verify_chunk
from veritrace_b03.contracts import AnalysisLimits, ValidationError
from veritrace_b03.corpus import long_unbounded_text
from veritrace_b03.documents import parse_document


def doc(text, **kw):
    return parse_document(raw_doc(text=text, **kw), max_bytes=4 * 1024 * 1024)


def test_sentence_spans_known_answer():
    t = "One. Two!  Three?\n\nFour (x). Five"
    spans = sentence_spans(t)
    assert [t[s:e] for s, e in spans] == ["One.", "Two!", "Three?", "Four (x).", "Five"]


def test_offsets_and_bytes_match_source_multibyte():
    text = "Zürich host ✓ contacted 192.0.2.1. Ünïcödé second sentence here. Third — dash."
    d = doc(text)
    rep = chunk_document(d, AnalysisLimits(chunk_max_chars=40, chunk_overlap_sentences=0))
    assert rep.complete
    assert len(rep.chunks) >= 2
    data = text.encode("utf-8")
    for c in rep.chunks:
        assert text[c.start : c.end] == c.text
        assert data[c.byte_start : c.byte_end].decode("utf-8") == c.text
        assert verify_chunk(d, c)
        assert c.document_id == "d1" and c.document_version == 1 and c.tenant_id == "t1"


def test_chunk_ids_stable_and_deterministic():
    d = doc("A. B. C. D. E. F. G. H. " * 30)
    a = chunk_document(d, AnalysisLimits(chunk_max_chars=50))
    b = chunk_document(d, AnalysisLimits(chunk_max_chars=50))
    assert [c.to_dict() for c in a.chunks] == [c.to_dict() for c in b.chunks]
    assert [c.chunk_id for c in a.chunks] == [f"d1@v1#c{i:05d}" for i in range(len(a.chunks))]
    assert all(c1.start <= c2.start for c1, c2 in zip(a.chunks, a.chunks[1:]))


def test_overlap_carries_previous_sentence():
    text = " ".join(f"Sentence number {i} is here." for i in range(10))
    d = doc(text)
    no = chunk_document(d, AnalysisLimits(chunk_max_chars=60, chunk_overlap_sentences=0))
    ov = chunk_document(d, AnalysisLimits(chunk_max_chars=60, chunk_overlap_sentences=1))
    assert len(ov.chunks) > len(no.chunks)
    assert any(b.start < a.end for a, b in zip(ov.chunks, ov.chunks[1:]))
    assert all(b.start >= a.end for a, b in zip(no.chunks, no.chunks[1:]))


def test_long_sentence_split_bounded_and_complete():
    text = long_unbounded_text(5000)
    d = doc(text)
    rep = chunk_document(d, AnalysisLimits(chunk_max_chars=300))
    assert rep.complete and rep.reason is None
    assert all(len(c.text) <= 300 for c in rep.chunks)
    assert {c.split_mode for c in rep.chunks} <= {"WHITESPACE_SPLIT", "HARD_SPLIT"}
    assert all(verify_chunk(d, c) for c in rep.chunks)


def test_hard_split_without_whitespace():
    d = doc("x" * 1000)
    rep = chunk_document(d, AnalysisLimits(chunk_max_chars=128))
    assert "HARD_SPLIT" in {c.split_mode for c in rep.chunks}
    assert "".join(c.text for c in rep.chunks) == "x" * 1000


def test_max_chunks_reports_partial_not_silent():
    d = doc("Short sentence. " * 200)
    rep = chunk_document(d, AnalysisLimits(chunk_max_chars=20, max_chunks_per_document=5))
    assert not rep.complete
    assert rep.reason == "MAX_CHUNKS_PER_DOCUMENT_EXCEEDED"
    assert len(rep.chunks) == 5
    assert rep.covered_chars < rep.total_chars
    assert rep.to_dict()["complete"] is False


def test_invalid_limit():
    with pytest.raises(ValidationError):
        chunk_document(doc("abc"), AnalysisLimits(chunk_max_chars=4))


def test_verify_chunk_detects_tamper():
    d = doc("Alpha beta. Gamma delta.")
    c = chunk_document(d).chunks[0]
    from dataclasses import replace

    assert not verify_chunk(d, replace(c, text=c.text + "x"))
    assert not verify_chunk(d, replace(c, byte_end=c.byte_end - 1))
    assert not verify_chunk(d, replace(c, text_sha256="0" * 64))
    assert not verify_chunk(d, replace(c, document_version=2))


@settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(st.text(alphabet=st.sampled_from(list("ab c.\n!?é✓\t")), min_size=1, max_size=600), st.integers(16, 120), st.integers(0, 2))
def test_property_chunks_preserve_source(text, max_chars, overlap):
    if not text.strip():
        return
    d = doc(text)
    rep = chunk_document(d, AnalysisLimits(chunk_max_chars=max_chars, chunk_overlap_sentences=overlap))
    assert rep.complete
    for c in rep.chunks:
        assert verify_chunk(d, c)
        assert len(c.text) <= max_chars
        assert c.text == c.text.strip()
    covered = set()
    for c in rep.chunks:
        covered.update(range(c.start, c.end))
    assert all(i in covered for i, ch in enumerate(text) if not ch.isspace())


@pytest.mark.slow
def test_no_sentence_boundary_scaling_is_near_linear():
    """Resource bound: a 4x larger boundary-free document must not take >10x longer."""

    small = doc(long_unbounded_text(250_000))
    big = doc(long_unbounded_text(1_000_000))
    lim = AnalysisLimits(max_chunks_per_document=100_000)

    def timed(d):
        best = float("inf")
        for _ in range(3):
            t0 = time.perf_counter()
            r = chunk_document(d, lim)
            best = min(best, time.perf_counter() - t0)
        assert r.complete
        return best

    ts, tb = timed(small), timed(big)
    assert tb / ts < 10, (ts, tb)
    assert tb < 10.0
