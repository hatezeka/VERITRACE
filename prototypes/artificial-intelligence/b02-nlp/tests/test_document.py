import pytest
from hypothesis import given, settings, strategies as st

from veritrace_b02.document import DocumentRejected, load_document, sentence_spans, token_spans


def test_offsets_multibyte_and_astral():
    text = "Café 🚀 ﻿x ünïcödé CVE-2021-44228\nline2 日本語"
    d = load_document(text, "d1")
    # independent oracle: compute byte offsets by encoding the prefix
    for i in range(len(text) + 1):
        assert d.byte_offset(i) == len(text[:i].encode("utf-8"))
    s = text.index("CVE")
    assert d.verify_span(s, s + 14, "CVE-2021-44228")
    assert d.raw == text.encode("utf-8")
    assert "ZERO_WIDTH_CHARACTER_PRESENT" in d.warnings


def test_original_bytes_unmodified_and_digest():
    import hashlib
    raw = "﻿Title\r\n\r\n  spaced\ttext  ".encode("utf-8")
    d = load_document(raw, "d2")
    assert d.raw == raw and d.sha256 == hashlib.sha256(raw).hexdigest()
    assert d.text.startswith("﻿") and "UTF8_BOM_PRESENT" in d.warnings


@pytest.mark.parametrize("content,reason", [
    (b"\xff\xfe\x00bad", "INVALID_UTF8"),
    (b"abc\x00def", "BINARY_CONTENT"),
    (bytes(range(1, 32)) * 10, "BINARY_CONTENT"),
    (12345, "UNSUPPORTED_INPUT_TYPE"),
    ("x\ud800y", "INVALID_UNICODE"),
])
def test_rejections(content, reason):
    with pytest.raises(DocumentRejected) as e:
        load_document(content, "d")
    assert e.value.reason == reason


def test_size_bound_and_doc_id():
    with pytest.raises(DocumentRejected) as e:
        load_document(b"a" * 11, "d", max_bytes=10)
    assert e.value.reason == "DOCUMENT_TOO_LARGE"
    for bad in ("", "a\nb", "x" * 300):
        with pytest.raises(DocumentRejected):
            load_document("t", bad)


def test_bidi_and_nfc_warnings():
    d = load_document("evil‮com.exe é", "d")
    assert "BIDI_CONTROL_PRESENT" in d.warnings and "NOT_NFC_NORMALIZED" in d.warnings


def test_sentences_abbreviation_and_protected_indicator():
    t = "APT9 used e.g. tools from Acme Inc. in Mar. 2020. It contacted evil[.]example[.]com. Done!"
    p = t.index("evil")
    spans = sentence_spans(t, [(p, p + len("evil[.]example[.]com"))])
    got = [t[s.start:s.end] for s in spans]
    assert got == ["APT9 used e.g. tools from Acme Inc. in Mar. 2020.", "It contacted evil[.]example[.]com.", "Done!"]


def test_sentences_log_lines():
    t = "2024-01-01 10:00:01 conn 10.0.0.1\n2024-01-01 10:00:02 conn 10.0.0.2\nnarrative text"
    got = [t[s.start:s.end] for s in sentence_spans(t)]
    assert got[0] == "2024-01-01 10:00:01 conn 10.0.0.1" and got[1].startswith("2024-01-01 10:00:02")


def test_tokens_keep_atomic_spans():
    t = "see hxxp://a[.]b/c now"
    a = t.index("hxxp")
    b = a + len("hxxp://a[.]b/c")
    toks = [t[s.start:s.end] for s in token_spans(t, atomic=[(a, b)])]
    assert toks == ["see", "hxxp://a[.]b/c", "now"]


@settings(max_examples=200, deadline=None)
@given(st.text(min_size=0, max_size=200))
def test_property_byte_char_mapping(text):
    try:
        d = load_document(text, "p")
    except DocumentRejected:
        return
    for i in range(0, len(text) + 1, max(1, len(text) // 7)):
        assert d.raw[:d.byte_offset(i)].decode("utf-8") == text[:i]


@settings(max_examples=200, deadline=None)
@given(st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=300))
def test_property_sentences_partition_non_whitespace(text):
    spans = sentence_spans(text)
    covered = set()
    for s in spans:
        assert 0 <= s.start < s.end <= len(text)
        assert not text[s.start].isspace() and not text[s.end - 1].isspace()
        covered.update(range(s.start, s.end))
    prev = -1
    for s in spans:
        assert s.start >= prev
        prev = s.end
    assert all(i in covered for i, c in enumerate(text) if not c.isspace())
