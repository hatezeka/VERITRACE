"""Document intake: bounded validation, immutable original bytes and exact byte/character offset mapping.

The original bytes are never modified. Analysis runs on the strict UTF-8 decoding of those bytes, so a
character offset in the decoded text maps one-to-one onto a byte range of the original. No Unicode
normalization (NFC/NFKC), whitespace collapsing or BOM stripping is applied to the analysed text; any
normalization happens only on extracted *values*, never on the evidence text itself.
"""
from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import dataclass, field
from itertools import accumulate

DEFAULT_MAX_BYTES = 2 * 1024 * 1024
MAX_CONTROL_RATIO = 0.01
# Characters that can visually disguise text or indicators. Their presence is recorded, never removed.
BIDI_CONTROLS = set("‪‫‬‭‮⁦⁧⁨⁩‎‏")
ZERO_WIDTH = set("​‌‍⁠﻿")


class DocumentRejected(Exception):
    """Raised when a document cannot be analysed. ``reason`` is a stable reason code."""

    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class Span:
    start: int
    end: int


@dataclass
class Document:
    doc_id: str
    raw: bytes
    text: str
    sha256: str
    supplied_as: str
    warnings: list[str] = field(default_factory=list)
    _byte_prefix: list[int] | None = field(default=None, repr=False)

    @property
    def char_length(self) -> int:
        return len(self.text)

    def byte_offset(self, char_offset: int) -> int:
        """Byte offset in the original bytes of the given character offset (0..len(text))."""
        if not 0 <= char_offset <= len(self.text):
            raise IndexError(char_offset)
        if self._byte_prefix is None:
            self._byte_prefix = [0, *accumulate(_utf8_len(c) for c in self.text)]
        return self._byte_prefix[char_offset]

    def byte_span(self, start: int, end: int) -> tuple[int, int]:
        return self.byte_offset(start), self.byte_offset(end)

    def verify_span(self, start: int, end: int, surface: str) -> bool:
        """Independent check that (start, end) addresses ``surface`` in both text and original bytes."""
        if not (0 <= start < end <= len(self.text)):
            return False
        if self.text[start:end] != surface:
            return False
        bs, be = self.byte_span(start, end)
        return self.raw[bs:be] == surface.encode("utf-8")


def _utf8_len(c: str) -> int:
    o = ord(c)
    return 1 if o < 0x80 else 2 if o < 0x800 else 3 if o < 0x10000 else 4


def load_document(content: bytes | str, doc_id: str, *, max_bytes: int = DEFAULT_MAX_BYTES) -> Document:
    """Validate and wrap a document. Raises DocumentRejected with a stable reason code."""
    if not isinstance(doc_id, str) or not doc_id or len(doc_id) > 256 or any(ord(c) < 32 for c in doc_id):
        raise DocumentRejected("INVALID_DOCUMENT_ID")
    if isinstance(content, str):
        try:
            raw = content.encode("utf-8")
        except UnicodeEncodeError as e:  # lone surrogates
            raise DocumentRejected("INVALID_UNICODE", f"unencodable code point at {e.start}") from None
        supplied = "TEXT"
    elif isinstance(content, (bytes, bytearray, memoryview)):
        raw = bytes(content)
        supplied = "BYTES"
    else:
        raise DocumentRejected("UNSUPPORTED_INPUT_TYPE", type(content).__name__)
    if len(raw) > max_bytes:
        raise DocumentRejected("DOCUMENT_TOO_LARGE", f"{len(raw)} > {max_bytes} bytes")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as e:
        raise DocumentRejected("INVALID_UTF8", f"byte offset {e.start}") from None
    warnings: list[str] = []
    if "\x00" in text:
        raise DocumentRejected("BINARY_CONTENT", "NUL character present")
    controls = sum(1 for c in text if unicodedata.category(c) == "Cc" and c not in "\t\n\r\f\v")
    if text and controls / len(text) > MAX_CONTROL_RATIO:
        raise DocumentRejected("BINARY_CONTENT", f"{controls} control characters")
    if controls:
        warnings.append("CONTROL_CHARACTERS_PRESENT")
    if any(c in BIDI_CONTROLS for c in text):
        warnings.append("BIDI_CONTROL_PRESENT")
    if any(c in ZERO_WIDTH for c in text):
        warnings.append("ZERO_WIDTH_CHARACTER_PRESENT")
    if text.startswith("﻿"):
        warnings.append("UTF8_BOM_PRESENT")
    if any(unicodedata.category(c) == "Co" for c in text):
        warnings.append("PRIVATE_USE_CHARACTER_PRESENT")
    if text and unicodedata.normalize("NFC", text) != text:
        warnings.append("NOT_NFC_NORMALIZED")
    return Document(doc_id, raw, text, hashlib.sha256(raw).hexdigest(), supplied, warnings)


# --- Segmentation ---------------------------------------------------------------------------------

_ABBREV = {"e.g", "i.e", "etc", "vs", "inc", "ltd", "corp", "co", "mr", "ms", "dr", "no", "fig", "al", "u.s",
           "approx", "jan", "feb", "mar", "apr", "jun", "jul", "aug", "sep", "sept", "oct", "nov", "dec", "st"}
_SENT_END = re.compile(r"[.!?]+[\"'”’)\]]*(?=\s)")
_PARA = re.compile(r"\n[ \t]*\n|\r\n[ \t]*\r\n")
_LOGLINE = re.compile(r"^\s*(?:\d{4}-\d{2}-\d{2}|\w{3}\s+\d{1,2}\s\d{2}:\d{2}|\[\d|<\d+>|\d{2}:\d{2}:\d{2})")


def sentence_spans(text: str, protected: list[tuple[int, int]] = ()) -> list[Span]:
    """Rule-based sentence boundaries over the original text.

    Boundaries are: paragraph breaks, single line breaks in log-like lines, and terminal punctuation
    followed by whitespace, except after known abbreviations, single initials, or inside protected spans
    (e.g. extracted indicators such as ``evil[.]com``). Every character belongs to exactly one span or to
    inter-sentence whitespace.
    """
    cuts: set[int] = set()
    prot = sorted(protected)

    def is_protected(i: int) -> bool:
        lo, hi = 0, len(prot)
        while lo < hi:
            mid = (lo + hi) // 2
            s, e = prot[mid]
            if e <= i:
                lo = mid + 1
            elif s > i:
                hi = mid
            else:
                return True
        return False

    for m in _PARA.finditer(text):
        cuts.add(m.end())
    pos = 0
    for line in text.splitlines(keepends=True):
        if _LOGLINE.match(line):
            cuts.add(pos)
            cuts.add(pos + len(line))
        pos += len(line)
    for m in _SENT_END.finditer(text):
        if is_protected(m.start()):
            continue
        if text[m.start()] == ".":
            w = re.search(r"([\w.]+)$", text[max(0, m.start() - 12):m.start()])
            word = w.group(1).lower() if w else ""
            if word in _ABBREV or (len(word) == 1 and word.isalpha()):
                continue
        nxt = re.match(r"\s+(\S)", text[m.end():m.end() + 64])
        if nxt and nxt.group(1).islower():
            continue
        cuts.add(m.end())
    cuts.add(len(text))
    spans, start = [], 0
    for c in sorted(cuts):
        if c <= start:
            continue
        seg = text[start:c]
        ls = len(seg) - len(seg.lstrip())
        rs = len(seg.rstrip())
        if rs > ls:
            spans.append(Span(start + ls, start + rs))
        start = c
    return spans


_TOKEN = re.compile(r"[\w][\w'’&@]*(?:[-.:/][\w'’&@]+)*|[^\w\s]", re.UNICODE)


def token_spans(text: str, start: int = 0, end: int | None = None,
                atomic: list[tuple[int, int]] = ()) -> list[Span]:
    """Tokenize text[start:end]; spans in ``atomic`` (e.g. validated indicators) are kept as single tokens."""
    end = len(text) if end is None else end
    out: list[Span] = []
    atoms = sorted((s, e) for s, e in atomic if start <= s and e <= end)
    pos = start
    for s, e in atoms + [(end, end)]:
        if s < pos:
            continue
        for m in _TOKEN.finditer(text, pos, s):
            out.append(Span(m.start(), m.end()))
        if e > s:
            out.append(Span(s, e))
        pos = e
    return out
