"""Source-preserving, sentence-aware chunking with exact char and byte offsets.

This is an independent B03 segmenter. It does not import or alter B02's
segmentation. The algorithm is linear in document length: sentence boundaries
are found in one regex pass, a sentence longer than the chunk bound is split
at the last whitespace inside the window (or hard-split), and byte offsets are
computed in a single forward pass over sorted character offsets.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .contracts import AnalysisLimits, ValidationError, sha256_hex
from .documents import EvidenceDocument

CHUNKER_VERSION = "b03-chunker-1"
# A boundary is terminal punctuation (+ closing quotes/brackets) followed by
# whitespace, or a blank line. Abbreviations are not modelled (limitation).
_BOUNDARY = re.compile(r"[.!?]+[\"')\]]*(?=\s)|\n[ \t]*\n")


@dataclass(frozen=True)
class Chunk:
    chunk_id: str
    tenant_id: str
    document_id: str
    document_version: int
    index: int
    start: int  # character offsets into the original document text
    end: int
    byte_start: int
    byte_end: int
    text: str
    text_sha256: str
    split_mode: str  # SENTENCE | WHITESPACE_SPLIT | HARD_SPLIT

    def to_dict(self, include_text: bool = True) -> dict[str, Any]:
        d = {
            "chunkId": self.chunk_id,
            "tenantId": self.tenant_id,
            "documentId": self.document_id,
            "documentVersion": self.document_version,
            "index": self.index,
            "start": self.start,
            "end": self.end,
            "byteStart": self.byte_start,
            "byteEnd": self.byte_end,
            "textSha256": self.text_sha256,
            "splitMode": self.split_mode,
        }
        if include_text:
            d["text"] = self.text
        return d


@dataclass(frozen=True)
class ChunkingReport:
    document_key: tuple[str, str, int]
    chunks: tuple[Chunk, ...]
    complete: bool
    covered_chars: int
    total_chars: int
    reason: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "documentKey": list(self.document_key),
            "chunkCount": len(self.chunks),
            "complete": self.complete,
            "coveredChars": self.covered_chars,
            "totalChars": self.total_chars,
            "reason": self.reason,
            "chunkerVersion": CHUNKER_VERSION,
        }


def sentence_spans(text: str) -> list[tuple[int, int]]:
    """Return non-empty, whitespace-trimmed sentence spans covering the text."""

    spans: list[tuple[int, int]] = []
    pos = 0
    for m in _BOUNDARY.finditer(text):
        end = m.end()
        spans.append((pos, end))
        pos = end
    if pos < len(text):
        spans.append((pos, len(text)))
    out: list[tuple[int, int]] = []
    for s, e in spans:
        while s < e and text[s].isspace():
            s += 1
        while e > s and text[e - 1].isspace():
            e -= 1
        if s < e:
            out.append((s, e))
    return out


def _split_long(text: str, s: int, e: int, max_chars: int) -> list[tuple[int, int, str]]:
    """Split [s, e) into windows of <= max_chars, preferring whitespace cuts."""

    pieces: list[tuple[int, int, str]] = []
    while e - s > max_chars:
        limit = s + max_chars
        cut = -1
        # Search back at most half a window for whitespace: bounded, linear overall.
        lo = s + max_chars // 2
        i = limit
        while i > lo:
            if text[i - 1].isspace():
                cut = i
                break
            i -= 1
        mode = "WHITESPACE_SPLIT" if cut > 0 else "HARD_SPLIT"
        if cut <= 0:
            cut = limit
        piece_end = cut
        while piece_end > s and text[piece_end - 1].isspace():
            piece_end -= 1
        if piece_end > s:
            pieces.append((s, piece_end, mode))
        s = cut
        while s < e and text[s].isspace():
            s += 1
    if s < e:
        pieces.append((s, e, "SENTENCE" if not pieces else "WHITESPACE_SPLIT"))
    return pieces


def _byte_offsets(text: str, char_offsets: list[int]) -> dict[int, int]:
    """Map sorted unique char offsets to UTF-8 byte offsets in one pass."""

    out: dict[int, int] = {}
    prev_c = 0
    prev_b = 0
    for c in sorted(set(char_offsets)):
        prev_b += len(text[prev_c:c].encode("utf-8"))
        prev_c = c
        out[c] = prev_b
    return out


def chunk_document(doc: EvidenceDocument, limits: AnalysisLimits | None = None) -> ChunkingReport:
    """Chunk one document; never modifies text; reports partial processing."""

    limits = limits or AnalysisLimits()
    max_chars = limits.chunk_max_chars
    if max_chars < 16:
        raise ValidationError("INVALID_LIMIT", "chunk_max_chars must be >= 16")
    overlap = max(0, limits.chunk_overlap_sentences)
    text = doc.text
    units: list[tuple[int, int, str]] = []  # (start, end, mode)
    for s, e in sentence_spans(text):
        if e - s <= max_chars:
            units.append((s, e, "SENTENCE"))
        else:
            units.extend(_split_long(text, s, e, max_chars))

    windows: list[tuple[int, int, str]] = []
    i = 0
    n = len(units)
    while i < n:
        start = units[i][0]
        mode = units[i][2]
        j = i
        end = units[i][1]
        while j + 1 < n and units[j + 1][1] - start <= max_chars and units[j + 1][2] == "SENTENCE" and mode == "SENTENCE":
            j += 1
            end = units[j][1]
        windows.append((start, end, mode))
        if j + 1 >= n:
            break
        # Overlap only between whole sentences and only when it makes progress.
        nxt = j + 1
        if overlap and mode == "SENTENCE" and units[nxt][2] == "SENTENCE":
            back = max(i + 1, nxt - overlap)
            if units[nxt][1] - units[back][0] <= max_chars:
                nxt = back
        i = nxt

    complete = True
    reason = None
    if len(windows) > limits.max_chunks_per_document:
        windows = windows[: limits.max_chunks_per_document]
        complete = False
        reason = "MAX_CHUNKS_PER_DOCUMENT_EXCEEDED"
    offs = _byte_offsets(text, [w[0] for w in windows] + [w[1] for w in windows])
    chunks = []
    for idx, (s, e, mode) in enumerate(windows):
        t = text[s:e]
        chunks.append(
            Chunk(
                chunk_id=f"{doc.document_id}@v{doc.version}#c{idx:05d}",
                tenant_id=doc.tenant_id,
                document_id=doc.document_id,
                document_version=doc.version,
                index=idx,
                start=s,
                end=e,
                byte_start=offs[s],
                byte_end=offs[e],
                text=t,
                text_sha256=sha256_hex(t.encode("utf-8")),
                split_mode=mode,
            )
        )
    covered = _covered_chars(windows)
    nonspace_total = sum(1 for ch in text if not ch.isspace())
    nonspace_cov = _covered_nonspace(text, windows)
    if complete and nonspace_cov != nonspace_total:
        complete = False
        reason = "COVERAGE_GAP"
    return ChunkingReport(doc.key, tuple(chunks), complete, covered, len(text), reason)


def _covered_chars(windows: list[tuple[int, int, str]]) -> int:
    total = 0
    cur_s = cur_e = -1
    for s, e, _ in sorted(windows):
        if s > cur_e:
            if cur_e > cur_s:
                total += cur_e - cur_s
            cur_s, cur_e = s, e
        else:
            cur_e = max(cur_e, e)
    if cur_e > cur_s:
        total += cur_e - cur_s
    return total


def _covered_nonspace(text: str, windows: list[tuple[int, int, str]]) -> int:
    total = 0
    last = 0
    for s, e, _ in sorted(windows):
        s = max(s, last)
        if e > s:
            total += sum(1 for ch in text[s:e] if not ch.isspace())
            last = e
    return total


def verify_chunk(doc: EvidenceDocument, chunk: Chunk) -> bool:
    """Independent check that a chunk's text, offsets and digest match its source."""

    if (chunk.tenant_id, chunk.document_id, chunk.document_version) != doc.key:
        return False
    if doc.text[chunk.start : chunk.end] != chunk.text:
        return False
    data = doc.text.encode("utf-8")
    if data[chunk.byte_start : chunk.byte_end].decode("utf-8", errors="strict") != chunk.text:
        return False
    return sha256_hex(chunk.text.encode("utf-8")) == chunk.text_sha256
