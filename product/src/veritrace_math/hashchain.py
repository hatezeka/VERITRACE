"""Engine D — epoch hash chain.

Canonical basis (verbatim contract): CRYPTOGRAPHY_RESEARCH.md and
EVIDENCE_LIFECYCLE_SPECIFICATION.md "Byte and proof contract":

    For each tenant/stream epoch define C_0 = 32 zero bytes and
    C_i = SHA-256(C_(i-1) || H_Mi), two fixed 32-byte inputs.

The tenant/stream/epoch binding lives in the signed checkpoint, whose byte
encoding is NOT specified canonically; checkpoint encoding and signing are
therefore DEFERRED (see report). The chain formula itself carries no domain tag
or position; this module implements it exactly and adds no framing.

What the chain can and cannot establish:
  * With stored predecessor links, a changed, removed, inserted or reordered
    entry breaks a link and is detected deterministically.
  * Truncation of the tail, or a wholesale recomputation of every head, is only
    detectable against an independently trusted head (signed checkpoint). With
    no trusted head the overall result is never VALID.
  * Repeated manifest digests are mathematically legitimate entries; they are
    reported as observations because replay control is a separate mechanism.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Iterable, Sequence

from .digest import MalformedDigest, digests_equal, parse_digest
from .outcomes import CheckResult, Outcome, Reason, result, valid

GENESIS = bytes(32)  # C_0


def link(previous_head: bytes, manifest_digest: bytes) -> bytes:
    """C_i = SHA-256(C_(i-1) || H_Mi) over two exactly-32-byte inputs."""
    prev = parse_digest(previous_head)
    h_m = parse_digest(manifest_digest)
    return hashlib.sha256(prev + h_m).digest()


@dataclass(frozen=True)
class ChainEntry:
    """One appended entry. `position` is 1-based (C_position = head)."""

    position: int
    manifest_digest: bytes
    previous_head: bytes
    head: bytes


def build_chain(manifest_digests: Iterable[bytes | str], *, initial_head: bytes = GENESIS) -> list[ChainEntry]:
    """Append digests in the given order starting from `initial_head` (default C_0).

    A non-default `initial_head` represents continuing a segment from an
    independently trusted checkpoint; position numbering then starts at 1 for
    the segment and must be offset by the caller.
    """
    prev = parse_digest(initial_head)
    out: list[ChainEntry] = []
    for i, d in enumerate(manifest_digests, start=1):
        h_m = parse_digest(d)
        head = hashlib.sha256(prev + h_m).digest()
        out.append(ChainEntry(i, h_m, prev, head))
        prev = head
    return out


def chain_head(manifest_digests: Iterable[bytes | str], *, initial_head: bytes = GENESIS) -> bytes:
    prev = parse_digest(initial_head)
    for d in manifest_digests:
        prev = hashlib.sha256(prev + parse_digest(d)).digest()
    return prev


def verify_link(entry: ChainEntry) -> CheckResult:
    """Recompute one link from its own fields."""
    check = f"chain_link[{entry.position}]"
    try:
        recomputed = link(entry.previous_head, entry.manifest_digest)
        claimed = parse_digest(entry.head)
    except MalformedDigest as e:
        return result(check, Outcome.INDETERMINATE, Reason.MALFORMED_INPUT, str(e))
    if not digests_equal(recomputed, claimed):
        return result(check, Outcome.INVALID, Reason.CONTENT_MISMATCH,
                      "head != SHA-256(previous_head || manifest_digest)",
                      recomputed=recomputed.hex(), claimed=claimed.hex())
    return valid(check, head=claimed.hex())


@dataclass(frozen=True)
class ChainReport:
    overall: CheckResult
    links: tuple[CheckResult, ...]
    first_failure_position: int | None
    duplicate_manifest_positions: tuple[tuple[int, ...], ...] = field(default=())


def verify_chain(
    entries: Sequence[ChainEntry],
    *,
    initial_head: bytes = GENESIS,
    trusted_head: bytes | str | None = None,
    trusted_length: int | None = None,
) -> ChainReport:
    """Verify a stored chain segment.

    Checks, per entry: contiguous 1-based positions, predecessor reference equal
    to the previous head (or `initial_head`), and head recomputation. Then the
    final head and length against an independently trusted reference.
    """
    try:
        prev = parse_digest(initial_head)
    except MalformedDigest as e:
        overall = result("hash_chain", Outcome.INDETERMINATE, Reason.MALFORMED_REFERENCE, f"initial head: {e}")
        return ChainReport(overall, (), None)

    links: list[CheckResult] = []
    first_failure: int | None = None
    seen: dict[bytes, list[int]] = {}

    for expected_pos, entry in enumerate(entries, start=1):
        check = f"chain_link[{expected_pos}]"
        try:
            prev_ref = parse_digest(entry.previous_head)
            h_m = parse_digest(entry.manifest_digest)
            parse_digest(entry.head)
        except MalformedDigest as e:
            r = result(check, Outcome.INDETERMINATE, Reason.MALFORMED_INPUT, str(e))
        else:
            seen.setdefault(h_m, []).append(expected_pos)
            if entry.position != expected_pos:
                r = result(check, Outcome.INVALID, Reason.INVALID_REFERENCE,
                           f"position {entry.position} where {expected_pos} expected")
            elif not digests_equal(prev_ref, prev):
                r = result(check, Outcome.INVALID, Reason.INVALID_REFERENCE,
                           "previous_head does not equal the preceding head",
                           previous_head=prev_ref.hex(), preceding_head=prev.hex())
            else:
                r = verify_link(entry)
        links.append(r)
        if not r.is_valid and first_failure is None:
            first_failure = expected_pos
        # Continue from the entry's claimed head so later links are judged on
        # their own predecessor reference, localizing the first break.
        try:
            prev = parse_digest(entry.head)
        except MalformedDigest:
            pass

    duplicates = tuple(tuple(p) for p in seen.values() if len(p) > 1)
    n = len(entries)
    final_head = prev

    if first_failure is not None:
        bad = links[first_failure - 1]
        overall = result("hash_chain", bad.outcome, bad.reason,
                         f"first failure at position {first_failure}: {bad.detail}")
        return ChainReport(overall, tuple(links), first_failure, duplicates)

    if trusted_head is None:
        overall = result("hash_chain", Outcome.MISSING, Reason.MISSING_REFERENCE,
                         "links internally consistent; without an independently trusted head, "
                         "tail truncation or full recomputation cannot be excluded",
                         length=n, head=final_head.hex())
        return ChainReport(overall, tuple(links), None, duplicates)
    try:
        trusted = parse_digest(trusted_head)
    except MalformedDigest as e:
        overall = result("hash_chain", Outcome.INDETERMINATE, Reason.MALFORMED_REFERENCE, str(e))
        return ChainReport(overall, tuple(links), None, duplicates)
    if trusted_length is not None and trusted_length != n:
        overall = result("hash_chain", Outcome.INVALID, Reason.INVALID_REFERENCE,
                         f"length {n} != trusted length {trusted_length}", head=final_head.hex())
        return ChainReport(overall, tuple(links), None, duplicates)
    if not digests_equal(final_head, trusted):
        overall = result("hash_chain", Outcome.INVALID, Reason.CONTENT_MISMATCH,
                         "final head differs from trusted head",
                         head=final_head.hex(), trusted_head=trusted.hex(), length=n)
        return ChainReport(overall, tuple(links), None, duplicates)
    overall = valid("hash_chain", "all links valid and final head equals trusted head",
                    head=final_head.hex(), length=n)
    return ChainReport(overall, tuple(links), None, duplicates)


def verify_digest_sequence(
    manifest_digests: Sequence[bytes | str],
    *,
    trusted_head: bytes | str | None,
    initial_head: bytes = GENESIS,
) -> CheckResult:
    """Recompute the head from a bare ordered digest list and compare to a trusted head.

    Used when only the ordered manifest digests are available (no stored links).
    Any change, removal, insertion or reordering changes the head; the result
    cannot say *which* entry differs.
    """
    try:
        head = chain_head(manifest_digests, initial_head=initial_head)
    except MalformedDigest as e:
        return result("hash_chain_sequence", Outcome.INDETERMINATE, Reason.MALFORMED_INPUT, str(e))
    if trusted_head is None:
        return result("hash_chain_sequence", Outcome.MISSING, Reason.MISSING_REFERENCE,
                      "no trusted head supplied", head=head.hex())
    try:
        trusted = parse_digest(trusted_head)
    except MalformedDigest as e:
        return result("hash_chain_sequence", Outcome.INDETERMINATE, Reason.MALFORMED_REFERENCE, str(e))
    if not digests_equal(head, trusted):
        return result("hash_chain_sequence", Outcome.INVALID, Reason.CONTENT_MISMATCH,
                      "recomputed head differs from trusted head", head=head.hex(), trusted_head=trusted.hex())
    return valid("hash_chain_sequence", head=head.hex(), length=len(manifest_digests))
