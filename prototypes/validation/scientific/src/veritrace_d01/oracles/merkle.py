"""RFC 9162 Merkle tree oracle written for D01 from RFC 9162 §2.1.

* MTH({}) = SHA-256(""); leaf = SHA-256(0x00 || d); node = SHA-256(0x01 || left || right);
  split k = largest power of two strictly less than n.
* Inclusion verification follows §2.1.3.2; consistency verification follows §2.1.4.2 with
  the conventions that ``first == second`` requires an empty proof and equal roots and that
  ``first == 0`` is rejected (no RFC 9162 proof exists; transparency-dev semantics).
* Trust inputs (trusted size and root) are separate arguments. A verdict is only
  comparable with another verdict computed from the *same* trust inputs.

Outcomes: VALID, INVALID (algorithmic failure), MISSING (no trusted root),
INDETERMINATE (conflicting trusted roots, or an optional pre-hash resource bound exceeded).
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

EMPTY_ROOT = hashlib.sha256(b"").digest()


def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n: int) -> int:
    k = 1
    while k << 1 < n:
        k <<= 1
    return k


def mth(leaves: list[bytes]) -> bytes:
    """Root over already-hashed leaves."""
    n = len(leaves)
    if n == 0:
        return EMPTY_ROOT
    if n == 1:
        return leaves[0]
    k = _split(n)
    return node_hash(mth(leaves[:k]), mth(leaves[k:]))


def inclusion_path(m: int, leaves: list[bytes]) -> list[bytes]:
    n = len(leaves)
    if not 0 <= m < n:
        raise ValueError("index outside tree")
    if n == 1:
        return []
    k = _split(n)
    if m < k:
        return inclusion_path(m, leaves[:k]) + [mth(leaves[k:])]
    return inclusion_path(m - k, leaves[k:]) + [mth(leaves[:k])]


def consistency_proof(m: int, leaves: list[bytes]) -> list[bytes]:
    n = len(leaves)
    if not 0 <= m <= n:
        raise ValueError("invalid sizes")
    if m == n:
        return []
    if m == 0:
        raise ValueError("no consistency proof from the empty tree")
    return _subproof(m, leaves, True)


def _subproof(m: int, leaves: list[bytes], b: bool) -> list[bytes]:
    n = len(leaves)
    if m == n:
        return [] if b else [mth(leaves)]
    k = _split(n)
    if m <= k:
        return _subproof(m, leaves[:k], b) + [mth(leaves[k:])]
    return _subproof(m - k, leaves[k:], False) + [mth(leaves[:k])]


def expected_inclusion_length(index: int, size: int) -> int | None:
    """Exact RFC 9162 audit-path length for (index, size); None if index is outside the tree."""
    if not 0 <= index < size:
        return None
    length = 0
    lo, hi = 0, size
    while hi - lo > 1:
        k = _split(hi - lo)
        if index - lo < k:
            hi = lo + k
        else:
            lo = lo + k
        length += 1
    return length


@dataclass(frozen=True)
class Verdict:
    outcome: str
    reason: str

    def to_json(self) -> dict:
        return {"outcome": self.outcome, "reason": self.reason}


def verify_inclusion(leaf: bytes, index: int, size: int, proof: list[bytes], trusted_roots: list[bytes] | None,
                     *, max_proof_nodes: int | None = None, strict_width: bool = True) -> Verdict:
    """Verify an inclusion proof against trusted root(s) for tree ``size``.

    ``trusted_roots``: None or [] -> MISSING; more than one distinct root -> INDETERMINATE.
    ``max_proof_nodes``: optional resource bound applied *before* hashing (policy, not algorithm).
    """
    roots = {bytes(r) for r in (trusted_roots or [])}
    if not roots:
        return Verdict("MISSING", "NO_TRUSTED_ROOT")
    if len(roots) > 1:
        return Verdict("INDETERMINATE", "CONFLICTING_TRUSTED_ROOTS")
    root = next(iter(roots))
    if max_proof_nodes is not None and len(proof) > max_proof_nodes:
        return Verdict("INDETERMINATE", "BOUND_EXCEEDED")
    if strict_width and (any(len(p) != 32 for p in proof) or len(leaf) != 32 or len(root) != 32):
        return Verdict("INVALID", "MALFORMED_NODE")
    if index < 0 or size < 0 or index >= size:
        return Verdict("INVALID", "INDEX_OUTSIDE_TREE")
    fn, sn, r = index, size - 1, leaf
    for p in proof:
        if sn == 0:
            return Verdict("INVALID", "PROOF_TOO_LONG")
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        return Verdict("INVALID", "PROOF_TOO_SHORT")
    if r != root:
        return Verdict("INVALID", "ROOT_MISMATCH")
    return Verdict("VALID", "MATCH")


def verify_consistency(size1: int, size2: int, root1: bytes, root2: bytes, proof: list[bytes],
                       *, strict_width: bool = True) -> Verdict:
    """``strict_width`` (default) rejects nodes that are not 32 bytes (Package C OD-MERKLE-2 posture);
    ``strict_width=False`` reproduces width-agnostic upstream semantics for vector comparison."""
    if size1 < 0 or size2 < 0 or size1 > size2:
        return Verdict("INVALID", "INVALID_SIZES")
    if strict_width and (any(len(p) != 32 for p in proof) or len(root1) != 32 or len(root2) != 32):
        return Verdict("INVALID", "MALFORMED_NODE")
    if size1 == 0:
        # RFC 9162 defines no consistency proof from the empty tree; transparency-dev rejects it.
        return Verdict("INVALID", "EMPTY_FIRST_TREE")
    if size1 == size2:
        if proof:
            return Verdict("INVALID", "NONEMPTY_PROOF_FOR_EQUAL_SIZES")
        return Verdict("VALID", "MATCH") if root1 == root2 else Verdict("INVALID", "ROOT_MISMATCH")
    if not proof:
        return Verdict("INVALID", "EMPTY_PROOF")
    path = list(proof)
    if size1 & (size1 - 1) == 0:
        path = [root1] + path
    fn, sn = size1 - 1, size2 - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return Verdict("INVALID", "PROOF_TOO_LONG")
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        return Verdict("INVALID", "PROOF_TOO_SHORT")
    if fr != root1 or sr != root2:
        return Verdict("INVALID", "ROOT_MISMATCH")
    return Verdict("VALID", "MATCH")


def comparable(run_a: dict, run_b: dict) -> tuple[bool, str]:
    """Two verifier verdicts are algorithmically comparable only if their trust inputs are identical."""
    if run_a.get("trustInputDigest") != run_b.get("trustInputDigest"):
        return False, "NOT_COMPARABLE_DIFFERENT_TRUST_INPUTS"
    if run_a.get("policyDigest") != run_b.get("policyDigest"):
        return False, "NOT_COMPARABLE_DIFFERENT_POLICY"
    return True, "COMPARABLE"
