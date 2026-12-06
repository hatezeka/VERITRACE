"""Independent RFC 9162 Merkle tree oracle (recursive MTH and PATH definitions, section 2.1).

The fixture targets use an iterative verifier written separately (targets/merkle_impl.py).
VERITRACE leaf convention (Package C prototype): leaf hash = SHA-256(0x00 || H_M).
"""
from __future__ import annotations

import hashlib


def _h(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def leaf_hash(data: bytes) -> bytes:
    return _h(b"\x00" + data)


def node(a: bytes, b: bytes) -> bytes:
    return _h(b"\x01" + a + b)


def _k(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def mth(leaves: list[bytes]) -> bytes:
    """Merkle Tree Hash over *leaf hashes* (already 0x00-prefixed)."""
    n = len(leaves)
    if n == 0:
        return _h(b"")
    if n == 1:
        return leaves[0]
    k = _k(n)
    return node(mth(leaves[:k]), mth(leaves[k:]))


def path(m: int, leaves: list[bytes]) -> list[bytes]:
    n = len(leaves)
    if n <= 1:
        return []
    k = _k(n)
    if m < k:
        return path(m, leaves[:k]) + [mth(leaves[k:])]
    return path(m - k, leaves[k:]) + [mth(leaves[:k])]


def root_from_path(m: int, n: int, leaf: bytes, proof: list[bytes]) -> bytes | None:
    """Recursive recomputation mirroring the PATH definition; None if the proof shape is wrong."""
    def rec(m, n, proof):
        if n == 1:
            return leaf if not proof else None
        if not proof:
            return None
        k = _k(n)
        sib = proof[-1]
        if m < k:
            sub = rec(m, k, proof[:-1])
            return None if sub is None else node(sub, sib)
        sub = rec(m - k, n - k, proof[:-1])
        return None if sub is None else node(sib, sub)
    if not (0 <= m < n):
        return None
    return rec(m, n, list(proof))


def verify(m: int, n: int, leaf: bytes, proof: list[bytes], root: bytes) -> bool:
    r = root_from_path(m, n, leaf, proof)
    return r is not None and r == root


def expected_path_length(m: int, n: int) -> int:
    return len(path(m, [b"\x00" * 32] * n))


def selfcheck() -> list[dict]:
    out = [{"name": "empty-tree-hash", "ok": mth([]).hex() == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
           # RFC 6962 / 9162 domain separation known answers (fixed literals, not recomputed here)
           {"name": "leaf-hash-known-answer-empty", "ok": leaf_hash(b"").hex() ==
            "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"},
           {"name": "node-hash-known-answer-zero-children", "ok": node(bytes(32), bytes(32)).hex() ==
            "ae0798d0ecaed2b778eddebf18f071a561c53658c05e76cedecc27cafbdbc577"},
           {"name": "single-leaf-is-leaf-hash", "ok": mth([leaf_hash(b"x")]) == leaf_hash(b"x")},
           {"name": "two-leaf-root", "ok": mth([leaf_hash(b"a"), leaf_hash(b"b")]) == node(leaf_hash(b"a"), leaf_hash(b"b"))}]
    ok = True
    for n in range(1, 34):
        leaves = [leaf_hash(bytes([i, n])) for i in range(n)]
        r = mth(leaves)
        for m in range(n):
            p = path(m, leaves)
            ok &= verify(m, n, leaves[m], p, r)
            if p:
                bad = list(p)
                bad[0] = bytes(32)
                ok &= not verify(m, n, leaves[m], bad, r)
                ok &= not verify(m, n, leaves[m], p + [bytes(32)], r)
    out.append({"name": "path-verify-all-index-size-1..33", "ok": ok})
    # Documented property (OD-MERKLE-1): the proof does not authenticate the tree size; e.g. the
    # size-3 proof for leaf 0 also verifies as a size-4 claim with the same root only when the left
    # subtree is shared. The oracle therefore requires the trusted checkpoint to bind (size, root).
    leaves = [leaf_hash(bytes([i])) for i in range(3)]
    out.append({"name": "od-merkle-1-size-not-authenticated-by-proof",
                "ok": verify(0, 4, leaves[0], path(0, leaves), mth(leaves))})
    return out
