"""Engine E — RFC 9162-shaped Merkle tree, inclusion and consistency proofs.

Canonical basis: CRYPTOGRAPHY_RESEARCH.md and EVIDENCE_LIFECYCLE_SPECIFICATION.md:

    RFC 9162-shaped Merkle root uses H(empty) for empty tree, H(0x00||H_Mi)
    for leaves, H(0x01||left||right) for interiors. Split at largest power of
    two strictly less than size. Proof input includes root, leaf index, size,
    ordered sibling path and known checkpoint. Reject extraneous nodes, index
    outside tree and root mismatch. Verify separate consistency proof across
    published tree sizes.

The last node of an odd level is PROMOTED, never duplicated. Tree construction
is iterative (level promotion); the test-suite oracle is the recursive RFC 9162
definition, implemented separately in tests/oracles.

Generic functions accept arbitrary leaf *data* bytes (needed for third-party
RFC 6962/9162 vectors). The VERITRACE profile (`from_manifest_digests`,
`veritrace_leaf_hash`) requires each leaf datum to be an exactly-32-byte H_Mi.
Binding of tree scope, tenant, batch sequence, algorithm and checkpoint into an
anchored manifest is NOT implemented (schema unspecified; PD-08 / P17).

F01 correction (F01-MRK-01..06, docs/cloud/package-f/f01/F01_DISCREPANCY_REGISTER.json).
Verifiers are now total over hostile inputs and bounded before any proof node is
decoded:
  * sizes and indices must be ``int`` but not ``bool``, with 0 <= value <= 2**64 - 1
    (RFC 9162 tree_size / leaf_index are uint64);
  * a proof must be a ``list`` or ``tuple`` (an unordered or one-shot container
    cannot carry an ordered audit path);
  * an inclusion proof longer than ceil(log2(tree_size)) and a consistency proof
    longer than ceil(log2(second_size)) + 1 nodes is rejected before decoding;
  * a missing trusted consistency root is MISSING, as for inclusion;
  * no verifier raises for any input; every failure is a CheckResult.
Tree construction, proof generation and the RFC 9162 algorithms are unchanged.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Sequence

from .digest import DIGEST_SIZE, MalformedDigest, digests_equal, parse_digest
from .outcomes import CheckResult, Outcome, Reason, result, valid

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
EMPTY_ROOT = hashlib.sha256(b"").digest()


def leaf_hash(leaf_data: bytes) -> bytes:
    """MTH({d}) = SHA-256(0x00 || d)."""
    if not isinstance(leaf_data, (bytes, bytearray, memoryview)):
        raise TypeError("leaf data must be bytes")
    return hashlib.sha256(LEAF_PREFIX + bytes(leaf_data)).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    """SHA-256(0x01 || left || right)."""
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def veritrace_leaf_hash(manifest_digest: bytes | str) -> bytes:
    """VERITRACE leaf: SHA-256(0x00 || H_Mi) with H_Mi exactly 32 bytes."""
    return leaf_hash(parse_digest(manifest_digest))


def _build_levels(leaf_hashes: Sequence[bytes]) -> list[list[bytes]]:
    levels = [list(leaf_hashes)]
    cur = levels[0]
    while len(cur) > 1:
        nxt = [node_hash(cur[i], cur[i + 1]) for i in range(0, len(cur) - 1, 2)]
        if len(cur) % 2:
            nxt.append(cur[-1])  # promote, do not duplicate
        levels.append(nxt)
        cur = nxt
    return levels


def root_from_leaf_hashes(leaf_hashes: Sequence[bytes]) -> bytes:
    if not leaf_hashes:
        return EMPTY_ROOT
    return _build_levels(leaf_hashes)[-1][0]


def _largest_power_of_two_below(n: int) -> int:
    """Largest power of two strictly less than n (n >= 2)."""
    return 1 << ((n - 1).bit_length() - 1)


class MerkleTree:
    """Immutable materialized tree over an ordered list of leaf hashes."""

    __slots__ = ("_levels", "_size")

    def __init__(self, leaf_hashes: Sequence[bytes]):
        for h in leaf_hashes:
            if len(h) != DIGEST_SIZE:
                raise MalformedDigest("leaf hashes must be 32 bytes")
        self._size = len(leaf_hashes)
        self._levels = _build_levels(leaf_hashes) if leaf_hashes else [[]]

    @classmethod
    def from_leaf_data(cls, leaves: Sequence[bytes]) -> "MerkleTree":
        return cls([leaf_hash(d) for d in leaves])

    @classmethod
    def from_manifest_digests(cls, digests: Sequence[bytes | str]) -> "MerkleTree":
        return cls([veritrace_leaf_hash(d) for d in digests])

    @property
    def size(self) -> int:
        return self._size

    @property
    def root(self) -> bytes:
        return EMPTY_ROOT if self._size == 0 else self._levels[-1][0]

    def leaf_hash_at(self, index: int) -> bytes:
        return self._levels[0][index]

    def inclusion_proof(self, index: int) -> list[bytes]:
        """Ordered (leaf-to-root) audit path for `index`."""
        if isinstance(index, bool) or not isinstance(index, int):
            raise TypeError("leaf index must be an integer")
        if not 0 <= index < self._size:
            raise IndexError(f"leaf index {index} outside tree of size {self._size}")
        path: list[bytes] = []
        m = index
        for level in self._levels[:-1]:
            sibling = m ^ 1
            if sibling < len(level):
                path.append(level[sibling])
            m >>= 1
        return path

    def _range_hash(self, lo: int, hi: int) -> bytes:
        """MTH(D[lo:hi]); uses stored nodes for aligned perfect subtrees."""
        n = hi - lo
        if n & (n - 1) == 0 and lo % n == 0:
            return self._levels[n.bit_length() - 1][lo // n]
        return root_from_leaf_hashes(self._levels[0][lo:hi])

    def consistency_proof(self, old_size: int) -> list[bytes]:
        """RFC 9162 section 2.1.4.1 PROOF(m, D[n]) for 0 < m <= n."""
        n = self._size
        if isinstance(old_size, bool) or not isinstance(old_size, int):
            raise TypeError("old size must be an integer")
        if not 0 < old_size <= n:
            raise ValueError(f"old size must satisfy 0 < m <= {n}, got {old_size}")
        out: list[bytes] = []

        def subproof(m: int, lo: int, hi: int, complete: bool) -> None:
            size = hi - lo
            if m == size:
                if not complete:
                    out.append(self._range_hash(lo, hi))
                return
            k = _largest_power_of_two_below(size)
            if m <= k:
                subproof(m, lo, lo + k, complete)
                out.append(self._range_hash(lo + k, hi))
            else:
                subproof(m - k, lo + k, hi, False)
                out.append(self._range_hash(lo, lo + k))

        subproof(old_size, 0, n, True)
        return out


MAX_TREE_SIZE = 2**64 - 1  # RFC 9162 section 2.1: tree_size is a uint64


class ProofBoundExceeded(ValueError):
    """A proof is longer than any valid proof for the stated tree size."""


def _require_uint64(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    if not 0 <= value <= MAX_TREE_SIZE:
        raise ValueError(f"{name} outside the RFC 9162 uint64 range")
    return value


def max_inclusion_proof_length(tree_size: int) -> int:
    """Upper bound ceil(log2(tree_size)) on an RFC 9162 inclusion proof (0 for size 1)."""
    return (tree_size - 1).bit_length() if tree_size > 0 else 0


def max_consistency_proof_length(second_size: int) -> int:
    """Upper bound ceil(log2(second_size)) + 1 on an RFC 9162 consistency proof."""
    return (second_size - 1).bit_length() + 1 if second_size > 0 else 0


def _parse_nodes(proof: Sequence[object], max_len: int | None = None) -> list[bytes]:
    if proof is None:
        return []
    if not isinstance(proof, (list, tuple)):
        raise MalformedDigest("proof must be a list or tuple of 32-byte nodes")
    if max_len is not None and len(proof) > max_len:
        raise ProofBoundExceeded(f"proof has {len(proof)} nodes; at most {max_len} are possible for the stated size")
    return [parse_digest(p) for p in proof]  # type: ignore[arg-type]


def root_from_inclusion_proof(leaf_index: int, tree_size: int, leaf: bytes, proof: Sequence[bytes]) -> bytes:
    """RFC 9162 section 2.1.3.2. Raises ValueError for structurally invalid proofs."""
    if (not isinstance(leaf_index, int) or not isinstance(tree_size, int)
            or isinstance(leaf_index, bool) or isinstance(tree_size, bool)):
        raise ValueError("index and size must be integers")
    if leaf_index > MAX_TREE_SIZE or tree_size > MAX_TREE_SIZE:
        raise ValueError("index or size outside the RFC 9162 uint64 range")
    if leaf_index < 0 or tree_size <= 0 or leaf_index >= tree_size:
        raise ValueError("leaf index outside tree")
    fn, sn, r = leaf_index, tree_size - 1, leaf
    for p in proof:
        if sn == 0:
            raise ValueError("extraneous proof node")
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
        raise ValueError("proof too short for tree size")
    return r


def verify_inclusion(
    *, leaf_hash_value: bytes | str, leaf_index: int, tree_size: int, proof: Sequence[object], root: bytes | str | None
) -> CheckResult:
    """Verify an inclusion proof for an already-computed leaf hash."""
    check = "merkle_inclusion"
    if root is None:
        return result(check, Outcome.MISSING, Reason.MISSING_REFERENCE, "no trusted root supplied")
    try:
        trusted_root = parse_digest(root)  # type: ignore[arg-type]
    except MalformedDigest as e:
        return result(check, Outcome.INDETERMINATE, Reason.MALFORMED_REFERENCE, f"root: {e}")
    try:
        _require_uint64("leaf index", leaf_index)
        _require_uint64("tree size", tree_size)
    except ValueError as e:
        return result(check, Outcome.INVALID, Reason.INVALID_PROOF, str(e))
    try:
        leaf = parse_digest(leaf_hash_value)  # type: ignore[arg-type]
        nodes = _parse_nodes(proof, max_inclusion_proof_length(tree_size))
    except ProofBoundExceeded as e:
        return result(check, Outcome.INVALID, Reason.INVALID_PROOF, str(e), tree_size=tree_size)
    except MalformedDigest as e:
        return result(check, Outcome.INVALID, Reason.INVALID_PROOF, f"malformed proof element: {e}")
    try:
        computed = root_from_inclusion_proof(leaf_index, tree_size, leaf, nodes)
    except ValueError as e:
        return result(check, Outcome.INVALID, Reason.INVALID_PROOF, str(e),
                      leaf_index=leaf_index, tree_size=tree_size, proof_length=len(nodes))
    if not digests_equal(computed, trusted_root):
        return result(check, Outcome.INVALID, Reason.INVALID_PROOF, "computed root differs from trusted root",
                      computed_root=computed.hex(), root=trusted_root.hex())
    return valid(check, "leaf included under trusted root for the stated size and index",
                 leaf_index=leaf_index, tree_size=tree_size, root=trusted_root.hex())


def verify_manifest_inclusion(
    *, manifest_digest: bytes | str, leaf_index: int, tree_size: int, proof: Sequence[object], root: bytes | str | None
) -> CheckResult:
    """VERITRACE profile: leaf = SHA-256(0x00 || H_Mi)."""
    try:
        lh = veritrace_leaf_hash(manifest_digest)
    except MalformedDigest as e:
        return result("merkle_inclusion", Outcome.INDETERMINATE, Reason.MALFORMED_INPUT, f"manifest digest: {e}")
    return verify_inclusion(leaf_hash_value=lh, leaf_index=leaf_index, tree_size=tree_size, proof=proof, root=root)


def _verify_consistency_raw(first: int, second: int, first_hash: bytes, second_hash: bytes, path: list[bytes]) -> None:
    """RFC 9162 section 2.1.4.2. Raises ValueError on any failure."""
    if first < 0 or second < 0 or first > second:
        raise ValueError("require 0 <= first <= second")
    if first == 0:
        raise ValueError("consistency from an empty tree is not meaningful")
    if first == second:
        if path:
            raise ValueError("equal sizes require an empty proof")
        if not digests_equal(first_hash, second_hash):
            raise ValueError("equal sizes but roots differ")
        return
    if not path:
        raise ValueError("empty consistency proof")
    if first & (first - 1) == 0:
        path = [first_hash] + path
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            raise ValueError("extraneous proof node")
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
        raise ValueError("proof too short")
    if not digests_equal(fr, first_hash):
        raise ValueError("first root mismatch")
    if not digests_equal(sr, second_hash):
        raise ValueError("second root mismatch")


def verify_consistency(
    *, first_size: int, second_size: int, first_root: bytes | str, second_root: bytes | str, proof: Sequence[object]
) -> CheckResult:
    check = "merkle_consistency"
    if first_root is None or second_root is None:
        return result(check, Outcome.MISSING, Reason.MISSING_REFERENCE, "no trusted root supplied for both sizes")
    try:
        r1 = parse_digest(first_root)  # type: ignore[arg-type]
        r2 = parse_digest(second_root)  # type: ignore[arg-type]
    except MalformedDigest as e:
        return result(check, Outcome.INDETERMINATE, Reason.MALFORMED_REFERENCE, str(e))
    try:
        _require_uint64("first size", first_size)
        _require_uint64("second size", second_size)
    except ValueError as e:
        return result(check, Outcome.INVALID, Reason.INVALID_PROOF, str(e))
    try:
        nodes = _parse_nodes(proof, max_consistency_proof_length(second_size))
    except ProofBoundExceeded as e:
        return result(check, Outcome.INVALID, Reason.INVALID_PROOF, str(e), second_size=second_size)
    except MalformedDigest as e:
        return result(check, Outcome.INVALID, Reason.INVALID_PROOF, f"malformed proof element: {e}")
    try:
        _verify_consistency_raw(first_size, second_size, r1, r2, nodes)
    except ValueError as e:
        return result(check, Outcome.INVALID, Reason.INVALID_PROOF, str(e))
    return valid(check, "second tree extends first tree", first_size=first_size, second_size=second_size)


@dataclass(frozen=True)
class InclusionBundle:
    """Convenience bundle produced by the prototype (not a wire format)."""

    leaf_index: int
    tree_size: int
    leaf_hash: bytes
    proof: tuple[bytes, ...]
    root: bytes
