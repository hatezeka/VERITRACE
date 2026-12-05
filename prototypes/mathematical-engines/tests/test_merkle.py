"""Engine E — RFC 9162 Merkle tree, inclusion and consistency (C01-08..C01-10, C01-14)."""

from __future__ import annotations

import base64
import hashlib
import json
import random
import re

import pytest
from conftest import VECTORS
from hypothesis import given
from hypothesis import strategies as st
from oracles import rfc9162_reference as ref

from veritrace_math import merkle
from veritrace_math.outcomes import Outcome, Reason

TD = VECTORS / "third_party" / "merkle-transparency-dev"


def _go_hex_block(name: str) -> list[bytes]:
    src = (TD / "constants.go").read_text(encoding="utf-8")
    body = re.search(rf"func {name}\(\)[^{{]*\{{(.*?)\n\}}", src, re.S).group(1)
    return [bytes.fromhex(h) for h in re.findall(r'hd\("([0-9a-f]*)"\)', body)]


LEAF_INPUTS = _go_hex_block("LeafInputs")
ROOTS = [merkle.EMPTY_ROOT] + _go_hex_block("RootHashes")  # index = tree size


def _b64(v):
    return None if v is None else base64.b64decode(v)


def _vector_files(kind: str):
    return sorted((TD / kind).rglob("*.json"))


# ---------------------------------------------------------------- third-party vectors
def test_constants_parsed():
    assert len(LEAF_INPUTS) == 8 and len(ROOTS) == 9
    assert merkle.EMPTY_ROOT.hex() == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


@pytest.mark.oracle
@pytest.mark.parametrize("size", range(9))
def test_roots_match_transparency_dev(size):
    assert merkle.MerkleTree.from_leaf_data(LEAF_INPUTS[:size]).root == ROOTS[size]


INCLUSION = _vector_files("inclusion")
CONSISTENCY = _vector_files("consistency")


@pytest.mark.oracle
@pytest.mark.parametrize("path", INCLUSION, ids=[str(p.relative_to(TD)) for p in INCLUSION])
def test_transparency_dev_inclusion_vectors(path):
    v = json.loads(path.read_text())
    r = merkle.verify_inclusion(leaf_hash_value=_b64(v["leafHash"]), leaf_index=v["leafIdx"],
                                tree_size=v["treeSize"], proof=[_b64(p) for p in (v["proof"] or [])],
                                root=_b64(v["root"]))
    assert r.is_valid is (not v["wantErr"]), (v["desc"], r)


# Documented divergences where this prototype is STRICTER than the Go reference.
# Go's equal-sizes branch returns root1 without checking its width; the
# canonical rule "verify decoded digest bytes with strict width checking"
# rejects a 12-byte placeholder root as a malformed reference.
STRICTER_THAN_REFERENCE = {
    "consistency/additional/sizes-are-equal-one-and-proof-is-empty.json",
}


@pytest.mark.oracle
@pytest.mark.parametrize("path", CONSISTENCY, ids=[str(p.relative_to(TD)) for p in CONSISTENCY])
def test_transparency_dev_consistency_vectors(path):
    v = json.loads(path.read_text())
    r = merkle.verify_consistency(first_size=v["size1"], second_size=v["size2"], first_root=_b64(v["root1"]),
                                  second_root=_b64(v["root2"]), proof=[_b64(p) for p in (v["proof"] or [])])
    if str(path.relative_to(TD)) in STRICTER_THAN_REFERENCE:
        assert not v["wantErr"] and len(_b64(v["root1"])) != 32
        assert (r.outcome, r.reason) == (Outcome.INDETERMINATE, Reason.MALFORMED_REFERENCE)
        return
    assert r.is_valid is (not v["wantErr"]), (v["desc"], r)


def test_vector_counts():
    assert (len(INCLUSION), len(CONSISTENCY)) == (len(list((TD / "inclusion").rglob("*.json"))),
                                                  len(list((TD / "consistency").rglob("*.json"))))
    assert len(INCLUSION) + len(CONSISTENCY) == 196


# ---------------------------------------------------------------- spec-literal oracle
def _leaves(n: int, seed: int = 0) -> list[bytes]:
    rng = random.Random(seed * 7919 + n)
    return [rng.randbytes(rng.randrange(0, 40)) for _ in range(n)]


@pytest.mark.oracle
def test_roots_match_recursive_oracle_all_sizes_to_300():
    for n in range(0, 301):
        lv = _leaves(n)
        assert merkle.MerkleTree.from_leaf_data(lv).root == ref.mth(lv), n


@pytest.mark.oracle
def test_inclusion_proofs_match_oracle_path_and_verify():
    for n in list(range(1, 65)) + [100, 127, 128, 129, 255, 257]:
        lv = _leaves(n, 1)
        tree = merkle.MerkleTree.from_leaf_data(lv)
        for m in range(n):
            proof = tree.inclusion_proof(m)
            assert proof == ref.path(m, lv), (n, m)
            r = merkle.verify_inclusion(leaf_hash_value=merkle.leaf_hash(lv[m]), leaf_index=m, tree_size=n,
                                        proof=proof, root=ref.mth(lv))
            assert r.is_valid, (n, m)


@pytest.mark.oracle
def test_consistency_proofs_match_oracle_and_verify():
    for n in range(1, 41):
        lv = _leaves(n, 2)
        tree = merkle.MerkleTree.from_leaf_data(lv)
        for m in range(1, n + 1):
            p = tree.consistency_proof(m)
            assert p == ref.proof(m, lv), (m, n)
            r = merkle.verify_consistency(first_size=m, second_size=n, first_root=ref.mth(lv[:m]),
                                          second_root=ref.mth(lv), proof=p)
            assert r.is_valid, (m, n)


@pytest.mark.oracle
def test_larger_bounded_tree_against_oracle():
    n = 2**14 + 3
    rng = random.Random(14)
    lv = [rng.randbytes(32) for _ in range(n)]
    tree = merkle.MerkleTree.from_leaf_data(lv)
    assert tree.root == ref.mth(lv)
    for m in (0, 1, 2**14 - 1, 2**14, n - 1):
        assert tree.inclusion_proof(m) == ref.path(m, lv)
    assert tree.consistency_proof(2**14) == ref.proof(2**14, lv)


# ---------------------------------------------------------------- structure and tamper
def test_odd_sizes_promote_and_never_duplicate():
    a, b, c = (bytes([i]) for i in range(3))
    three = merkle.MerkleTree.from_leaf_data([a, b, c]).root
    assert three != merkle.MerkleTree.from_leaf_data([a, b, c, c]).root
    expected = merkle.node_hash(merkle.node_hash(merkle.leaf_hash(a), merkle.leaf_hash(b)), merkle.leaf_hash(c))
    assert three == expected


def test_domain_separation_blocks_interior_node_as_leaf():
    lv = [b"a", b"b"]
    tree = merkle.MerkleTree.from_leaf_data(lv)
    forged_leaf_data = merkle.leaf_hash(b"a") + merkle.leaf_hash(b"b")
    assert merkle.MerkleTree.from_leaf_data([forged_leaf_data]).root != tree.root
    r = merkle.verify_inclusion(leaf_hash_value=tree.root, leaf_index=0, tree_size=1, proof=[], root=tree.root)
    assert r.is_valid  # a root IS a valid 1-leaf "leaf hash" only if the caller supplies it as a leaf hash;
    r = merkle.verify_manifest_inclusion(manifest_digest=forged_leaf_data[:32], leaf_index=0, tree_size=2,
                                         proof=[merkle.leaf_hash(b"b")], root=tree.root)
    assert r.outcome is Outcome.INVALID  # leaf data are always re-hashed with 0x00 in the profile


def test_empty_and_single_leaf_trees():
    assert merkle.MerkleTree([]).root == merkle.EMPTY_ROOT
    with pytest.raises(IndexError):
        merkle.MerkleTree([]).inclusion_proof(0)
    t = merkle.MerkleTree.from_leaf_data([b"only"])
    assert t.inclusion_proof(0) == [] and t.root == merkle.leaf_hash(b"only")
    r = merkle.verify_inclusion(leaf_hash_value=t.root, leaf_index=0, tree_size=0, proof=[], root=t.root)
    assert r.reason is Reason.INVALID_PROOF


def _setup(n=11, m=6):
    lv = _leaves(n, 3)
    t = merkle.MerkleTree.from_leaf_data(lv)
    return lv, t, merkle.leaf_hash(lv[m]), t.inclusion_proof(m), m, n


def test_every_altered_sibling_bit_rejected():
    lv, t, lh, proof, m, n = _setup()
    for i, node in enumerate(proof):
        for bit in range(256):
            mutated = list(proof)
            b = bytearray(node)
            b[bit // 8] ^= 1 << (bit % 8)
            mutated[i] = bytes(b)
            r = merkle.verify_inclusion(leaf_hash_value=lh, leaf_index=m, tree_size=n, proof=mutated, root=t.root)
            assert (r.outcome, r.reason) == (Outcome.INVALID, Reason.INVALID_PROOF)


def test_tree_size_is_not_authenticated_by_the_proof_alone():
    """RFC 9162 property: a proof does not commit to tree size. For index 6,
    sizes 11 and 12 share one path shape, so a size-11 proof with a claimed size
    of 12 reconstructs the size-11 root. Size must come from the same trusted
    checkpoint as the root (canonical: bind size into the anchored manifest)."""
    lv = _leaves(12, 3)
    t11 = merkle.MerkleTree.from_leaf_data(lv[:11])
    t12 = merkle.MerkleTree.from_leaf_data(lv)
    lh, p11 = merkle.leaf_hash(lv[6]), t11.inclusion_proof(6)
    assert merkle.verify_inclusion(leaf_hash_value=lh, leaf_index=6, tree_size=12, proof=p11, root=t11.root).is_valid
    assert not merkle.verify_inclusion(leaf_hash_value=lh, leaf_index=6, tree_size=12, proof=p11,
                                       root=t12.root).is_valid
    # a size whose path SHAPE differs is rejected structurally
    assert not merkle.verify_inclusion(leaf_hash_value=lh, leaf_index=6, tree_size=7, proof=p11,
                                       root=t11.root).is_valid


@pytest.mark.parametrize("change", ["index+1", "index-1", "size-4", "size*2", "extra", "missing",
                                    "reversed", "wrong_root", "wrong_leaf", "index=size", "neg_index",
                                    "bool_index", "short_node", "string_proof"])
def test_malformed_and_tampered_inclusion_rejected(change):
    lv, t, lh, proof, m, n = _setup()
    kw = dict(leaf_hash_value=lh, leaf_index=m, tree_size=n, proof=list(proof), root=t.root)
    if change == "index+1":
        kw["leaf_index"] = m + 1
    elif change == "index-1":
        kw["leaf_index"] = m - 1
    elif change == "size-4":
        kw["tree_size"] = n - 4  # 7: different path shape for index 6
    elif change == "size*2":
        kw["tree_size"] = n * 2
    elif change == "extra":
        kw["proof"] = proof + [hashlib.sha256(b"x").digest()]
    elif change == "missing":
        kw["proof"] = proof[:-1]
    elif change == "reversed":
        kw["proof"] = list(reversed(proof))
    elif change == "wrong_root":
        kw["root"] = hashlib.sha256(b"r").digest()
    elif change == "wrong_leaf":
        kw["leaf_hash_value"] = merkle.leaf_hash(b"other")
    elif change == "index=size":
        kw["leaf_index"] = n
    elif change == "neg_index":
        kw["leaf_index"] = -1
    elif change == "bool_index":
        kw["leaf_index"] = True
    elif change == "short_node":
        kw["proof"] = [proof[0][:31]] + proof[1:]
    elif change == "string_proof":
        kw["proof"] = proof[0].hex()
    r = merkle.verify_inclusion(**kw)
    assert r.outcome is Outcome.INVALID and r.reason is Reason.INVALID_PROOF, change


def test_reference_outcomes():
    lv, t, lh, proof, m, n = _setup()
    assert merkle.verify_inclusion(leaf_hash_value=lh, leaf_index=m, tree_size=n, proof=proof,
                                   root=None).outcome is Outcome.MISSING
    assert merkle.verify_inclusion(leaf_hash_value=lh, leaf_index=m, tree_size=n, proof=proof,
                                   root="ab").reason is Reason.MALFORMED_REFERENCE
    assert merkle.verify_consistency(first_size=1, second_size=2, first_root="ab", second_root=t.root,
                                     proof=[]).reason is Reason.MALFORMED_REFERENCE
    assert merkle.verify_consistency(first_size=1, second_size=2, first_root=t.root, second_root=t.root,
                                     proof=[b"x"]).reason is Reason.INVALID_PROOF


def test_consistency_tamper_cases():
    lv = _leaves(13, 4)
    t = merkle.MerkleTree.from_leaf_data(lv)
    p = t.consistency_proof(5)
    r1, r2 = ref.mth(lv[:5]), t.root
    ok = dict(first_size=5, second_size=13, first_root=r1, second_root=r2, proof=p)
    assert merkle.verify_consistency(**ok).is_valid
    # Claimed second sizes 9..16 share this proof's shape and are accepted with
    # the size-13 root: size is not self-authenticating (see
    # test_tree_size_is_not_authenticated_by_the_proof_alone). 8 differs in shape.
    for s2 in range(9, 17):
        assert merkle.verify_consistency(**dict(ok, second_size=s2)).is_valid
    for bad in (dict(ok, first_size=6), dict(ok, second_size=8), dict(ok, first_root=r2),
                dict(ok, proof=p[:-1]), dict(ok, proof=p + [r1]), dict(ok, first_size=0),
                dict(ok, first_size=14), dict(ok, proof=[])):
        assert not merkle.verify_consistency(**bad).is_valid
    with pytest.raises(ValueError):
        t.consistency_proof(0)
    with pytest.raises(ValueError):
        t.consistency_proof(14)


def test_veritrace_profile_requires_32_byte_manifest_digests():
    ds = [hashlib.sha256(bytes([i])).digest() for i in range(5)]
    t = merkle.MerkleTree.from_manifest_digests(ds)
    assert t.root == ref.mth(ds)
    r = merkle.verify_manifest_inclusion(manifest_digest=ds[3].hex(), leaf_index=3, tree_size=5,
                                         proof=t.inclusion_proof(3), root=t.root)
    assert r.is_valid
    assert merkle.verify_manifest_inclusion(manifest_digest=b"short", leaf_index=3, tree_size=5,
                                            proof=t.inclusion_proof(3), root=t.root).reason is Reason.MALFORMED_INPUT
    with pytest.raises(ValueError):
        merkle.MerkleTree.from_manifest_digests([b"x" * 31])
    with pytest.raises(ValueError):
        merkle.MerkleTree([b"x" * 31])
    with pytest.raises(TypeError):
        merkle.leaf_hash("text")  # type: ignore[arg-type]


@given(st.lists(st.binary(max_size=16), min_size=1, max_size=70), st.data())
def test_property_generated_proofs_verify_and_wrong_index_fails(lv, data):
    t = merkle.MerkleTree.from_leaf_data(lv)
    m = data.draw(st.integers(0, len(lv) - 1))
    lh = merkle.leaf_hash(lv[m])
    proof = t.inclusion_proof(m)
    assert merkle.verify_inclusion(leaf_hash_value=lh, leaf_index=m, tree_size=len(lv), proof=proof,
                                   root=t.root).is_valid
    other = data.draw(st.integers(0, len(lv) - 1))
    if other != m and len(t.inclusion_proof(other)) == len(proof):
        # same-length path at a different index must not verify (unless leaves collide)
        if merkle.leaf_hash(lv[other]) != lh:
            assert not merkle.verify_inclusion(leaf_hash_value=lh, leaf_index=other, tree_size=len(lv),
                                               proof=proof, root=t.root).is_valid
