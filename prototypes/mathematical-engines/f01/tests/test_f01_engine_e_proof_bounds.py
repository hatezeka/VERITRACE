"""F01-MRK-01..06: Engine E verifier totality and proof bounds, against the independent RFC 9162 oracle."""

from __future__ import annotations

import random
import sys

import pytest
from conftest import ENGINES, SEED

sys.path.insert(0, str(ENGINES / "tests"))
from oracles import rfc9162_reference as O  # noqa: E402

from veritrace_math import merkle as M  # noqa: E402
from veritrace_math.outcomes import CheckResult, Outcome  # noqa: E402

LEAVES = [bytes([i % 256, i // 256]) for i in range(130)]


def tree(n):
    return M.MerkleTree.from_leaf_data(LEAVES[:n])


def test_bounds_are_sound_and_tight_against_the_oracle():
    for n in range(1, 130):
        L = LEAVES[:n]
        inc = [len(O.path(m, L)) for m in range(n)]
        assert max(inc) == M.max_inclusion_proof_length(n)
        if n > 1:
            assert max(len(O.proof(m, L)) for m in range(1, n)) <= M.max_consistency_proof_length(n)


def test_every_valid_proof_still_verifies():
    for n in range(1, 70):
        t = tree(n)
        for i in range(n):
            r = M.verify_inclusion(leaf_hash_value=t.leaf_hash_at(i), leaf_index=i, tree_size=n,
                                   proof=t.inclusion_proof(i), root=t.root)
            assert r.is_valid
        for m in range(1, n + 1):
            r = M.verify_consistency(first_size=m, second_size=n, first_root=tree(m).root, second_root=t.root,
                                     proof=t.consistency_proof(m))
            assert r.is_valid, (m, n)


HOSTILE = [None, True, False, 7.0, "7", b"7", -1, 2**64, 2**10000, [], {}, object(), float("nan")]


def test_verifiers_are_total_over_hostile_inputs():
    t = tree(7)
    lh, pr = t.leaf_hash_at(2), t.inclusion_proof(2)
    rnd = random.Random(SEED + 20)
    proofs = [pr, tuple(pr), None, set(pr), {p: 1 for p in pr}, iter(pr), "ab", b"\x00" * 32, [1, 2], [b"x"] * 3]
    for _ in range(4000):
        kw = dict(leaf_hash_value=rnd.choice([lh, "00" * 32, None, 3]),
                  leaf_index=rnd.choice(HOSTILE + [2, 0]), tree_size=rnd.choice(HOSTILE + [7, 1]),
                  proof=rnd.choice(proofs), root=rnd.choice([t.root, None, "zz", t.root.hex()]))
        assert isinstance(M.verify_inclusion(**kw), CheckResult)
        kc = dict(first_size=rnd.choice(HOSTILE + [3]), second_size=rnd.choice(HOSTILE + [7]),
                  first_root=rnd.choice([tree(3).root, None, "zz"]), second_root=rnd.choice([t.root, None]),
                  proof=rnd.choice(proofs))
        assert isinstance(M.verify_consistency(**kc), CheckResult)


@pytest.mark.parametrize("bad", [True, False])
def test_booleans_are_not_sizes_or_indices(bad):
    one = M.leaf_hash(b"\x00")
    r = M.verify_inclusion(leaf_hash_value=one, leaf_index=0, tree_size=bad, proof=[], root=one)
    assert r.outcome is Outcome.INVALID
    r = M.verify_consistency(first_size=bad, second_size=bad, first_root=one, second_root=one, proof=[])
    assert r.outcome is Outcome.INVALID
    with pytest.raises(TypeError):
        tree(3).inclusion_proof(bad)
    with pytest.raises(TypeError):
        tree(3).consistency_proof(bad)


def test_uint64_range():
    t = tree(7)
    for size in (2**64, 2**64 + 5):
        r = M.verify_inclusion(leaf_hash_value=t.leaf_hash_at(0), leaf_index=0, tree_size=size, proof=[], root=t.root)
        assert r.outcome is Outcome.INVALID and "uint64" in r.detail


def test_oversized_proof_rejected_before_any_node_is_decoded():
    """The bound is checked before decoding: junk elements would otherwise be reported as malformed."""
    t = tree(7)
    junk = ["not-a-digest"] * (M.max_inclusion_proof_length(7) + 1)
    r = M.verify_inclusion(leaf_hash_value=t.leaf_hash_at(0), leaf_index=0, tree_size=7, proof=junk, root=t.root)
    assert r.outcome is Outcome.INVALID and "at most" in r.detail
    junk = ["not-a-digest"] * (M.max_consistency_proof_length(7) + 1)
    r = M.verify_consistency(first_size=3, second_size=7, first_root=tree(3).root, second_root=t.root, proof=junk)
    assert r.outcome is Outcome.INVALID and "at most" in r.detail


def test_unordered_or_one_shot_containers_refused():
    t = tree(7)
    pr = t.inclusion_proof(2)
    for bad in (set(pr), {p: 1 for p in pr}, iter(pr), (p for p in pr)):
        r = M.verify_inclusion(leaf_hash_value=t.leaf_hash_at(2), leaf_index=2, tree_size=7, proof=bad, root=t.root)
        assert r.outcome is Outcome.INVALID


def test_missing_consistency_root_is_missing():
    t = tree(7)
    r = M.verify_consistency(first_size=3, second_size=7, first_root=None, second_root=t.root,
                             proof=t.consistency_proof(3))
    assert r.outcome is Outcome.MISSING


def test_negative_sibling_mutations_still_rejected():
    rnd = random.Random(SEED + 21)
    for n in range(2, 60):
        t = tree(n)
        i = rnd.randrange(n)
        pr = t.inclusion_proof(i)
        if not pr:
            continue
        k = rnd.randrange(len(pr))
        bad = list(pr)
        bad[k] = bytes([bad[k][0] ^ 1]) + bad[k][1:]
        assert not M.verify_inclusion(leaf_hash_value=t.leaf_hash_at(i), leaf_index=i, tree_size=n, proof=bad,
                                      root=t.root).is_valid
        assert not M.verify_inclusion(leaf_hash_value=t.leaf_hash_at(i), leaf_index=i, tree_size=n,
                                      proof=pr + [pr[0]], root=t.root).is_valid
        assert not M.verify_inclusion(leaf_hash_value=t.leaf_hash_at(i), leaf_index=i, tree_size=n,
                                      proof=pr[:-1], root=t.root).is_valid
