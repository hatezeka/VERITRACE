import hashlib
import json

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from veritrace_d01.oracles import ed25519, gaps, graph, jcs, merkle, sha256, vectors

from .conftest import needs_git


def test_sha256_fips_known_answers():
    assert all(c["pass"] for c in sha256.self_check())
    d = sha256.digest(b"abc")
    assert sha256.expected_verdict(d, b"abc") == "VALID" and sha256.expected_verdict(d, b"abd") == "INVALID"


# ----------------------------------------------------------------------------- JCS
@needs_git
def test_jcs_reference_vectors():
    for v in vectors.jcs_vectors():
        assert jcs.canonicalize(v["input"]) == v["expected"].rstrip(b"\n") or \
            jcs.canonicalize(v["input"]) == v["expected"], v["id"]


@pytest.mark.parametrize("text,err", [('{"a":1,"a":2}', "duplicate"), ('[NaN]', "non-finite"), ('[1e400]', "finite"),
                                      ('["\\ud800"]', "surrogate")])
def test_jcs_strict_profile(text, err):
    with pytest.raises(jcs.JcsError, match=err):
        jcs.canonicalize(text)


@pytest.mark.parametrize("x,want", [(0.0, "0"), (-0.0, "0"), (1e21, "1e+21"), (1e-7, "1e-7"), (123.456, "123.456"),
                                    (5e-324, "5e-324"), (1e20, "100000000000000000000"), (0.1, "0.1")])
def test_jcs_number_serialization(x, want):
    assert jcs.serialize_number(x) == want


def test_jcs_key_order_is_utf16():
    out = jcs.canonicalize(json.dumps({"\U0001f600": 1, "ﬁ": 2, "a": 3}))
    assert out == '{"a":3,"\U0001f600":1,"ﬁ":2}'.encode()


@settings(max_examples=150, deadline=None)
@given(st.recursive(st.none() | st.booleans() | st.integers(-2**53, 2**53) | st.text(max_size=8),
                    lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=5), c, max_size=4),
                    max_leaves=12))
def test_jcs_idempotent_and_order_independent(value):
    once = jcs.canonicalize(json.dumps(value))
    assert jcs.canonicalize(once) == once
    assert jcs.canonicalize(json.dumps(value, indent=2, sort_keys=False)) == once
    assert jcs.canonical_sha256(json.dumps(value)) == hashlib.sha256(once).hexdigest()


# ----------------------------------------------------------------------------- Merkle
@needs_git
def test_merkle_transparency_dev_vectors():
    agree, policy_dependent = 0, {}
    for v in vectors.merkle_vectors():
        if v["kind"] == "inclusion":
            got = [merkle.verify_inclusion(v["leaf"], v["index"], v["size"], v["proof"], [v["root"]],
                                           strict_width=w).outcome for w in (True, False)]
        else:
            got = [merkle.verify_consistency(v["size1"], v["size2"], v["root1"], v["root2"], v["proof"],
                                             strict_width=w).outcome for w in (True, False)]
        want = "INVALID" if v["wantErr"] else "VALID"
        if got[0] == got[1] == want:
            agree += 1
        else:
            policy_dependent[v["id"]] = got
    width = len(policy_dependent)
    assert policy_dependent == {
        "consistency/additional/sizes-are-equal-one-and-proof-is-empty.json": ["INVALID", "VALID"],
        "inclusion/single-entry/empty-root-and-leaf.json": ["INVALID", "VALID"]}
    assert agree == 194 and width == 2  # OD-MERKLE-2


@settings(max_examples=60, deadline=None)
@given(st.integers(1, 40), st.data())
def test_merkle_generated_proofs_verify_and_tamper_fails(n, data):
    leaves = [merkle.leaf_hash(i.to_bytes(4, "big")) for i in range(n)]
    root = merkle.mth(leaves)
    i = data.draw(st.integers(0, n - 1))
    proof = merkle.inclusion_path(i, leaves)
    leaf = leaves[i]
    assert merkle.verify_inclusion(leaf, i, n, proof, [root]).outcome == "VALID"
    assert len(proof) == merkle.expected_inclusion_length(i, n)
    if proof:
        bad = list(proof)
        bad[0] = bytes(32)
        assert merkle.verify_inclusion(leaf, i, n, bad, [root]).outcome == "INVALID"
        assert merkle.verify_inclusion(leaf, i, n, proof[:-1], [root]).reason == "PROOF_TOO_SHORT"
    assert merkle.verify_inclusion(leaf, i, n, proof + [bytes(32)], [root]).reason == "PROOF_TOO_LONG"
    m = data.draw(st.integers(1, n))
    cp = merkle.consistency_proof(m, leaves)
    assert merkle.verify_consistency(m, n, merkle.mth(leaves[:m]), root, cp).outcome == "VALID"


def test_merkle_trust_and_bound_policies():
    leaves = [merkle.leaf_hash(x) for x in (b"a", b"b", b"c")]
    root = merkle.mth(leaves)
    leaf, proof = leaves[0], merkle.inclusion_path(0, leaves)
    assert merkle.verify_inclusion(leaf, 0, 3, proof, []).reason == "NO_TRUSTED_ROOT"
    assert merkle.verify_inclusion(leaf, 0, 3, proof, [root, bytes(32)]).reason == "CONFLICTING_TRUSTED_ROOTS"
    assert merkle.verify_inclusion(leaf, 0, 3, proof, [root, root]).outcome == "VALID"
    assert merkle.verify_inclusion(leaf, 0, 3, proof, [root], max_proof_nodes=1).reason == "BOUND_EXCEEDED"
    assert merkle.verify_inclusion(leaf, 3, 3, proof, [root]).reason == "INDEX_OUTSIDE_TREE"
    assert merkle.verify_inclusion(leaf[:31], 0, 3, proof, [root]).reason == "MALFORMED_NODE"
    assert merkle.verify_consistency(0, 3, b"", root, []).reason in ("EMPTY_FIRST_TREE", "MALFORMED_NODE")
    assert merkle.verify_consistency(0, 3, bytes(32), root, []).reason == "EMPTY_FIRST_TREE"
    assert merkle.verify_consistency(3, 2, root, root, []).reason == "INVALID_SIZES"
    assert merkle.verify_consistency(3, 3, root, root, []).outcome == "VALID"
    assert merkle.verify_consistency(3, 3, root, root, [root]).reason == "NONEMPTY_PROOF_FOR_EQUAL_SIZES"
    assert merkle.verify_consistency(2, 3, root, root, []).reason == "EMPTY_PROOF"
    with pytest.raises(ValueError):
        merkle.consistency_proof(0, leaves)
    assert merkle.comparable({"trustInputDigest": "a"}, {"trustInputDigest": "b"})[1] == \
        "NOT_COMPARABLE_DIFFERENT_TRUST_INPUTS"
    assert merkle.comparable({"trustInputDigest": "a", "policyDigest": 1}, {"trustInputDigest": "a"})[0] is False
    assert merkle.comparable({}, {}) == (True, "COMPARABLE")


# ----------------------------------------------------------------------------- Ed25519 and trust
@needs_git
def test_ed25519_wycheproof():
    r = ed25519.self_check(vectors.wycheproof_ed25519())
    assert r["counts"]["disagree"] == 0 and r["counts"]["agree"] == 181 and r["counts"]["policyDependent"] == 29


def test_ed25519_domain_and_trust_separation():
    k = ed25519.test_key("t")
    other = ed25519.test_key("u")
    store = ed25519.TrustStore()
    store.add("k", ed25519.public_raw(k), ["tenant-a"])
    store.add("r", ed25519.public_raw(other), ["tenant-a"], revoked_at="2026-11-01")
    digest = hashlib.sha256(b"m").digest()
    sig = k.sign(ed25519.signing_message(digest))
    base = {"keyId": "k", "manifestDigest": digest, "signature": sig, "scope": "tenant-a", "at": "2026-12-01"}
    assert ed25519.evaluate(base, store)["accepted"]
    assert ed25519.evaluate(dict(base, scope="tenant-b"), store)["trustReason"] == "OUT_OF_SCOPE"
    assert ed25519.evaluate(dict(base, domain=b"VERITRACE/CHECKPOINT/v1"), store)["signatureReason"] == \
        "DOMAIN_MISMATCH"
    assert ed25519.evaluate(dict(base, keyId=None), store)["trust"] == "MISSING"
    assert ed25519.evaluate(dict(base, keyId="zz"), store)["trustReason"] == "UNKNOWN_KEY"
    assert ed25519.evaluate(dict(base, signature=None), store)["signature"] == "MISSING"
    assert ed25519.evaluate(dict(base, signature=b"x"), store)["signature"] == "INVALID"
    assert ed25519.evaluate(dict(base, manifestDigest=b"short"), store)["signatureReason"] == "MALFORMED_DIGEST"
    presented = dict(base, presentedPublicKey=ed25519.public_raw(other),
                     signature=other.sign(ed25519.signing_message(digest)))
    assert ed25519.evaluate(presented, store)["trustReason"] == "PRESENTED_KEY_NOT_TRUSTED_KEY"
    rsig = other.sign(ed25519.signing_message(digest))
    assert ed25519.evaluate(dict(base, keyId="r", signature=rsig), store)["trustReason"] == "REVOKED"
    assert ed25519.evaluate(dict(base, keyId="r", signature=rsig, at=None), store)["trust"] == "INDETERMINATE"
    assert ed25519.evaluate(dict(base, keyId="r", signature=rsig, at="2026-10-01"), store)["accepted"]
    with pytest.raises(ValueError):
        ed25519.signing_message(b"short")


# ----------------------------------------------------------------------------- SM-06 gaps oracle
def _case(**kw):
    c = {"profile": "contiguous", "grace": 5, "heartbeatTolerance": 10, "endTime": 100, "closeAt": None,
         "epochAuthenticated": True}
    c.update(kw)
    return c


def test_gap_oracle_paths():
    truth = {"records": {"1": {"arrivals": [(1, "a")]}, "2": {"arrivals": []}, "3": {"arrivals": [(3, "c")]}},
             "heartbeats": [5, 8]}
    out = gaps.expected(_case(), truth)
    assert out["gaps"]["2"]["path"] == ["PENDING", "CONFIRMED_OBSERVABLE"] and out["gaps"]["2"]["openedAt"] == 3
    late = {"records": {"1": {"arrivals": [(1, "a")]}, "2": {"arrivals": [(7, "b")]}, "3": {"arrivals": [(3, "c")]}},
            "heartbeats": [5, 8]}
    assert gaps.expected(_case(), late)["gaps"]["2"]["path"] == ["PENDING", "DELAYED_RESOLVED"]
    # grace 1: deadline 4 needs a heartbeat in (-6, 4]; none -> UNKNOWN; with one -> confirmed, then reopened
    assert gaps.expected(_case(grace=1), late)["gaps"]["2"]["path"][-1] == "UNKNOWN"
    assert gaps.expected(_case(grace=1), dict(late, heartbeats=[4]))["gaps"]["2"]["path"] == [
        "PENDING", "CONFIRMED_OBSERVABLE", "REOPENED"]
    assert gaps.expected(_case(), dict(truth, heartbeats=[]))["gaps"]["2"]["path"][-1] == "UNKNOWN"
    assert gaps.expected(_case(epochAuthenticated=False), truth)["gaps"]["2"]["path"][-1] == "UNKNOWN"
    assert gaps.expected(_case(closeAt=6), truth)["gaps"]["2"]["path"][-1] == "CLOSED_SCOPE"
    assert gaps.expected(_case(profile="sparse"), truth)["gaps"] == {}
    tail = {"records": {"1": {"arrivals": [(1, "a")]}, "2": {"arrivals": []}}, "heartbeats": []}
    assert gaps.expected(_case(), tail)["unobservableMissing"] == [2]
    dup = {"records": {"1": {"arrivals": [(1, "a"), (2, "a"), (3, "z")]}}, "heartbeats": [1, 50]}
    o = gaps.expected(_case(closeAt=2), dup)
    assert o["duplicates"] == 1 and o["conflicts"] == [1] and o["heartbeatGaps"] == 1


# ----------------------------------------------------------------------------- graph oracle
def _brute_cyclic(nodes, edges):
    """n lies on a cycle iff some successor w of n is n itself or reaches n."""
    return {a for a, w in edges if w == a or a in graph.ancestors_bfs(w, edges)}


@settings(max_examples=150, deadline=None)
@given(st.integers(1, 8).flatmap(lambda n: st.tuples(st.just([f"n{i}" for i in range(n)]),
                                                     st.lists(st.tuples(st.integers(0, n - 1), st.integers(0, n - 1)),
                                                              max_size=14))))
def test_tarjan_matches_reachability(data):
    nodes, idx = data
    edges = [(nodes[a], nodes[b]) for a, b in idx]
    assert graph.tarjan_cyclic_nodes(nodes, edges) == _brute_cyclic(nodes, edges)


def test_path_counting_and_custody():
    edges = [("d", "b"), ("d", "c"), ("b", "a"), ("c", "a")]
    assert graph.count_paths_dp("d", edges) == 2 and graph.ancestors_bfs("d", edges) == ["a", "b", "c"]
    with pytest.raises(ValueError):
        graph.count_paths_dp("x", [("x", "y"), ("y", "x")])
    f = graph.custody_findings([{"seq": 1, "body": "a"}, {"seq": 2, "body": "b"}, {"seq": 2, "body": "c"}],
                               lambda e: e["body"] != "a")
    assert f["conflictingSeq"] == [2] and f["invalidSignatureSeq"] == [1] and f["continuity"] == "BROKEN"
    assert graph.custody_findings([], lambda e: True)["continuity"] == "CONTINUOUS"
