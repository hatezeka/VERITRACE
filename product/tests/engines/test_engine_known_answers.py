"""Known-answer evidence for the vendored Package C engines in this product environment.

The upstream suite (589 tests) depends on ``hypothesis``, which cannot be installed
in the MEC03 workspace. These tests re-run the third-party known-answer vectors
that the upstream suite also uses, against the exact vendored engine code and the
installed ``cryptography`` build, so the product does not rely on upstream results alone.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from veritrace_math import merkle, raw, signature
from veritrace_math.outcomes import Outcome

VEC = Path(__file__).resolve().parent / "vectors"


def test_sha256_known_answers():
    data = json.loads((VEC / "sha256_kat.json").read_text())
    for v in data["vectors"]:
        if "message_hex" in v:
            msg = bytes.fromhex(v["message_hex"])
        elif "message_ascii" in v:
            msg = v["message_ascii"].encode("ascii")
        else:
            msg = v["message_repeat"]["ascii"].encode("ascii") * v["message_repeat"]["count"]
        assert raw.sha256_bytes(msg).hex() == v["sha256"], v["id"]


def _wycheproof_cases():
    w = json.loads((VEC / "third_party" / "wycheproof-ed25519" / "ed25519_test.json").read_text())
    for g in w["testGroups"]:
        pk = bytes.fromhex(g["publicKey"]["pk"])
        for t in g["tests"]:
            yield pk, t


def test_wycheproof_ed25519():
    seen = {"valid": 0, "invalid": 0, "acceptable": 0}
    for pk, t in _wycheproof_cases():
        res = signature.verify_ed25519(pk, bytes.fromhex(t["msg"]), bytes.fromhex(t["sig"]))
        seen[t["result"]] += 1
        if t["result"] == "valid":
            assert res.outcome is Outcome.VALID, t["tcId"]
        elif t["result"] == "invalid":
            assert res.outcome is not Outcome.VALID, t["tcId"]
    assert seen["valid"] > 0 and seen["invalid"] > 0


def _b64(s):
    return base64.b64decode(s) if s is not None else None


@pytest.mark.parametrize("path", sorted((VEC / "third_party" / "merkle-transparency-dev" / "inclusion").rglob("*.json")),
                         ids=lambda p: f"{p.parent.name}/{p.name}")
def test_rfc9162_inclusion_vectors(path):
    v = json.loads(path.read_text())
    proof = [_b64(p) for p in (v.get("proof") or [])]
    res = merkle.verify_inclusion(leaf_hash_value=_b64(v["leafHash"]), leaf_index=v["leafIdx"],
                                  tree_size=v["treeSize"], proof=proof, root=_b64(v["root"]))
    if v.get("wantErr"):
        assert res.outcome is not Outcome.VALID, v.get("desc")
    else:
        assert res.outcome is Outcome.VALID, v.get("desc")


def test_tree_proofs_round_trip():
    digests = [raw.sha256_bytes(bytes([i])) for i in range(13)]
    tree = merkle.MerkleTree.from_manifest_digests(digests)
    for i, d in enumerate(digests):
        res = merkle.verify_manifest_inclusion(manifest_digest=d, leaf_index=i, tree_size=13,
                                               proof=tree.inclusion_proof(i), root=tree.root)
        assert res.outcome is Outcome.VALID
    bad = merkle.verify_manifest_inclusion(manifest_digest=digests[0], leaf_index=1, tree_size=13,
                                           proof=tree.inclusion_proof(0), root=tree.root)
    assert bad.outcome is Outcome.INVALID
