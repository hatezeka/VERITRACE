"""Oracle self-checks and property-based cross-implementation agreement (evaluator oracle vs the
separately written fixture implementation). Tests may import both; the runtime evaluator never does."""
import hashlib
import json

from hypothesis import given, settings
from hypothesis import strategies as st

from veritrace_d02.oracles import authz, digest, ed25519, jcs, merkle, provenance, streams
from veritrace_d02.targets import jcs_impl, merkle_impl


def test_all_oracle_selfchecks_pass():
    for mod in (digest, jcs, ed25519, merkle, streams, provenance, authz):
        res = mod.selfcheck()
        assert res and all(r["ok"] for r in res), (mod.__name__, [r for r in res if not r["ok"]])


json_scalars = st.one_of(st.none(), st.booleans(), st.integers(-(2 ** 53) + 1, 2 ** 53 - 1),
                         st.floats(allow_nan=False, allow_infinity=False), st.text(max_size=12))
json_values = st.recursive(json_scalars, lambda c: st.one_of(st.lists(c, max_size=4),
                                                             st.dictionaries(st.text(max_size=6), c, max_size=4)), max_leaves=12)


@settings(max_examples=150, deadline=None)
@given(json_values)
def test_jcs_oracle_agrees_with_independent_canonicaliser(v):
    raw = json.dumps(v, ensure_ascii=False).encode()
    cls, d = jcs.classify(raw)
    assert cls == "VALID_JSON"
    assert hashlib.sha256(jcs_impl.canonical_bytes(raw)).hexdigest() == d


@settings(max_examples=150, deadline=None)
@given(st.integers(1, 70), st.data())
def test_merkle_oracle_and_iterative_verifier_agree(n, data):
    leaves = [merkle.leaf_hash(i.to_bytes(4, "big")) for i in range(n)]
    m = data.draw(st.integers(0, n - 1))
    proof = merkle.path(m, leaves)
    root = merkle.mth(leaves)
    assert merkle.verify(m, n, leaves[m], proof, root)
    assert merkle_impl.root_from_inclusion(m, n, leaves[m], proof) == root
    if proof:
        j = data.draw(st.integers(0, len(proof) - 1))
        bad = list(proof)
        bad[j] = bytes(32)
        assert not merkle.verify(m, n, leaves[m], bad, root)
        assert merkle_impl.root_from_inclusion(m, n, leaves[m], bad) != root


@settings(max_examples=40, deadline=None)
@given(st.binary(min_size=32, max_size=32), st.binary(min_size=32, max_size=32), st.integers(0, 63))
def test_ed25519_oracle_detects_any_single_bit_signature_change(seed, hm, bit):
    sk = ed25519.lab_key(seed.hex())
    sig = bytearray(sk.sign(ed25519.message(hm.hex())))
    assert ed25519.verify(ed25519.pub_bytes(sk), ed25519.message(hm.hex()), bytes(sig))
    sig[bit // 8 % 64] ^= 1 << (bit % 8)
    assert not ed25519.verify(ed25519.pub_bytes(sk), ed25519.message(hm.hex()), bytes(sig))


def test_ed25519_key_provenance_rules():
    sk = ed25519.lab_key("k")
    pub = ed25519.pub_bytes(sk)
    hm = "ab" * 32
    sig = sk.sign(ed25519.message(hm))
    store = {"k1": {"pub": pub.hex(), "status": "ACTIVE"}}
    assert ed25519.expected(algorithm="ed25519", sig=sig, key_id="k1", package_pub=None, trust_store=store, manifest_hex=hm) == \
        {"signature": "VALID", "trust": "VALID"}
    # a package-supplied key never establishes its own trust
    assert ed25519.expected(algorithm="ed25519", sig=sig, key_id=None, package_pub=pub, trust_store={},
                            manifest_hex=hm)["trust"] == "UNTRUSTED"
    assert ed25519.expected(algorithm="ed25519", sig=sig, key_id="k1", package_pub=None,
                            trust_store={"k1": {"pub": pub.hex(), "status": "REVOKED"}}, manifest_hex=hm)["trust"] == "UNTRUSTED"
    assert ed25519.expected(algorithm="ed25519", sig=None, key_id=None, package_pub=None, trust_store={},
                            manifest_hex=hm) == {"signature": "MISSING", "trust": "MISSING"}


def test_jcs_strictness_and_od_jcs_1():
    assert jcs.classify(b'\xef\xbb\xbf{}')[0] == "MALFORMED"
    assert jcs.classify(b'{"a":NaN}')[0] == "MALFORMED"
    assert jcs.classify(b'{"a":\xff}')[0] == "MALFORMED"
    assert jcs.classify(b'{"a":-9007199254740993}')[0] == "OD_JCS_1"
    assert jcs.classify(b'{"a":9007199254740992}')[0] == "OD_JCS_1"
    assert jcs.classify(b'{"a":9007199254740991}')[0] == "VALID_JSON"
