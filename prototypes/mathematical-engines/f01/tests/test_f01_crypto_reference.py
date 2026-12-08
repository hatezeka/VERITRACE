"""F01-CRY-01..03: Engine F versus an independent RFC 8032 reference, and Keccak-256 qualification."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import random
from pathlib import Path

import pytest
from conftest import PRODUCT_SRC, SEED, VECTORS

from veritrace_f01 import ed25519_ref as E
from veritrace_f01 import keccak_ref as K
from veritrace_math import signature as S
from veritrace_math.outcomes import Outcome

P = E.p


def ossl_valid(pk, msg, sig) -> bool:
    return S.verify_ed25519(pk, msg, sig).outcome is Outcome.VALID


# ------------------------------------------------------------------ Ed25519
def wycheproof_cases():
    w = json.loads((VECTORS / "third_party" / "wycheproof-ed25519" / "ed25519_test.json").read_text())
    for g in w["testGroups"]:
        pk = bytes.fromhex(g["publicKey"]["pk"] if "publicKey" in g else g["key"]["pk"])
        for t in g["tests"]:
            yield t["tcId"], t["result"], pk, bytes.fromhex(t["msg"]), bytes.fromhex(t["sig"])


def test_engine_f_equals_independent_cofactorless_strict_reference_on_all_wycheproof():
    n = 0
    for tc, res, pk, msg, sig in wycheproof_cases():
        assert ossl_valid(pk, msg, sig) is E.verify(pk, msg, sig), tc
        if res == "valid":
            assert ossl_valid(pk, msg, sig), tc
        if res == "invalid":
            assert not ossl_valid(pk, msg, sig), tc
        n += 1
    assert n == 210


def test_rfc8032_test_1():
    sk = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pk = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46b"
                        "d25bf5f0595bbe24655141438e7a100b")
    assert S.public_key_from_seed(sk) == pk
    assert ossl_valid(pk, b"", sig) and E.verify(pk, b"", sig)


@pytest.mark.parametrize("j", range(0, 19))
@pytest.mark.parametrize("sign", [0, 1])
def test_noncanonical_public_key_never_verifies(j, sign):
    pk = ((P + j) | (sign << 255)).to_bytes(32, "little")
    for R in (bytes(32), (1).to_bytes(32, "little"), pk):
        for msg in (b"", b"m", b"other"):
            r = S.verify_ed25519(pk, msg, R + bytes(32))
            assert r.outcome is not Outcome.VALID


def test_negative_zero_x_encodings_refused():
    for y in (1, P - 1):
        pk = (y | (1 << 255)).to_bytes(32, "little")
        assert not S.is_canonical_point_encoding(pk)
        assert S.verify_ed25519(pk, b"m", bytes(64)).outcome is not Outcome.VALID


def test_s_not_reduced_refused():
    seed = bytes(range(32))
    pk = S.public_key_from_seed(seed)
    hm = hashlib.sha256(b"x").digest()
    sig = S.sign_manifest_digest_for_testing(seed, hm)
    s = int.from_bytes(sig[32:], "little")
    bad = sig[:32] + (s + E.L).to_bytes(32, "little")
    r = S.verify_manifest_signature(pk, hm, bad)
    assert r.outcome is Outcome.INVALID and "reduced" in r.detail


def test_canonical_signatures_unaffected_property():
    rnd = random.Random(SEED + 30)
    for _ in range(200):
        seed = rnd.randbytes(32)
        hm = rnd.randbytes(32)
        sig = S.sign_manifest_digest_for_testing(seed, hm)
        pk = S.public_key_from_seed(seed)
        assert S.verify_manifest_signature(pk, hm, sig).is_valid
        bad = bytearray(sig)
        bad[rnd.randrange(64)] ^= 1 << rnd.randrange(8)
        assert not S.verify_manifest_signature(pk, hm, bytes(bad)).is_valid


def test_od_ed_1_small_order_identity_key_is_documented_not_decided():
    """OD-ED-1 / PD-04 remain OPEN: the canonical identity key with R = identity, S = 0 verifies ANY message
    under Engine F (cofactorless RFC 8032 permits it). The no-small-order policy option rejects it. F01 does
    not select the policy; it records the exact consequence."""
    pk = (1).to_bytes(32, "little")
    sig = (1).to_bytes(32, "little") + bytes(32)
    for msg in (b"any", b"other message"):
        assert ossl_valid(pk, msg, sig)
        assert not E.verify(pk, msg, sig, E.STRICT_NO_SMALL_ORDER)


def test_mixed_order_key_cofactored_vs_cofactorless_divergence_is_exact():
    def enc(Pt):
        X, Y, Z, _ = Pt
        zi = E._inv(Z)
        x, y = X * zi % P, Y * zi % P
        return (y | ((x & 1) << 255)).to_bytes(32, "little")
    rnd = random.Random(SEED + 31)
    while True:
        Pt = E.decode_point(rnd.randrange(P).to_bytes(32, "little"))
        if Pt is None:
            continue
        T8 = E._mul(E.L, Pt)
        if not E._eq(E._mul(4, T8), E.IDENTITY):
            break
    a = rnd.randrange(1, E.L)
    A = E._add(E._mul(a, E.G), T8)
    Ab = enc(A)
    seen = set()
    for i in range(48):
        msg = b"f01-%d" % i
        r = rnd.randrange(1, E.L)
        Rb = enc(E._mul(r, E.G))
        k = int.from_bytes(hashlib.sha512(Rb + Ab + msg).digest(), "little") % E.L
        sig = Rb + ((r + k * a) % E.L).to_bytes(32, "little")
        assert E.verify(Ab, msg, sig, E.COFACTORED_STRICT)
        assert ossl_valid(Ab, msg, sig) is (k % 8 == 0) is E.verify(Ab, msg, sig)
        seen.add(k % 8 == 0)
    assert False in seen


# ------------------------------------------------------------------ Keccak-256
def test_keccak_reference_known_answers():
    assert K.keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert K.keccak256(b"abc").hex() == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    assert K.keccak256(b"Updated(uint256,bytes32)") != hashlib.sha3_256(b"Updated(uint256,bytes32)").digest()


def test_keccak_reference_is_not_sha3():
    rnd = random.Random(SEED + 32)
    for _ in range(50):
        m = rnd.randbytes(rnd.randint(0, 300))
        assert K.keccak256(m) != hashlib.sha3_256(m).digest()


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.skipif(PRODUCT_SRC is None, reason="set VERITRACE_PRODUCT_SRC to a product checkout's product/src")
def test_product_keccak_copies_agree_with_independent_reference():
    src = Path(PRODUCT_SRC)
    k1 = _load(src / "veritrace" / "registry" / "keccak.py", "f01_pk1").keccak256
    k2 = _load(src / "veritrace_verify" / "keccak.py", "f01_pk2").keccak256
    rnd = random.Random(SEED + 33)
    lens = list(range(0, 300)) + [rnd.randint(300, 5000) for _ in range(700)]
    for n in lens:
        m = rnd.randbytes(n)
        assert K.keccak256(m) == k1(m) == k2(m), n
