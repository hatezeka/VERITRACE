"""Engine F — Ed25519 manifest signature primitive (C01-12)."""

from __future__ import annotations

import hashlib
import random

import pytest
from conftest import VECTORS, load_json

from veritrace_math import signature as sig
from veritrace_math.outcomes import Outcome, Reason

WYCHE = load_json(VECTORS / "third_party" / "wycheproof-ed25519" / "ed25519_test.json")
CASES = [(g["publicKey"]["pk"], t) for g in WYCHE["testGroups"] for t in g["tests"]]
RFC8032 = {80: "Test 1", 81: "Test 2", 82: "Test 3", 83: "Test 1024"}


def test_vector_file_shape():
    assert WYCHE["numberOfTests"] == len(CASES) == 210


@pytest.mark.oracle
@pytest.mark.parametrize("pk,case", [c for c in CASES if c[1]["result"] != "acceptable"],
                         ids=[f"tc{c[1]['tcId']}-{c[1]['result']}" for c in CASES if c[1]["result"] != "acceptable"])
def test_wycheproof_valid_and_invalid(pk, case):
    r = sig.verify_ed25519(bytes.fromhex(pk), bytes.fromhex(case["msg"]), bytes.fromhex(case["sig"]))
    if case["result"] == "valid":
        assert r.outcome is Outcome.VALID, case
    else:
        assert r.outcome is not Outcome.VALID, case


def test_wycheproof_acceptable_cases_are_deterministic():
    """'acceptable' = policy-dependent (small/mixed-order keys). Behaviour is
    recorded, not asserted as correct; a stricter policy is a PD-04 decision."""
    acceptable = [(pk, c) for pk, c in CASES if c["result"] == "acceptable"]
    assert len(acceptable) == 29
    for pk, c in acceptable:
        a = sig.verify_ed25519(bytes.fromhex(pk), bytes.fromhex(c["msg"]), bytes.fromhex(c["sig"]))
        b = sig.verify_ed25519(bytes.fromhex(pk), bytes.fromhex(c["msg"]), bytes.fromhex(c["sig"]))
        assert a == b


@pytest.mark.oracle
def test_rfc8032_section_7_1_vectors_present_and_valid():
    found = {c["tcId"]: (pk, c) for pk, c in CASES if c["tcId"] in RFC8032}
    assert set(found) == set(RFC8032)
    for tc, (pk, c) in found.items():
        assert c["comment"] == f"draft-josefsson-eddsa-ed25519-02: {RFC8032[tc]}"
        assert sig.verify_ed25519(bytes.fromhex(pk), bytes.fromhex(c["msg"]), bytes.fromhex(c["sig"])).is_valid
    # RFC 8032 TEST 1 public key derivation from its published secret key
    sk1 = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    assert sig.public_key_from_seed(sk1).hex() == found[80][0]


SEED = random.Random(25519).randbytes(32)  # synthetic disposable key
PK = sig.public_key_from_seed(SEED)
H_M = hashlib.sha256(b'{"synthetic":"manifest"}').digest()


def test_manifest_signing_message_exact_bytes():
    msg = sig.manifest_signing_message(H_M)
    assert msg == b"VERITRACE/MANIFEST/v1" + b"\x00" + H_M
    assert len(msg) == 21 + 1 + 32
    assert sig.manifest_signing_message(H_M.hex()) == msg
    with pytest.raises(ValueError):
        sig.manifest_signing_message(H_M[:31])


def test_sign_verify_roundtrip_and_determinism():
    s1 = sig.sign_manifest_digest_for_testing(SEED, H_M)
    assert s1 == sig.sign_manifest_digest_for_testing(SEED, H_M)  # RFC 8032 signatures are deterministic
    assert sig.verify_manifest_signature(PK, H_M, s1).is_valid


def test_altered_message_and_domain_rejected():
    s = sig.sign_manifest_digest_for_testing(SEED, H_M)
    altered = bytearray(H_M)
    altered[0] ^= 1
    r = sig.verify_manifest_signature(PK, bytes(altered), s)
    assert (r.outcome, r.reason) == (Outcome.INVALID, Reason.INVALID_SIGNATURE)
    # a signature over the bare digest (no domain separation) must not verify as a manifest signature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    bare = Ed25519PrivateKey.from_private_bytes(SEED).sign(H_M)
    other_domain = Ed25519PrivateKey.from_private_bytes(SEED).sign(b"VERITRACE/MANIFEST/v2\x00" + H_M)
    assert sig.verify_manifest_signature(PK, H_M, bare).outcome is Outcome.INVALID
    assert sig.verify_manifest_signature(PK, H_M, other_domain).outcome is Outcome.INVALID


def test_wrong_public_key_rejected():
    s = sig.sign_manifest_digest_for_testing(SEED, H_M)
    other = sig.public_key_from_seed(random.Random(1).randbytes(32))
    assert sig.verify_manifest_signature(other, H_M, s).reason is Reason.INVALID_SIGNATURE


def test_every_signature_bit_flip_rejected():
    s = sig.sign_manifest_digest_for_testing(SEED, H_M)
    for bit in range(512):
        b = bytearray(s)
        b[bit // 8] ^= 1 << (bit % 8)
        assert not sig.verify_manifest_signature(PK, H_M, bytes(b)).is_valid, bit


@pytest.mark.parametrize("bad_sig", [b"", b"\x00" * 63, b"\x00" * 65, "00" * 64, None])
def test_malformed_signature_is_indeterminate(bad_sig):
    r = sig.verify_manifest_signature(PK, H_M, bad_sig)  # type: ignore[arg-type]
    assert (r.outcome, r.reason) == (Outcome.INDETERMINATE, Reason.MALFORMED_INPUT)


def test_malformed_public_key_and_digest():
    s = sig.sign_manifest_digest_for_testing(SEED, H_M)
    for bad_pk in (b"", PK[:31], PK + b"\x00", PK.hex()):
        r = sig.verify_manifest_signature(bad_pk, H_M, s)  # type: ignore[arg-type]
        assert (r.outcome, r.reason) == (Outcome.INDETERMINATE, Reason.MALFORMED_REFERENCE)
    assert sig.verify_manifest_signature(PK, b"short", s).reason is Reason.MALFORMED_INPUT
    with pytest.raises(ValueError):
        sig.sign_manifest_digest_for_testing(b"short", H_M)


def test_signer_trust_is_never_decided_here():
    r = sig.signer_trust(PK)
    assert (r.outcome, r.reason) == (Outcome.INDETERMINATE, Reason.CONTRACT_UNRESOLVED)
    assert "PD-04" in r.detail
