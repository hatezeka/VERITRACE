"""Encryption-at-rest mechanism (VTE2) and the review findings against the F04 VTE1 candidate.

All keys here come from InMemoryTestKeyProvider (TEST ONLY). The KeyPolicy values are TEST values and carry the
decision reference "TEST-ONLY-NOT-PD04": PD-04 remains open and no production value is implied.
"""
from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path

import pytest

from vt_deploy import keyprovider as kp

TENANT_A, TENANT_B = "8d1b4f0e-0000-4000-8000-00000000000a", "8d1b4f0e-0000-4000-8000-00000000000b"
TEST_POLICY = kp.KeyPolicy(max_wraps_per_kek=1000, decision_reference="TEST-ONLY-NOT-PD04")


def provider(policy=TEST_POLICY):
    p = kp.InMemoryTestKeyProvider(policy, acknowledge_test_only=True)
    r = p.create("vault-kek", 1)
    p.transition(r, kp.KeyState.ACTIVE)
    return p, r


def test_round_trip_and_digest_binding():
    p, _ = provider()
    data = b"evidence bytes" * 100
    h = hashlib.sha256(data).hexdigest()
    blob = kp.seal(p, data, tenant_id=TENANT_A)
    assert kp.open_(p, blob, tenant_id=TENANT_A, sha256_hex=h) == data
    with pytest.raises(Exception):
        kp.open_(p, blob, tenant_id=TENANT_B, sha256_hex=h)
    with pytest.raises(Exception):
        kp.open_(p, blob, tenant_id=TENANT_A, sha256_hex=hashlib.sha256(b"other").hexdigest())


def test_header_names_the_kek_and_tampering_fails():
    p, r = provider()
    data = b"x" * 64
    blob = kp.seal(p, data, tenant_id=TENANT_A)
    ref, *_ = kp.parse(blob)
    assert ref == r
    tampered = bytearray(blob)
    tampered[-1] ^= 1
    with pytest.raises(Exception):
        kp.open_(p, bytes(tampered), tenant_id=TENANT_A, sha256_hex=hashlib.sha256(data).hexdigest())
    # Changing the KEK version in the header breaks the DEK-wrap AAD.
    p.create("vault-kek", 2)
    off = 7 + len(b"vault-kek")
    forged = blob[:off] + (2).to_bytes(4, "big") + blob[off + 4:]
    with pytest.raises(Exception):
        kp.open_(p, forged, tenant_id=TENANT_A, sha256_hex=hashlib.sha256(data).hexdigest())


def test_state_machine_enforced():
    p, r1 = provider()
    data = b"d"
    h = hashlib.sha256(data).hexdigest()
    old = kp.seal(p, data, tenant_id=TENANT_A)
    r2 = p.create("vault-kek", 2)
    with pytest.raises(kp.KeyRefused, match="SECOND_ACTIVE"):
        p.transition(r2, kp.KeyState.ACTIVE)
    p.transition(r1, kp.KeyState.DECRYPT_ONLY)
    with pytest.raises(kp.KeyRefused, match="NO_ACTIVE"):
        kp.seal(p, data, tenant_id=TENANT_A)
    assert kp.open_(p, old, tenant_id=TENANT_A, sha256_hex=h) == data   # DECRYPT_ONLY still opens
    p.transition(r2, kp.KeyState.ACTIVE)
    new = kp.rewrap(p, old, tenant_id=TENANT_A, sha256_hex=h)
    assert kp.parse(new)[0] == r2 and new[-(16 + 1):] == old[-(16 + 1):]   # content ciphertext unchanged
    p.transition(r1, kp.KeyState.REVOKED)
    with pytest.raises(kp.KeyRefused, match="KEY_STATE_REVOKED"):
        kp.open_(p, old, tenant_id=TENANT_A, sha256_hex=h)
    assert kp.open_(p, new, tenant_id=TENANT_A, sha256_hex=h) == data
    p.transition(r1, kp.KeyState.DESTROYED)
    with pytest.raises(kp.KeyRefused):
        p.transition(r1, kp.KeyState.ACTIVE)


def test_purpose_and_suspension():
    p, r = provider()
    blob = kp.seal(p, b"z", tenant_id=TENANT_A)
    with pytest.raises(kp.KeyRefused, match="WRONG_PURPOSE"):
        kp.open_(p, blob, tenant_id=TENANT_A, sha256_hex=hashlib.sha256(b"z").hexdigest(), purpose="signing")
    p.transition(r, kp.KeyState.SUSPENDED)
    with pytest.raises(kp.KeyRefused, match="KEY_STATE_SUSPENDED"):
        kp.open_(p, blob, tenant_id=TENANT_A, sha256_hex=hashlib.sha256(b"z").hexdigest())


def test_wrap_budget_enforced():
    p, _ = provider(kp.KeyPolicy(max_wraps_per_kek=3, decision_reference="TEST-ONLY-NOT-PD04"))
    for _ in range(3):
        kp.seal(p, b"a", tenant_id=TENANT_A)
    with pytest.raises(kp.KeyRefused, match="WRAP_BUDGET_EXHAUSTED"):
        kp.seal(p, b"a", tenant_id=TENANT_A)


def test_policy_has_no_defaults_and_bounds():
    with pytest.raises(TypeError):
        kp.KeyPolicy()  # type: ignore[call-arg]
    with pytest.raises(ValueError):
        kp.KeyPolicy(max_wraps_per_kek=2 ** 32 + 1, decision_reference="x")
    with pytest.raises(ValueError):
        kp.KeyPolicy(max_wraps_per_kek=10, decision_reference=" ")
    with pytest.raises(kp.KeyRefused):
        kp.InMemoryTestKeyProvider(TEST_POLICY)


def test_malformed_envelopes_refused():
    for blob in (b"", b"VTE1" + bytes(100), b"VTE2\x02\x00\x01a" + bytes(100), b"VTE2\x01\x00\x00" + bytes(100),
                 b"VTE2\x01\x00\x05abc"):
        with pytest.raises(kp.EnvelopeError):
            kp.parse(blob)


def test_review_vte1_envelope_does_not_identify_its_kek():
    """Review finding CRY-01 against the F04 candidate: VTE1 carries no KEK identifier, so after rotation a
    reader cannot tell which key to use and has to try keys. Observed on the published component."""
    root = Path(__file__).resolve().parents[2] / "f04" / "src" / "vt_f04" / "vault_guard.py"
    spec = importlib.util.spec_from_file_location("vg_f04", root)
    vg = importlib.util.module_from_spec(spec)
    import sys
    sys.modules['vg_f04'] = vg
    spec.loader.exec_module(vg)
    c = vg.EnvelopeCipher(bytes(range(32)), "lab-kek-1")
    data = b"q"
    blob = c.seal(data, tenant_id=TENANT_A, sha256_hex=hashlib.sha256(data).hexdigest())
    assert b"lab-kek-1" not in blob and len(blob) == 4 + 12 + 48 + 12 + len(data) + 16
