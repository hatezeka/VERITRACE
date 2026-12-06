"""Independently configured trust statements: keys, checkpoints and external references."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from veritrace_c02.common import Interval
from veritrace_c03.common import Outcome, ValidationError
from veritrace_c03.trustconfig import (KeyTrustStore, SigningTime, TrustConfiguration, TrustedChainCheckpoint,
                                       TrustedExternalReference, TrustedKeyBinding, TrustedMerkleCheckpoint)

K1, K2 = bytes(range(32)), bytes(range(1, 33))


def binding(**kw):
    args = dict(key_ref="k", public_key=K1, tenant="t", purposes=frozenset({"sign"}), anchor_id="anchor-1")
    args.update(kw)
    return TrustedKeyBinding(**args)


def store(*bs):
    return KeyTrustStore(tuple(bs), "SYNTHETIC test statements")


def at(lo, hi, trusted=True):
    return SigningTime(Interval(lo, hi), trusted)


def test_resolution_basic_rows():
    s = store(binding())
    assert s.resolve("k", "t", "sign", None).outcome is Outcome.VALID
    assert s.resolve("k", "t", "sign", None).trusted_key == K1
    assert s.resolve(None, "t", "sign", None).reason == "MISSING_REFERENCE"
    r = s.resolve("other", "t", "sign", None)
    assert (r.outcome, r.reason, r.bound_key) == (Outcome.UNTRUSTED, "UNTRUSTED_KEY", None)
    r = s.resolve("k", "t2", "sign", None)
    assert (r.outcome, r.reason, r.trusted_key, r.bound_key) == (Outcome.UNTRUSTED, "KEY_OUT_OF_SCOPE", None, K1)
    assert s.resolve("k", "t", "encrypt", None).reason == "KEY_OUT_OF_SCOPE"


def test_conflicting_statements_never_pick_one():
    r = store(binding(), binding(public_key=K2, anchor_id="anchor-2")).resolve("k", "t", "sign", None)
    assert (r.outcome, r.reason, r.conflicting, r.bound_key) == (Outcome.INDETERMINATE, "CONFLICTING_EVIDENCE",
                                                                 True, None)
    assert r.anchors == ("anchor-1", "anchor-2")
    r = store(binding(), binding(anchor_id="anchor-2", revoked_at=10)).resolve("k", "t", "sign", at(20, 20))
    assert (r.outcome, r.reason, r.bound_key) == (Outcome.INDETERMINATE, "CONFLICTING_EVIDENCE", K1)


def _oracle(lo, hi, trusted, vf, vu, rv):
    """Independent restatement of the time rules for a constrained binding."""
    if rv is not None:
        if not trusted:
            return "INDETERMINATE"
        if lo >= rv:
            return "UNTRUSTED"
        if hi >= rv:
            return "INDETERMINATE"
    if vf is not None and hi < vf:
        return "UNTRUSTED"
    if vf is not None and lo < vf:
        return "INDETERMINATE"
    if vu is not None and lo >= vu:
        return "UNTRUSTED"
    if vu is not None and hi >= vu:
        return "INDETERMINATE"
    if not trusted and (vf is not None or vu is not None):
        return "INDETERMINATE"
    return "VALID"


@given(st.integers(0, 50), st.integers(0, 10), st.booleans(), st.one_of(st.none(), st.integers(0, 40)),
       st.one_of(st.none(), st.integers(1, 30)), st.one_of(st.none(), st.integers(0, 60)))
def test_time_window_rules_match_oracle(lo, w, trusted, vf, span, rv):
    vu = None if span is None else (vf or 0) + span
    if vf is None and vu is None and rv is None:
        rv = 25
    r = store(binding(valid_from=vf, valid_until=vu, revoked_at=rv)).resolve("k", "t", "sign",
                                                                             at(lo, lo + w, trusted))
    assert r.outcome.value == _oracle(lo, lo + w, trusted, vf, vu, rv)
    assert (r.trusted_key == K1) == (r.outcome is Outcome.VALID)


def test_time_constrained_binding_without_time_is_indeterminate():
    r = store(binding(valid_from=0)).resolve("k", "t", "sign", None)
    assert (r.outcome, r.reason) == (Outcome.INDETERMINATE, "TRUST_TIME_AMBIGUOUS")


@pytest.mark.parametrize("build", [
    lambda: binding(public_key=bytes(31)), lambda: binding(public_key="00" * 32),
    lambda: binding(purposes={"sign"}), lambda: binding(purposes=frozenset()),
    lambda: binding(valid_from=10, valid_until=10), lambda: binding(revoked_at=1.5), lambda: binding(tenant=""),
    lambda: KeyTrustStore((binding(),), ""), lambda: KeyTrustStore([binding()], "b"),
    lambda: SigningTime((0, 1), True), lambda: SigningTime(Interval(0, 1), 1),
    lambda: TrustedMerkleCheckpoint("t", "b", 0, bytes(32), "basis"),
    lambda: TrustedMerkleCheckpoint("t", "b", 1, bytes(31), "basis"),
    lambda: TrustedMerkleCheckpoint("t", "b", 1, bytes(32), " "),
    lambda: TrustedChainCheckpoint("t", "s", "e", -1, bytes(32), "basis"),
    lambda: TrustedExternalReference(0, bytes(32), "0x" + "a" * 40, "basis"),
    lambda: TrustedExternalReference(1, bytes(32), "0x" + "A" * 40, "basis"),
    lambda: TrustedExternalReference(1, bytes(32), "0x" + "a" * 39, "basis"),
    lambda: TrustConfiguration(""),
])
def test_trust_statements_reject_invalid(build):
    with pytest.raises(ValidationError):
        build()


def test_checkpoint_lookup_found_absent_conflicting_and_assumptions():
    a = TrustedMerkleCheckpoint("t", "b1", 4, bytes(32), "basis-a")
    same = TrustedMerkleCheckpoint("t", "b1", 4, bytes(32), "basis-b")  # same facts, other basis: not a conflict
    diff = TrustedMerkleCheckpoint("t", "b1", 5, bytes(32), "basis-c")
    ch = TrustedChainCheckpoint("t", "s", "e", 3, bytes(32), "chain-basis")
    ext = TrustedExternalReference(31337, "11" * 32, "0x" + "a" * 40, "ext-basis")
    cfg = TrustConfiguration("cfg", store(binding()), (a, same), (ch,), ext, ("note-1",))
    assert cfg.merkle_checkpoint("t", "b1").status == "FOUND"
    assert cfg.merkle_checkpoint("t", "b2").status == "ABSENT"
    assert cfg.merkle_checkpoint("other", "b1").status == "ABSENT"
    assert TrustConfiguration("c", merkle_checkpoints=(a, diff)).merkle_checkpoint("t", "b1").status == "CONFLICTING"
    assert cfg.chain_checkpoint("t", "s", "e").value is ch
    assert cfg.external.genesis_hash == bytes.fromhex("11" * 32)
    text = "\n".join(cfg.assumptions())
    for b in ("SYNTHETIC test statements", "basis-a", "basis-b", "chain-basis", "ext-basis", "note-1"):
        assert b in text
