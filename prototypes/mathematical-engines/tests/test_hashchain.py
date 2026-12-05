"""Engine D — epoch hash chain (C01-07)."""

from __future__ import annotations

import dataclasses
import hashlib
import shutil
import subprocess

import pytest
from hypothesis import assume, given
from hypothesis import strategies as st

from veritrace_math import hashchain as hc
from veritrace_math.outcomes import Outcome, Reason


def H(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


DIGESTS = [H(f"manifest-{i}".encode()) for i in range(6)]


def spec_literal_head(ds: list[bytes]) -> bytes:
    """Oracle: C_0 = 0^32; C_i = SHA-256(C_(i-1) || H_Mi) written literally."""
    c = b"\x00" * 32
    for d in ds:
        c = hashlib.sha256(c + d).digest()
    return c


def test_genesis_is_32_zero_bytes():
    assert hc.GENESIS == b"\x00" * 32


@pytest.mark.oracle
@pytest.mark.skipif(shutil.which("sha256sum") is None, reason="coreutils unavailable")
def test_first_link_known_answer_against_coreutils():
    h_m = H(b"abc")
    expected = subprocess.run(["sha256sum"], input=b"\x00" * 32 + h_m, capture_output=True, check=True)
    assert hc.link(hc.GENESIS, h_m).hex() == expected.stdout.split()[0].decode()


def test_build_matches_spec_literal_oracle():
    for n in range(len(DIGESTS) + 1):
        entries = hc.build_chain(DIGESTS[:n])
        head = entries[-1].head if entries else hc.GENESIS
        assert head == spec_literal_head(DIGESTS[:n]) == hc.chain_head(DIGESTS[:n])
        assert [e.position for e in entries] == list(range(1, n + 1))


def test_empty_chain():
    rep = hc.verify_chain([], trusted_head=hc.GENESIS, trusted_length=0)
    assert rep.overall.is_valid
    rep = hc.verify_chain([])
    assert rep.overall.outcome is Outcome.MISSING
    rep = hc.verify_chain([], trusted_head=hc.chain_head(DIGESTS[:1]))
    assert rep.overall.reason is Reason.CONTENT_MISMATCH  # entries missing vs trusted head


def test_single_and_multiple_entries_valid_against_trusted_head():
    for n in (1, 2, 6):
        entries = hc.build_chain(DIGESTS[:n])
        rep = hc.verify_chain(entries, trusted_head=entries[-1].head.hex(), trusted_length=n)
        assert rep.overall.is_valid and all(r.is_valid for r in rep.links)


def test_no_trusted_head_is_never_valid():
    entries = hc.build_chain(DIGESTS)
    rep = hc.verify_chain(entries)
    assert (rep.overall.outcome, rep.overall.reason) == (Outcome.MISSING, Reason.MISSING_REFERENCE)
    assert all(r.is_valid for r in rep.links)


def test_changed_evidence_hash_detected_at_its_position():
    entries = hc.build_chain(DIGESTS)
    entries[2] = dataclasses.replace(entries[2], manifest_digest=H(b"forged"))
    rep = hc.verify_chain(entries, trusted_head=hc.chain_head(DIGESTS))
    assert rep.first_failure_position == 3
    assert (rep.overall.outcome, rep.overall.reason) == (Outcome.INVALID, Reason.CONTENT_MISMATCH)


def test_removed_intermediate_entry_detected():
    entries = hc.build_chain(DIGESTS)
    del entries[2]
    entries = [dataclasses.replace(e, position=i) for i, e in enumerate(entries, 1)]
    rep = hc.verify_chain(entries, trusted_head=hc.chain_head(DIGESTS))
    assert rep.first_failure_position == 3
    assert rep.overall.reason is Reason.INVALID_REFERENCE


def test_removal_with_full_recomputation_only_caught_by_trusted_head():
    forged = hc.build_chain(DIGESTS[:2] + DIGESTS[3:])
    assert all(r.is_valid for r in hc.verify_chain(forged).links)
    rep = hc.verify_chain(forged, trusted_head=hc.chain_head(DIGESTS))
    assert (rep.overall.outcome, rep.overall.reason) == (Outcome.INVALID, Reason.CONTENT_MISMATCH)


def test_tail_truncation_distinguished_from_detectable_inconsistency():
    truncated = hc.build_chain(DIGESTS)[:4]
    assert hc.verify_chain(truncated).overall.outcome is Outcome.MISSING  # undetectable without reference
    rep = hc.verify_chain(truncated, trusted_head=hc.chain_head(DIGESTS), trusted_length=6)
    assert (rep.overall.outcome, rep.overall.reason) == (Outcome.INVALID, Reason.INVALID_REFERENCE)


def test_reordered_entries_detected():
    entries = hc.build_chain(DIGESTS)
    entries[1], entries[2] = entries[2], entries[1]
    entries = [dataclasses.replace(e, position=i) for i, e in enumerate(entries, 1)]
    rep = hc.verify_chain(entries, trusted_head=hc.chain_head(DIGESTS))
    assert rep.first_failure_position == 2
    assert hc.verify_digest_sequence([DIGESTS[0], DIGESTS[2], DIGESTS[1]] + DIGESTS[3:],
                                     trusted_head=hc.chain_head(DIGESTS)).outcome is Outcome.INVALID


def test_duplicate_entries_are_observations_not_failures():
    ds = [DIGESTS[0], DIGESTS[1], DIGESTS[0]]
    entries = hc.build_chain(ds)
    rep = hc.verify_chain(entries, trusted_head=entries[-1].head)
    assert rep.overall.is_valid
    assert rep.duplicate_manifest_positions == ((1, 3),)
    assert entries[0].head != entries[2].head  # same H_M, different positions -> different heads


def test_invalid_previous_hash_reference():
    entries = hc.build_chain(DIGESTS)
    bad_prev = H(b"not-the-previous-head")
    e = entries[3]
    entries[3] = hc.ChainEntry(e.position, e.manifest_digest, bad_prev, hc.link(bad_prev, e.manifest_digest))
    rep = hc.verify_chain(entries)
    assert rep.first_failure_position == 4
    assert rep.links[3].reason is Reason.INVALID_REFERENCE
    # entry 4 got a new head, so entry 5's stored predecessor no longer matches;
    # every other link is judged on its own fields and stays valid.
    assert rep.links[4].reason is Reason.INVALID_REFERENCE
    assert [r.is_valid for r in rep.links] == [True, True, True, False, False, True]


def test_incorrect_expected_head_and_length():
    entries = hc.build_chain(DIGESTS)
    assert hc.verify_chain(entries, trusted_head=H(b"x")).overall.reason is Reason.CONTENT_MISMATCH
    assert hc.verify_chain(entries, trusted_head=entries[-1].head, trusted_length=5).overall.reason \
        is Reason.INVALID_REFERENCE
    assert hc.verify_chain(entries, trusted_head="zz").overall.reason is Reason.MALFORMED_REFERENCE


def test_position_gap_and_wrong_head_field():
    entries = hc.build_chain(DIGESTS)
    entries[1] = dataclasses.replace(entries[1], position=7)
    assert hc.verify_chain(entries).links[1].reason is Reason.INVALID_REFERENCE
    entries = hc.build_chain(DIGESTS)
    entries[0] = dataclasses.replace(entries[0], head=H(b"wrong"))
    rep = hc.verify_chain(entries)
    assert rep.links[0].reason is Reason.CONTENT_MISMATCH
    assert rep.links[1].reason is Reason.INVALID_REFERENCE


def test_segment_from_trusted_checkpoint():
    full = hc.build_chain(DIGESTS)
    checkpoint = full[2].head
    seg = hc.build_chain(DIGESTS[3:], initial_head=checkpoint)
    assert seg[-1].head == full[-1].head
    assert hc.verify_chain(seg, initial_head=checkpoint, trusted_head=full[-1].head).overall.is_valid
    assert hc.verify_chain(seg, trusted_head=full[-1].head).overall.outcome is Outcome.INVALID  # wrong start


def test_malformed_inputs():
    with pytest.raises(ValueError):
        hc.link(b"\x00" * 31, DIGESTS[0])
    with pytest.raises(ValueError):
        hc.build_chain(["ab"])
    bad = hc.ChainEntry(1, b"short", hc.GENESIS, hc.GENESIS)
    rep = hc.verify_chain([bad])
    assert rep.overall.outcome is Outcome.INDETERMINATE
    assert hc.verify_link(bad).outcome is Outcome.INDETERMINATE
    assert hc.verify_chain([], initial_head=b"x").overall.reason is Reason.MALFORMED_REFERENCE
    assert hc.verify_digest_sequence(["xx"], trusted_head=None).outcome is Outcome.INDETERMINATE
    assert hc.verify_digest_sequence(DIGESTS, trusted_head=None).outcome is Outcome.MISSING
    assert hc.verify_digest_sequence(DIGESTS, trusted_head="00").reason is Reason.MALFORMED_REFERENCE
    assert hc.verify_digest_sequence(DIGESTS, trusted_head=hc.chain_head(DIGESTS)).is_valid


digest_lists = st.lists(st.binary(min_size=32, max_size=32), min_size=1, max_size=12)


@given(digest_lists, st.data())
def test_property_any_single_mutation_changes_the_head(ds, data):
    head = hc.chain_head(ds)
    op = data.draw(st.sampled_from(["change", "remove", "insert", "swap"]))
    mutated = list(ds)
    i = data.draw(st.integers(0, len(ds) - 1))
    if op == "change":
        new = data.draw(st.binary(min_size=32, max_size=32))
        assume(new != ds[i])
        mutated[i] = new
    elif op == "remove":
        del mutated[i]
    elif op == "insert":
        mutated.insert(i, data.draw(st.binary(min_size=32, max_size=32)))
    else:
        j = data.draw(st.integers(0, len(ds) - 1))
        assume(ds[i] != ds[j])
        mutated[i], mutated[j] = mutated[j], mutated[i]
    r = hc.verify_digest_sequence(mutated, trusted_head=head)
    assert (r.outcome, r.reason) == (Outcome.INVALID, Reason.CONTENT_MISMATCH)


@given(digest_lists)
def test_property_build_equals_oracle(ds):
    assert hc.chain_head(ds) == spec_literal_head(ds)
