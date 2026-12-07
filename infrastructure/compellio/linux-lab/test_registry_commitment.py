"""Tests for registry_commitment. Run: python3 -m unittest -v test_registry_commitment

Expected digests are computed here with hashlib over literal bytes, independent
of the module under test. Mutation checks prove that the suite rejects the two
plausible wrong implementations observed historically (RFC 8785-style hashing,
version-minus-one binding).
"""
import hashlib
import json
import unittest
from pathlib import Path

import registry_commitment as rc

EVIDENCE = Path(__file__).resolve().parents[3] / "docs/evidence/P04.03L"


def h(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# ------------------------------------------------------------------ properties
def commitment_properties(commit) -> list[str]:
    """Return the failed property names for a commitment implementation."""
    failed = []
    if commit(b'{"b":2,"a":1}') != h(b'{"b":2,"a":1}'):
        failed.append("lexical-order-preserved")
    if commit(b'\n {"a":1} \n') != h(b'{"a":1}'):
        failed.append("outer-whitespace-trimmed")
    if commit(b'{ "a" : 1 }') != h(b'{ "a" : 1 }'):
        failed.append("inner-whitespace-preserved")
    if commit(b'{"a":"\\u0041"}') != h(b'{"a":"\\u0041"}'):
        failed.append("escapes-preserved")
    return failed


def binding_properties(verify) -> list[str]:
    failed = []
    p1, p2 = b'{"v":1}', b'{"v":2}'
    base = dict(expected_chain_id=31337, observed_chain_id=31337)
    # Registry v3 committed at index 1 after an uncommitted v2 (observed in E3).
    r = verify(payload=p2, registry_version=3, registry_checksum=h(p2), chain_checksums=[h(p1), h(p2)],
               registry_history_digests=[h(p1), h(b'{"v":"lost"}'), h(p2)], **base)
    if r.outcome != rc.WRONG_VERSION or r.chain_indices != [1]:
        failed.append("checksum-lookup-binding")
    r = verify(payload=p2, registry_version=2, registry_checksum=h(p2), chain_checksums=[h(p1), "00" * 32],
               registry_history_digests=[h(p1), h(p2)], **base)
    if r.outcome != rc.ON_CHAIN_MISMATCH:
        failed.append("uncommitted-detected")
    # Uncommitted v2 and committed v3 share content X: the checksum cannot say which was committed.
    x = b'{"v":"X"}'
    r = verify(payload=x, registry_version=2, registry_checksum=h(x), chain_checksums=[h(p1), h(x)],
               registry_history_digests=[h(p1), h(x), h(x)], **base)
    if r.outcome != rc.INDETERMINATE:
        failed.append("repeated-content-withheld")
    r = verify(payload=x, registry_version=2, registry_checksum=h(x), chain_checksums=[h(x), h(x)],
               registry_history_digests=[h(x), h(x)], **base)
    if r.outcome != rc.INDETERMINATE:
        failed.append("repeated-chain-commitment-withheld")
    r = verify(payload=x, registry_version=1, registry_checksum=h(x), chain_checksums=[h(x)], **base)
    if r.outcome != rc.INDETERMINATE:
        failed.append("history-required")
    return failed


class Admission(unittest.TestCase):
    def test_rejects_string_root(self):
        with self.assertRaises(rc.AdmissionError):
            rc.admit(b'"{\\"a\\":1}"')

    def test_rejects_scalars(self):
        for raw in (b"42", b"null", b"true"):
            with self.assertRaises(rc.AdmissionError):
                rc.admit(raw)

    def test_rejects_duplicates_bom_utf8(self):
        for raw in (b'{"a":1,"a":2}', b'\xef\xbb\xbf{"a":1}', b'{"a":"\xff"}', b'{"a":'):
            with self.assertRaises(rc.AdmissionError):
                rc.admit(raw)

    def test_accepts_object_and_array(self):
        self.assertEqual(rc.admit(b' [1,2] '), b"[1,2]")
        self.assertEqual(rc.admit(b'{"a":1}'), b'{"a":1}')


class Commitment(unittest.TestCase):
    def test_properties(self):
        self.assertEqual(commitment_properties(rc.expected_commitment), [])

    def test_equivalent_json_commits_differently(self):
        # Not RFC 8785: semantically equal objects yield different commitments.
        self.assertNotEqual(rc.expected_commitment(b'{"b":2,"a":1}'), rc.expected_commitment(b'{"a":1,"b":2}'))

    def test_mutation_jcs_style_rejected(self):
        def jcs_like(raw):
            return h(json.dumps(json.loads(raw), sort_keys=True, separators=(",", ":")).encode())
        self.assertTrue(commitment_properties(jcs_like), "suite failed to reject a canonicalizing implementation")

    def test_mutation_whole_body_rejected(self):
        self.assertIn("outer-whitespace-trimmed", commitment_properties(h))


class Binding(unittest.TestCase):
    def test_properties(self):
        self.assertEqual(binding_properties(rc.verify_version), [])

    def test_mutation_version_minus_one_rejected(self):
        def naive(*, payload, registry_version, registry_checksum, chain_checksums, **_):  # noqa: ARG001
            idx = registry_version - 1
            ok = idx < len(chain_checksums) and chain_checksums[idx] == h(payload)
            return rc.Verification(rc.VERIFIED_INTEGRITY if ok else rc.ON_CHAIN_MISMATCH, chain_indices=[idx] if ok else [])
        self.assertTrue(binding_properties(naive), "suite failed to reject version-minus-one binding")

    def test_mutation_ignoring_repeats_rejected(self):
        # The efa1ed8 behaviour: bind by checksum lookup without checking uniqueness.
        def no_uniqueness(*, payload, registry_version, registry_checksum, chain_checksums, **_):
            idx = [i for i, c in enumerate(chain_checksums) if c == h(payload)]
            out = (rc.ON_CHAIN_MISMATCH if not idx else
                   rc.VERIFIED_INTEGRITY if registry_version - 1 in idx else rc.WRONG_VERSION)
            return rc.Verification(out, chain_indices=idx)
        failed = binding_properties(no_uniqueness)
        self.assertIn("repeated-content-withheld", failed)

    def test_outage_is_not_tampering(self):
        r = rc.verify_version(payload=b"{}", registry_version=1, registry_checksum=None, chain_checksums=None,
                              expected_chain_id=31337, observed_chain_id=None)
        self.assertEqual(r.outcome, rc.BLOCKCHAIN_UNAVAILABLE)

    def test_wrong_chain_and_registry_mismatch(self):
        p = b'{"a":1}'
        r = rc.verify_version(payload=p, registry_version=1, registry_checksum=h(p), chain_checksums=[h(p)],
                              expected_chain_id=31337, observed_chain_id=1, registry_history_digests=[h(p)])
        self.assertEqual(r.outcome, rc.WRONG_CHAIN)
        r = rc.verify_version(payload=p, registry_version=1, registry_checksum=h(b"x"), chain_checksums=[h(p)],
                              expected_chain_id=31337, observed_chain_id=31337)
        self.assertEqual(r.outcome, rc.REGISTRY_MISMATCH)

    def test_missing_payload(self):
        r = rc.verify_version(payload=None, registry_version=1, registry_checksum=None, chain_checksums=[],
                              expected_chain_id=31337, observed_chain_id=31337)
        self.assertEqual(r.outcome, rc.MISSING_VERIFICATION_EVIDENCE)


class ReplayE3(unittest.TestCase):
    """Replay the recorded chain-failure run through the classifier."""

    def test_observed_versions(self):
        for run in ("SOURCE_BUILD", "LOCKED_IMAGE"):
            with self.subTest(run=run):
                self._replay(EVIDENCE / run / "E3_CHAIN_FAILURE.json")

    def _replay(self, path):
        rows = json.loads(path.read_text())["rows"]["after_success"]
        n = rows["chain_versions"]
        chain = [b["chain_checksum_at_candidate"] for b in rows["binding"]][:n]
        outcomes = {}
        for b in rows["binding"]:
            v = b["registry_version"]
            payload = json.dumps({"fixture": "E3", "v": v}, separators=(",", ":")).encode()
            self.assertEqual(h(payload), b["payload_sha256"], "fixture reconstruction must match recorded bytes")
            history = [b2["payload_sha256"] for b2 in rows["binding"]]
            r = rc.verify_version(payload=payload, registry_version=v, registry_checksum=h(payload),
                                  chain_checksums=chain, expected_chain_id=31337, observed_chain_id=31337,
                                  registry_history_digests=history)
            outcomes[v] = (r.outcome, r.chain_indices)
        self.assertEqual(outcomes, {1: (rc.VERIFIED_INTEGRITY, [0]), 2: (rc.ON_CHAIN_MISMATCH, []),
                                    3: (rc.ON_CHAIN_MISMATCH, []), 4: (rc.WRONG_VERSION, [1])})

if __name__ == "__main__":
    unittest.main()
