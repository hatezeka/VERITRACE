"""Shared C03 test helpers (test code only; not part of the engines). All data is SYNTHETIC."""

from __future__ import annotations

import hashlib
from pathlib import Path

from veritrace_c03 import trust
from veritrace_c03.common import Check, Outcome, R, check, ok

C03_ROOT = Path(__file__).resolve().parents[1]
C01_ROOT = C03_ROOT.parent
C02_ROOT = C01_ROOT / "c02"
REPO_ROOT = C01_ROOT.parents[1]

OUTCOME_REASON = {
    "VALID": R.MATCH, "INVALID": R.CONTENT_MISMATCH, "UNTRUSTED": R.UNTRUSTED_ROOT, "MISSING": R.MISSING_EVIDENCE,
    "UNAVAILABLE": R.EXTERNAL_UNAVAILABLE, "INDETERMINATE": R.CONTRACT_UNRESOLVED,
    "NOT_APPLICABLE": R.POLICY_NOT_APPLICABLE,
}


def h(x: object) -> bytes:
    return hashlib.sha256(repr(x).encode()).digest()


def c(name: str, outcome: str, reason: R | None = None) -> Check:
    if outcome == "VALID":
        return ok(name)
    return check(name, Outcome(outcome), reason or OUTCOME_REASON[outcome])


def policy(required=("raw_sha256", "manifest_digest"), dims=(), *, auth=True, min_sample=None, z=None,
           max_age=None, q_age=None) -> trust.TrustPolicy:
    return trust.TrustPolicy("p-test", "1", frozenset(required), "manifest-signing", frozenset(dims),
                             authenticity_applicable=auth, reliability_min_sample=min_sample, reliability_z=z,
                             reliability_max_age=max_age, quality_max_age=q_age)


def full_input(**kw) -> trust.TrustInput:
    """A fully supported evidence item under `policy()` (synthetic)."""
    base = dict(tenant="t1", evidence_ref="ev-1", evidence_version="1", as_of=1000,
                integrity_checks=(c("raw_sha256", "VALID"), c("manifest_digest", "VALID")),
                signature=c("ed25519_signature", "VALID"), signer_trust=c("signer_trust", "VALID"),
                completeness=trust.CompletenessEvidence("scope-1", True, True, 0, 9, True, ()),
                reliability=trust.ReliabilityEvidence("src-1", "cohort-a", tuple(
                    trust.Adjudication("src-1", f"it-{k}", "cohort-a", k % 5 != 0, 900 + k, "analyst")
                    for k in range(40))),
                quality=trust.QualityEvidence(True, 990, "EVIDENCE_SUPPORTED",
                                              (trust.Corroboration("other-src", "SUPPORTS"),), None))
    base.update(kw)
    return trust.TrustInput(**base)


def full_policy(**kw) -> trust.TrustPolicy:
    args = dict(dims=(trust.Dim.I, trust.Dim.A, trust.Dim.C, trust.Dim.R, trust.Dim.Q), min_sample=30, z=1.96,
                q_age=100)
    args.update(kw)
    return policy(**args)
