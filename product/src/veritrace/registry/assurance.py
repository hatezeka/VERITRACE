"""MEC04 assurance dimensions: what is, and is not, established for one commitment request.

The console and API show these eight dimensions separately so that no single status can
stand in for the others. A Registry acknowledgement, for example, never implies a valid
receipt, and a valid receipt never implies an approved network identity.

Dimension statuses (deliberately coarse; the detailed check list stays in the observation):

  VALID           established by an independent product-side check
  INVALID         contradicted by evidence
  PENDING         not yet established; may still change (for example, awaiting confirmation)
  UNAVAILABLE     the evidence source could not be read
  MISSING         mandatory evidence is absent (fails closed)
  SIMULATED       the check ran only against the labelled TEST DOUBLE
  NOT_EVALUATED   an earlier stage stopped evaluation, or the subject has no such dimension
  LEGACY_SCOPE    recorded under the MEC03 profile, which carried no receipt or event evidence

Only VALID is ever rendered as a positive (green) state, and the final disposition is
VALID only for a VERIFIED intent observed against a declared GENUINE_LAB under MEC04_V1.
"""

from __future__ import annotations

import hashlib
import json

from veritrace_math import signature as engine_f

DIMENSIONS = ("local_evidence_integrity", "signature_validity", "registry_submission", "registry_receipt",
              "event_binding", "network_identity", "confirmation", "final_disposition")

GROUPS = {
    "network_identity": ("chain_id", "genesis_identity", "contract_code_present", "contract_code_identity"),
    "event_binding": ("event_identity", "commitment_event_present", "commitment_event_unique", "event_not_removed",
                      "event_version_index_create", "state_readback_getChecksum_0", "constructor_checksum"),
    "registry_receipt": ("receipt_available", "receipt_success", "receipt_transaction_identity",
                         "receipt_contract_identity", "receipt_block_consistency", "receipt_contains_event",
                         "transaction_available", "transaction_identity", "deployer_is_owner",
                         "creation_code_identity"),
    "confirmation": ("canonical_block_membership", "block_hash_stable", "confirmation_policy"),
}
_PENDING_CHECKS = {"receipt_available", "confirmation_policy", "block_hash_stable", "canonical_block_membership"}


def _dim(name: str, status: str, detail: str) -> dict:
    return {"dimension": name, "status": status, "detail": detail}


def local_dimensions(subject_type: str, subject: dict | None) -> list[dict]:
    """Recompute local integrity and signature from stored rows (never from a cached verdict)."""
    if subject is None:
        return [_dim("local_evidence_integrity", "MISSING", "subject record not visible"),
                _dim("signature_validity", "MISSING", "subject record not visible")]
    if subject_type == "TAR_PROFILE":
        from veritrace_verify import tar_profiles
        try:
            ok = tar_profiles.document_matches(subject.get("profile"), json.loads(subject.get("payload") or b"null"))
        except ValueError:
            ok = False
        return [_dim("local_evidence_integrity", "VALID" if ok else "INVALID",
                     "stored payload is the canonical profile document" if ok
                     else "stored payload is not the canonical profile document"),
                _dim("signature_validity", "NOT_EVALUATED", "a profile document carries no detached signature")]
    if subject_type == "MERKLE_BATCH":
        ok = subject.get("root") is not None and subject.get("state") in ("SEALED", "QUEUED", "ANCHORED", "BLOCKED",
                                                                         "HELD")
        return [_dim("local_evidence_integrity", "VALID" if ok else "PENDING",
                     "batch root frozen at sealing" if ok else f"batch state {subject.get('state')}"),
                _dim("signature_validity", "NOT_EVALUATED", "a Merkle batch root carries no detached signature")]
    m = subject.get("manifest_jcs")
    digest_ok = m is not None and hashlib.sha256(m).digest() == subject.get("manifest_sha256")
    integrity = _dim("local_evidence_integrity", "VALID" if digest_ok else "INVALID",
                     "H_M recomputed from the stored canonical manifest" if digest_ok
                     else "stored manifest bytes do not reproduce H_M")
    pub, sig = subject.get("public_key"), subject.get("signature")
    if pub is None or sig is None:
        sig_dim = _dim("signature_validity", "MISSING", "signature or key reference absent")
    else:
        r = engine_f.verify_manifest_signature(pub, subject["manifest_sha256"], sig)
        sig_dim = _dim("signature_validity", "VALID" if r.is_valid else "INVALID",
                       f"Ed25519 over VERITRACE/MANIFEST/v1 || H_M (key {subject.get('key_id')}, laboratory policy)")
    return [integrity, sig_dim]


def external_dimensions(intent: dict, attempts: list[dict], binding_row: dict | None) -> list[dict]:
    dispatched = [a for a in attempts if a.get("kind") == "DISPATCH"]
    responded = [a for a in dispatched if a.get("http_status") in (200, 201)]
    obs = next((a["observations"] for a in reversed(attempts)
                if isinstance(a.get("observations"), dict) and "binding" in a["observations"]), None)
    simulated = intent.get("upstream_kind") != "GENUINE_LAB" or bool(obs and obs.get("test_double_observed"))
    legacy = intent.get("evidence_profile") != "MEC04_V1" and intent.get("state") == "VERIFIED"
    out: list[dict] = []
    # Registry submission: an acknowledgement only; it never establishes a commitment.
    if responded:
        out.append(_dim("registry_submission", "SIMULATED" if simulated else "VALID",
                        f"Registry acknowledged (HTTP {responded[-1]['http_status']}); an acknowledgement alone is not "
                        "a commitment"))
    elif any(a.get("kind") == "RECONCILE" and a.get("http_status") == 200 for a in attempts):
        out.append(_dim("registry_submission", "SIMULATED" if simulated else "VALID",
                        "located after an ambiguous dispatch by read-only reconciliation"))
    elif dispatched:
        out.append(_dim("registry_submission", "PENDING", "dispatch outcome not acknowledged (ambiguous or failed)"))
    else:
        out.append(_dim("registry_submission", "NOT_EVALUATED", "not yet dispatched"))
    if legacy:
        for d in ("registry_receipt", "event_binding", "network_identity", "confirmation"):
            out.append(_dim(d, "LEGACY_SCOPE", "recorded under MEC03_V0: no receipt, event or genesis evidence"))
        return out
    if obs is None:
        for d in ("registry_receipt", "event_binding", "network_identity", "confirmation"):
            out.append(_dim(d, "NOT_EVALUATED", "no independent observation recorded yet"))
        return out
    reg = obs.get("registry") or {}
    checks = {c["check"]: c for c in (obs.get("binding") or {}).get("checks", [])}
    rpc_down = checks.get("rpc_available", {}).get("result") is False
    for dim, names in GROUPS.items():
        evaluated = [checks[n] for n in names if n in checks]
        failed = [c for c in evaluated if c["result"] is False]
        unpinned = [c for c in evaluated if c["result"] is None]
        if dim == "registry_receipt":
            route = reg.get("outcome")
            if route in ("MISMATCH",):
                out_status, detail = "INVALID", "Registry receipt routes contradict the submitted record"
            elif route == "MISSING_REFERENCE":
                out_status, detail = "MISSING", "Registry receipt reference absent"
            elif route == "UNSUPPORTED":
                out_status, detail = "UNAVAILABLE", "raw route did not return text/plain UTF-8 (representation unsupported)"
            elif failed:
                c = failed[0]
                out_status = "PENDING" if c["check"] in _PENDING_CHECKS else "INVALID"
                detail = f"{c['check']} failed"
            elif rpc_down or route == "UNAVAILABLE":
                out_status, detail = "UNAVAILABLE", "receipt source unavailable"
            elif len(evaluated) < len(names):
                out_status, detail = "NOT_EVALUATED", "an earlier stage stopped evaluation"
            else:
                out_status, detail = "VALID", ("receipt status 1; transaction, owner and pinned creation code consistent; "
                                              "Registry receipt routes match")
        else:
            if failed:
                c = failed[0]
                out_status = "PENDING" if c["check"] in _PENDING_CHECKS else "INVALID"
                detail = f"{c['check']} failed"
            elif unpinned:
                out_status, detail = "MISSING", f"{unpinned[0]['check']}: no trusted pin provisioned"
            elif rpc_down:
                out_status, detail = "UNAVAILABLE", "chain RPC unavailable"
            elif len(evaluated) < len(names):
                out_status, detail = "NOT_EVALUATED", "an earlier stage stopped evaluation"
            else:
                out_status = "VALID"
                detail = {"network_identity": "chain ID, genesis and runtime code match trusted pins",
                          "event_binding": "exactly one Updated(0, checksum) event in the creation transaction",
                          "confirmation": f"{(binding_row or {}).get('confirmations') or '≥1'} confirmation(s) under "
                                          + _policy_text((binding_row or {}).get("chain_id"))}[dim]
        if out_status == "VALID" and simulated:
            out_status, detail = "SIMULATED", detail + " [TEST DOUBLE: not genuine evidence]"
        out.append(_dim(dim, out_status, detail))
    return out


def final_dimension(intent: dict) -> dict:
    st, kind, prof = intent.get("state"), intent.get("upstream_kind"), intent.get("evidence_profile")
    if st == "VERIFIED" and kind == "GENUINE_LAB" and prof == "MEC04_V1":
        return _dim("final_disposition", "VALID", "VERIFIED against the declared genuine laboratory (MEC04_V1)")
    if st == "VERIFIED" and kind != "GENUINE_LAB":
        return _dim("final_disposition", "SIMULATED", "VERIFIED only against the labelled TEST DOUBLE")
    if st == "VERIFIED":
        return _dim("final_disposition", "LEGACY_SCOPE", "VERIFIED under MEC03_V0; not confirmed under MEC04")
    if st in ("INVALID", "REJECTED"):
        return _dim("final_disposition", "INVALID", intent.get("reason") or st)
    if st in ("MANUAL_REVIEW", "AMBIGUOUS", "RECONCILIATION_REQUIRED"):
        return _dim("final_disposition", "PENDING", f"{st}: {intent.get('reason') or 'unresolved'}")
    return _dim("final_disposition", "PENDING", f"{st}" + (f": {intent['reason']}" if intent.get("reason") else ""))


def assess(intent: dict, attempts: list[dict], bindings: list[dict], subject: dict | None) -> list[dict]:
    dims = local_dimensions(intent["subject_type"], subject) + \
        external_dimensions(intent, attempts, bindings[-1] if bindings else None) + [final_dimension(intent)]
    by = {d["dimension"]: d for d in dims}
    if set(by) != set(DIMENSIONS):  # defensive: never return a partial assessment
        raise ValueError("incomplete assurance assessment")
    return [by[n] for n in DIMENSIONS]


def _policy_text(chain_id) -> str:
    from veritrace_verify import networks
    if chain_id in networks.APPROVED_TESTNETS:
        return f"PUBLIC_TESTNET_DEPTH on {networks.network_name(chain_id)} ({networks.policy_scope('PUBLIC_TESTNET_DEPTH')})"
    return "LAB_ANVIL_INCLUSION (laboratory rule; not production finality)"
