"""Independent custody-record check (MEC05; P21 records, P24 verifier extension).

Input: a custody timeline exported by the product (``veritrace.custody-timeline/v1``) and, optionally, the exact
original bytes. This module does not import the product. It re-derives everything it can from the record itself:

- each action's request digest (RFC 8785 JCS of the bound request fields) and the approval's intent digest;
- separation of duties (approver differs from requester and recipient; the named executor recorded);
- SM-07 consistency (only AUTHORIZED actions with an APPROVED decision are recorded; disputes are retained);
- the recorded chain: one establishment, linear predecessors, no two recorded successors, head = chain end;
- the exact evidence version: every action names the same digest, which matches the supplied original;
- order: approval precedes recording; recording times do not decrease along the chain.

Limit (stated in every report): custody records are application assertions without a signature or external
attestation (custody attestation encoding and PD-04 are open), so the best possible disposition is
INCONCLUSIVE with every check VALID. This check never reports VERIFIED.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from pathlib import Path

from veritrace_math import jcs

SCHEMA = "veritrace.custody-timeline/v1"
REPORT_SCHEMA = "veritrace-lab.custody-check-report/v1"
HANDOVER = ("TRANSFER", "EXAMINATION_HANDOVER", "RETURN")
LIMIT = ("Custody records are unsigned application assertions: no signature, trusted time or external attestation "
         "binds them (custody attestation encoding and PD-04 are open). Internal consistency and digest binding can "
         "be checked; authenticity cannot. This check never reports VERIFIED.")


def _t(v):
    return dt.datetime.fromisoformat(v) if v else None


def check(timeline: dict, original: bytes | None = None) -> dict:
    checks: list[dict] = []

    def add(cid, outcome, detail, **obs):
        checks.append({"id": cid, "outcome": outcome, "detail": detail, "observed": obs})

    if timeline.get("schema") != SCHEMA:
        add("schema", "INVALID", f"unsupported timeline schema {timeline.get('schema')!r}")
        return _report(checks)
    add("schema", "VALID", SCHEMA)
    actions = {a["action_id"]: a for a in timeline.get("actions", [])}
    digest = timeline.get("evidence_sha256")
    if original is not None:
        obs = hashlib.sha256(original).hexdigest()
        add("evidence_bytes", "VALID" if obs == digest else "INVALID",
            "supplied original matches the custody record's exact version digest", observed_sha256=obs)
    else:
        add("evidence_bytes", "MISSING", "original bytes not supplied; the version digest is not re-derived")
    bad = [a["action_id"] for a in actions.values() if a["evidence_sha256"] != digest
           or a["evidence_id"] != timeline.get("evidence_id")]
    add("single_exact_version", "INVALID" if bad else "VALID", "every action names the same evidence version",
        mismatched=bad)
    mismatch, sod, approval, executor, order = [], [], [], [], []
    for a in actions.values():
        req = {"evidence_id": a["evidence_id"], "evidence_sha256": a["evidence_sha256"], "kind": a["kind"],
               "predecessor": a["predecessor_id"], "corrects": a["corrects_action_id"],
               "recipient": a["recipient"]["principal_id"] if a["recipient"] else None,
               "storage_location": a["storage_location"], "reason": a["reason"],
               "requested_by": a["requested_by"]["principal_id"]}
        if hashlib.sha256(jcs.canonicalize_value(req)).hexdigest() != a["request_sha256"]:
            mismatch.append(a["action_id"])
        ap = a.get("approval")
        if ap:
            parties = {a["requested_by"]["principal_id"], (a["recipient"] or {}).get("principal_id")}
            if ap["approver"]["principal_id"] in parties:
                sod.append(a["action_id"])
            if ap["intent_sha256"] != a["request_sha256"]:
                approval.append(a["action_id"])
        if a["recorded_at"]:
            if not ap or ap["decision"] != "APPROVED":
                approval.append(a["action_id"])
            elif _t(ap["decided_at"]) > _t(a["recorded_at"]):
                order.append(a["action_id"])
            named = (a["recipient"] or {}).get("principal_id") if (a["kind"] in HANDOVER or
                                                                   (a["kind"] == "CORRECTION" and a["recipient"])) \
                else a["requested_by"]["principal_id"]
            if (a.get("recorded_by") or {}).get("principal_id") != named:
                executor.append(a["action_id"])
        if a["state"] in ("RECORDED",) and not a["recorded_at"]:
            approval.append(a["action_id"])
    add("request_digests", "INVALID" if mismatch else "VALID",
        "each action's request digest re-derived (RFC 8785 JCS, SHA-256)", mismatched=mismatch)
    add("separation_of_duties", "INVALID" if sod else "VALID", "approver differs from requester and recipient",
        violations=sod)
    add("approval_binding", "INVALID" if approval else "VALID",
        "recorded actions carry an APPROVED decision bound to the exact request digest", violations=approval)
    add("named_executor", "INVALID" if executor else "VALID", "the named executor recorded each action",
        violations=executor)
    # recorded chain
    recorded = [a for a in actions.values() if a["recorded_at"]]
    succ: dict = {}
    for a in recorded:
        succ.setdefault(a["predecessor_id"], []).append(a["action_id"])
    forks = {k: v for k, v in succ.items() if len(v) > 1}
    est = [a for a in recorded if a["kind"] == "ESTABLISH"]
    walk = timeline.get("recorded_chain", [])
    chain_ok = (not forks and len(est) <= 1 and (not walk or actions.get(walk[0], {}).get("kind") == "ESTABLISH")
                and all(actions.get(walk[i]) and actions[walk[i]]["predecessor_id"] == (walk[i - 1] if i else None)
                        for i in range(len(walk)))
                and set(walk) == {a["action_id"] for a in recorded}
                and (timeline.get("head", {}).get("action_id") == (walk[-1] if walk else None)))
    add("recorded_chain", "VALID" if chain_ok else "INVALID",
        "one establishment, linear predecessors, no two recorded successors, head is the chain end",
        forks={str(k): v for k, v in forks.items()}, chain_length=len(walk))
    times = [_t(actions[x]["recorded_at"]) for x in walk if x in actions]
    if any(b < a for a, b in zip(times, times[1:])):
        order.append("recorded_chain")
    add("temporal_order", "INVALID" if order else "VALID",
        "approval precedes recording; recording times do not decrease along the chain (server clock, untrusted)",
        violations=order)
    disputed = [a["action_id"] for a in actions.values() if a["state"] == "DISPUTED"]
    add("disputes_retained", "VALID" if all(actions[x].get("dispute_conflict_id") for x in disputed) else "INVALID",
        "every DISPUTED action references its retained conflict record", disputed=disputed)
    add("authenticity", "INDETERMINATE", LIMIT)
    return _report(checks)


def _report(checks: list[dict]) -> dict:
    if any(c["outcome"] == "INVALID" for c in checks):
        disp, code = "FAILED", 1
    else:
        disp, code = "INCONCLUSIVE", 2
    return {"schema": REPORT_SCHEMA, "checks": checks, "disposition": disp, "exit_code": code,
            "verified": False, "scope": LIMIT}


def main_check(timeline_path: Path, evidence_path: Path | None, fmt: str, out: Path | None) -> int:
    try:
        timeline = json.loads(Path(timeline_path).read_bytes())
    except (OSError, ValueError) as e:
        print(f"cannot read custody timeline: {e}")
        return 64
    original = Path(evidence_path).read_bytes() if evidence_path else None
    rep = check(timeline, original)
    text = json.dumps(rep, indent=2) if fmt == "json" else "\n".join(
        [f"{c['outcome']:<14} {c['id']}: {c['detail']}" for c in rep["checks"]] +
        ["", f"DISPOSITION: {rep['disposition']} (exit {rep['exit_code']})", rep["scope"]])
    if out:
        Path(out).write_text(json.dumps(rep, indent=2))
    print(text)
    return rep["exit_code"]
