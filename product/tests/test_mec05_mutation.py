"""MEC05 mutation tests for the critical graph and custody invariants.

Each mutant is a single textual change to the product source (or to the vendored Engine G rule table). The
mutated module is loaded separately, wired into fresh services, and the invariant check for that defect is run.
A mutant is "killed" when the invariant check fails against it. Each test asserts:

1. the invariant holds for the unmodified product, and
2. the invariant check detects the mutant.

The run fails if any mutant survives. The mutation score is recorded in the MEC05 regression results.
"""

from __future__ import annotations

import importlib
import sys
import types
import uuid

import pytest

from mec05_helpers import REASON, approved, established, evidence, examination
from test_workflow_services import login
from veritrace.errors import Conflict, Forbidden, VeritraceError
from veritrace.provenance import ProvenanceRejected, budget_from


def mutant_module(name: str, old: str, new: str) -> types.ModuleType:
    mod = importlib.import_module(name)
    src = open(mod.__file__, encoding="utf-8").read()
    assert src.count(old) == 1, f"mutation anchor not unique in {name}: {old!r}"
    clone = types.ModuleType(name + "_mutant", mod.__doc__)
    clone.__dict__.update({"__file__": mod.__file__, "__package__": mod.__package__, "__name__": name})
    exec(compile(src.replace(old, new), mod.__file__ + " [mutant]", "exec"), clone.__dict__)
    return clone


def with_custody(services, module):
    services.custody = module.CustodyService(services.db, services.store, services.provenance)
    return services


def with_provenance(services, module):
    services.provenance = module.ProvenanceService(services.db, services.store)
    services.custody.prov = services.provenance
    services.forensics.prov = services.provenance
    return services


# ------------------------------------------------------------------ invariant checks
def inv_self_approval_refused(s) -> bool:
    eid = evidence(s)
    c1 = login(s, "t-alpha", "custodian")
    a = s.custody.propose(c1, eid, kind="ESTABLISH", expected_predecessor_id=None, reason=REASON,
                          idempotency_key=uuid.uuid4().hex, correlation_id="m")
    try:
        s.custody.decide(c1, a["action_id"], decision="APPROVED", reason="self approval attempt", valid_until=None,
                         correlation_id="m")
    except Forbidden:
        return True
    return False


def inv_stale_predecessor_disputed(s) -> bool:
    eid = evidence(s)
    a = established(s, eid)
    c1 = login(s, "t-alpha", "custodian")
    b1 = approved(s, c1, eid, "TRANSFER", a, recipient_username="forensic")
    b2 = approved(s, c1, eid, "TRANSFER", a, recipient_username="forensic-2")
    s.custody.record(login(s, "t-alpha", "forensic"), b1, correlation_id="m")
    try:
        s.custody.record(login(s, "t-alpha", "forensic-2"), b2, correlation_id="m")
    except Conflict:
        return s.custody.action(c1, b2)["state"] == "DISPUTED"
    except Exception:  # noqa: BLE001 - any other failure (e.g. a raw database error) breaks the contract
        return False
    return False


def inv_integrity_gate(s) -> bool:
    import os
    from mec05_helpers import stored_path
    eid = evidence(s, data=b"mutation-integrity-" + uuid.uuid4().bytes)
    a = established(s, eid)
    c1 = login(s, "t-alpha", "custodian")
    b = approved(s, c1, eid, "TRANSFER", a, recipient_username="forensic")
    path = stored_path(s, c1.tenant_id, eid)
    data = path.read_bytes()
    os.chmod(path, 0o600)
    path.write_bytes(data + b"!")
    try:
        s.custody.record(login(s, "t-alpha", "forensic"), b, correlation_id="m")
        return False
    except Conflict:
        return s.custody.action(c1, b)["state"] == "DISPUTED"
    finally:
        path.write_bytes(data)
        os.chmod(path, 0o400)


def inv_only_holder_proposes(s) -> bool:
    eid = evidence(s)
    a = established(s, eid)
    try:
        s.custody.propose(login(s, "t-alpha", "forensic"), eid, kind="TRANSFER", expected_predecessor_id=a,
                          reason=REASON, recipient_username="custodian-2", idempotency_key=uuid.uuid4().hex,
                          correlation_id="m")
    except Forbidden:
        return True
    return False


def inv_idempotency_conflict(s) -> bool:
    eid = evidence(s)
    c1 = login(s, "t-alpha", "custodian")
    key = uuid.uuid4().hex
    s.custody.propose(c1, eid, kind="ESTABLISH", expected_predecessor_id=None, reason=REASON, idempotency_key=key,
                      correlation_id="m")
    try:
        r = s.custody.propose(c1, eid, kind="ESTABLISH", expected_predecessor_id=None, reason=REASON + " changed",
                              idempotency_key=key, correlation_id="m")
        return False if r else False
    except Conflict:
        return True


def _derived_nodes(s, p, n):
    with s.db.tenant_tx(p.tenant_id) as t:
        return [s.provenance.ensure_node(t, p.tenant_id, p.principal_id, "DERIVED", f"m-{uuid.uuid4()}", 1,
                                         digest=uuid.uuid4().bytes * 2) for _ in range(n)]


def _edge(s, p, etype, a, b, **kw):
    with s.db.tenant_tx(p.tenant_id) as t:
        return s.provenance.append_edge(t, p.tenant_id, p.principal_id, etype, a, b, correlation_id="m", **kw)


def inv_no_derivation_cycle(s) -> bool:
    # t-bravo: a surviving mutant persists a real cycle; the other tenant's graph checks must not inherit it
    p = login(s, "t-bravo", "forensic")
    a, b, c = _derived_nodes(s, p, 3)
    _edge(s, p, "derived_from", a, b)
    _edge(s, p, "derived_from", b, c)
    try:
        _edge(s, p, "derived_from", c, a)
        return False
    except ProvenanceRejected as e:
        return e.detail["reason"] == "FORBIDDEN_CYCLE"


def inv_parallel_custody_disputed(s) -> bool:
    p = login(s, "t-alpha", "custodian")
    with s.db.tenant_tx(p.tenant_id) as t:
        ev = s.provenance.ensure_node(t, p.tenant_id, p.principal_id, "EVIDENCE", f"m-{uuid.uuid4()}", 1,
                                      digest=uuid.uuid4().bytes * 2)
        cs = [s.provenance.ensure_node(t, p.tenant_id, p.principal_id, "CUSTODY_ACTION", f"m-{uuid.uuid4()}", 1,
                                       subject_node_id=ev) for _ in range(3)]
    _edge(s, p, "custody_successor", cs[1], cs[0])
    return _edge(s, p, "custody_successor", cs[2], cs[0])["disposition"] == "APPENDED_DISPUTED"


def inv_disputed_edge_shown_conflicted(s) -> bool:
    f = login(s, "t-alpha", "forensic")
    eid = evidence(s)
    f, xid = examination(s, evidence_ids=[eid])
    d = s.forensics.register_derived(f, xid, parents=[{"type": "EVIDENCE", "id": eid}], transformation="x",
                                     tool_name="t", tool_version="1", purpose="p", media_type="text/plain",
                                     data=b"m-" + uuid.uuid4().bytes, correlation_id="m")
    with s.db.tenant_tx(f.tenant_id) as t:
        ev = s.provenance.find_node(t, "EVIDENCE", eid)
    e = _edge(s, f, "correlates_with", d["provenance_node_id"], ev, evidence_node_id=ev)
    with s.db.tenant_tx(f.tenant_id) as t:
        s.provenance.dispute_edge(t, f.tenant_id, login(s, "t-alpha", "custodian").principal_id, e["edge_id"],
                                  "mutation test dispute", "m")
    pj = s.provenance.projection(f.tenant_id, d["provenance_node_id"], edge_types=["correlates_with"],
                                 direction="forward", budget=budget_from({}))
    return pj["edges"][0]["support_status"] == "CONFLICTED"


def inv_tamper_detected_by_examination(s) -> bool:
    import os
    from mec05_helpers import stored_path
    eid = evidence(s, data=b"mutation-exam-" + uuid.uuid4().bytes)
    f, xid = examination(s, evidence_ids=[eid])
    path = stored_path(s, f.tenant_id, eid)
    data = path.read_bytes()
    os.chmod(path, 0o600)
    try:
        path.write_bytes(data[:-1] + bytes((data[-1] ^ 1,)))  # always changes one bit at the same length
        run = s.forensics.run(f, xid, correlation_id="m")
        return [o for o in run["observations"] if o["kind"] == "SHA256_VERIFICATION"][0]["outcome"] == "INVALID"
    finally:
        path.write_bytes(data)
        os.chmod(path, 0o400)


MUTANTS = [
    ("C1 self-approval check removed", "veritrace.custody",
     'if p.principal_id in (str(a["requested_by"]), str(a["recipient_id"])):', "if False:", inv_self_approval_refused),
    ("C2 predecessor guard removed", "veritrace.custody",
     "if pred != head:\n                    problem", "if False:\n                    problem",
     inv_stale_predecessor_disputed),
    ("C3 integrity gate removed", "veritrace.custody", 'if integrity != "VALID":', "if False:", inv_integrity_gate),
    ("C4 holder check removed", "veritrace.custody", 'if str(chain["holder_id"]) != p.principal_id:', "if False:",
     inv_only_holder_proposes),
    ("C5 idempotency digest comparison removed", "veritrace.custody",
     'if bytes(prior["request_sha256"]) != req_sha:', "if False:", inv_idempotency_conflict),
    ("G1 acyclic region not hydrated", "veritrace.provenance", "        if rule.acyclic:\n            region",
     "        if False:\n            region", inv_no_derivation_cycle),
    ("G2 rival custody claims not hydrated", "veritrace.provenance",
     "        if etype is G.EdgeType.CUSTODY_SUCCESSOR:\n            rivals",
     "        if False:\n            rivals", inv_parallel_custody_disputed),
    ("G3 persisted conflicts ignored in support status", "veritrace.provenance",
     'and f"edge:{eid}" in open_conflict_refs:', "and False:", inv_disputed_edge_shown_conflicted),
]


@pytest.mark.parametrize("label,module,old,new,invariant", MUTANTS, ids=[m[0].split()[0] for m in MUTANTS])
def test_mutant_is_killed(lab_env, services, label, module, old, new, invariant):
    assert invariant(services), f"invariant fails on the unmodified product: {label}"
    m = mutant_module(module, old, new)
    s = with_custody(services, m) if module == "veritrace.custody" else with_provenance(services, m)
    try:
        survived = invariant(s)
    except (VeritraceError, ProvenanceRejected, AssertionError, RuntimeError, KeyError):
        survived = False
    assert survived is False, f"mutant survived: {label}"


def test_engine_g_rule_mutant_is_killed(lab_env, services, monkeypatch):
    """G4: Engine G's derived_from rule made cyclic-permitted (rule table mutation)."""
    from veritrace_c02 import graph as G
    assert inv_no_derivation_cycle(services)
    rule = G.EDGE_RULES[G.EdgeType.DERIVED_FROM]
    monkeypatch.setitem(G.EDGE_RULES, G.EdgeType.DERIVED_FROM, G.EdgeRule(rule.sources, rule.targets, False, rule.note))
    assert inv_no_derivation_cycle(services) is False


def test_examination_digest_mutant_is_killed(lab_env, services, monkeypatch):
    """F1: the recipe's SHA-256 comparison inverted.

    Runs on the plaintext vault profile: with SC-06 encryption a tampered object already fails authentication
    before the digest comparison is reached, so the comparison itself is only observable on plaintext objects."""
    from vt_mec06 import vault_crypt
    monkeypatch.setattr(vault_crypt, "_CIPHER", None)
    assert inv_tamper_detected_by_examination(services)
    m = mutant_module("veritrace.forensics.examine", 'match = digest == evidence["sha256"]',
                      'match = digest != evidence["sha256"]', )
    import veritrace.forensics.service as svc_mod
    original = svc_mod.X
    svc_mod.X = m
    try:
        assert inv_tamper_detected_by_examination(services) is False
    finally:
        svc_mod.X = original
