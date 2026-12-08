"""Chain of custody (P21, M11; SM-07; CAP-11-01; IF-13).

Every custody action follows SM-07 exactly:

- PROPOSED -> AUTHORIZED / REJECTED: a separate custodian approver (CAP-11-01 ``approve``) decides; the
  approver is never the requester or the recipient (SC-19, self-approval denied and logged);
- AUTHORIZED -> RECORDED / DISPUTED: the named executor (the recipient for a handover, otherwise the
  requester) records the action against the expected predecessor under the chain's row lock. A moved
  predecessor, an evidence integrity failure, or a recipient's refusal becomes DISPUTED with an attributable
  conflict record; nothing is recorded;
- RECORDED -> DISPUTED: an authorized reviewer appends an immutable challenge; the recorded facts remain;
- DISPUTED -> PROPOSED [successor]: a new CORRECTION proposal references the affected action and conflict.

Integrity and custody are separate assurance dimensions: an action is never recorded when the exact stored
original no longer matches its digest, and a recorded custody action never implies the evidence is authentic.
Receipt attestation for external disclosure (US-M11-002) is blocked by PD-02 and is not implemented.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import uuid

from veritrace_math import jcs

from . import audit, permissions
from .errors import BadRequest, Conflict, Forbidden, NotVisible, StateNotReady, VeritraceError
from .provenance import ProvenanceRejected, ProvenanceService, to_ms

KINDS = ("ESTABLISH", "TRANSFER", "EXAMINATION_HANDOVER", "RETURN", "STORAGE_ASSIGNMENT", "CLOSE", "CORRECTION")
HANDOVER_KINDS = ("TRANSFER", "EXAMINATION_HANDOVER", "RETURN")


class CustodyConflict(Conflict):
    code = "CUSTODY_CONFLICT"


class _Denied(Exception):
    def __init__(self, error: VeritraceError, reason: str, rid: str | None, outcome: str = "DENIED", commit=None):
        super().__init__(reason)
        self.error, self.reason, self.rid, self.outcome, self.commit = error, reason, rid, outcome, commit


def _jsonable(o):
    import json
    return json.loads(json.dumps(o, default=lambda x: x.isoformat() if hasattr(x, "isoformat") else
                                 (x.hex() if isinstance(x, (bytes, bytearray, memoryview)) else str(x))))


class CustodyService:
    def __init__(self, db, store, provenance: ProvenanceService):
        self.db, self.store, self.prov = db, store, provenance

    def _deny(self, p, action: str, d: _Denied, correlation_id: str):
        with self.db.tenant_tx(p.tenant_id) as t:
            if d.commit is not None:
                d.commit(t)  # durable side effect of a refused transition (e.g. a DISPUTED action + conflict)
            audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action=action,
                         resource_type="custody_action", resource_id=d.rid, outcome=d.outcome,
                         correlation_id=correlation_id, detail={"reason": d.reason})
        raise d.error

    @staticmethod
    def _uuid(v) -> str:
        try:
            return str(uuid.UUID(str(v)))
        except (ValueError, TypeError) as e:
            raise NotVisible() from e

    @staticmethod
    def _eligible(t, principal_id: str) -> bool:
        m = t.one("SELECT roles, state FROM vt.membership WHERE principal_id = $1", principal_id)
        return m is not None and m["state"] == "ACTIVE" and permissions.allowed(list(m["roles"]), "custody.request")

    # ------------------------------------------------------------------ propose
    def propose(self, p, evidence_id: str, *, kind: str, expected_predecessor_id: str | None, reason: str,
                recipient_username: str | None = None, storage_location: str | None = None,
                corrects_action_id: str | None = None, idempotency_key: str, correlation_id: str) -> dict:
        evidence_id = self._uuid(evidence_id)
        if kind not in KINDS:
            raise BadRequest(f"kind must be one of {', '.join(KINDS)}")
        if not isinstance(reason, str) or not 10 <= len(reason.strip()) <= 2000:
            raise BadRequest("a reason of 10 to 2000 characters is required")
        if not isinstance(idempotency_key, str) or not 1 <= len(idempotency_key) <= 128:
            raise BadRequest("an Idempotency-Key header of 1 to 128 characters is required")
        if recipient_username and kind not in HANDOVER_KINDS + ("CORRECTION",):
            raise BadRequest(f"{kind} does not name a recipient")
        if kind in HANDOVER_KINDS and not recipient_username:
            raise BadRequest(f"{kind} requires a recipient")
        if kind == "CORRECTION" and not corrects_action_id:
            raise BadRequest("CORRECTION requires corrects_action_id")
        if kind == "STORAGE_ASSIGNMENT" and not (isinstance(storage_location, str) and
                                                 1 <= len(storage_location.strip()) <= 200):
            raise BadRequest("STORAGE_ASSIGNMENT requires a storage_location of 1 to 200 characters")
        if kind != "STORAGE_ASSIGNMENT" and storage_location is not None:
            raise BadRequest("storage_location applies to STORAGE_ASSIGNMENT only")
        pred = self._uuid(expected_predecessor_id) if expected_predecessor_id else None
        corrects = self._uuid(corrects_action_id) if corrects_action_id else None
        try:
            with self.db.tenant_tx(p.tenant_id) as t:
                ev = t.one("SELECT evidence_id, version, raw_sha256 FROM vt.evidence WHERE evidence_id = $1", evidence_id)
                if ev is None:
                    raise NotVisible()
                recipient = None
                if recipient_username:
                    r = t.one("SELECT principal_id FROM vt.principal WHERE username = $1", recipient_username)
                    if r is None or not self._eligible(t, str(r["principal_id"])):
                        raise _Denied(BadRequest("the recipient is not an eligible custody actor in this tenant"),
                                      "INELIGIBLE_RECIPIENT", None)
                    recipient = str(r["principal_id"])
                    if recipient == p.principal_id and kind in HANDOVER_KINDS:
                        raise _Denied(BadRequest("a handover names a different recipient"), "SELF_HANDOVER", None)
                request = {"evidence_id": evidence_id, "evidence_sha256": bytes(ev["raw_sha256"]).hex(), "kind": kind,
                           "predecessor": pred, "corrects": corrects, "recipient": recipient,
                           "storage_location": storage_location.strip() if storage_location else None,
                           "reason": reason.strip(), "requested_by": p.principal_id}
                req_sha = hashlib.sha256(jcs.canonicalize_value(request)).digest()
                prior = t.one("SELECT action_id, request_sha256 FROM vt.custody_action WHERE idempotency_key = $1",
                              idempotency_key)
                if prior is not None:
                    if bytes(prior["request_sha256"]) != req_sha:
                        raise _Denied(Conflict("the Idempotency-Key was already used for a different custody request"),
                                      "IDEMPOTENCY_KEY_REUSED", str(prior["action_id"]), "CONFLICT")
                    return dict(self._action_view(t, str(prior["action_id"])), replayed=True)
                t.run("INSERT INTO vt.custody_chain (tenant_id, evidence_id) VALUES ($1,$2) ON CONFLICT DO NOTHING",
                      p.tenant_id, evidence_id)
                chain = t.one("SELECT * FROM vt.custody_chain WHERE evidence_id = $1 FOR UPDATE", evidence_id)
                head = str(chain["head_action_id"]) if chain["head_action_id"] else None
                if kind == "ESTABLISH":
                    if head is not None:
                        raise _Denied(CustodyConflict("custody is already established for this item"),
                                      "ALREADY_ESTABLISHED", head, "CONFLICT")
                    if pred is not None:
                        raise BadRequest("ESTABLISH has no predecessor")
                else:
                    if head is None:
                        raise _Denied(StateNotReady("custody has not been established for this item"),
                                      "NOT_ESTABLISHED", None, "CONFLICT")
                    if pred != head:
                        raise _Denied(CustodyConflict("stale predecessor: the custody head has moved"),
                                      "STALE_PREDECESSOR", head, "CONFLICT")
                    if chain["closed"]:
                        raise _Denied(CustodyConflict("custody of this item is closed"), "CHAIN_CLOSED", head, "CONFLICT")
                    # The responsible actor is the current holder (SM-07 "responsible actor, prior record").
                    if str(chain["holder_id"]) != p.principal_id:
                        raise _Denied(Forbidden("only the current custody holder may propose the next action"),
                                      "NOT_CURRENT_HOLDER", head)
                if kind == "CORRECTION":
                    c = t.one("SELECT state, evidence_id FROM vt.custody_action WHERE action_id = $1", corrects)
                    if c is None or str(c["evidence_id"]) != evidence_id:
                        raise NotVisible()
                    if c["state"] != "DISPUTED":
                        raise _Denied(StateNotReady("only a DISPUTED action can be corrected"), "NOT_DISPUTED",
                                      corrects, "CONFLICT")
                aid = str(uuid.uuid4())
                t.run("INSERT INTO vt.custody_action (action_id, tenant_id, evidence_id, evidence_version, evidence_sha256, "
                      "action_kind, predecessor_id, corrects_action_id, requested_by, recipient_id, storage_location, "
                      "reason, idempotency_key, request_sha256, correlation_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,"
                      "$11,$12,$13,$14,$15)", aid, p.tenant_id, evidence_id, ev["version"], bytes(ev["raw_sha256"]),
                      kind, pred, corrects, p.principal_id, recipient, request["storage_location"], reason.strip(),
                      idempotency_key, req_sha, correlation_id)
                audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="custody.propose",
                             resource_type="custody_action", resource_id=aid, outcome="SUCCESS",
                             correlation_id=correlation_id,
                             detail={"evidence_id": evidence_id, "kind": kind, "predecessor": pred,
                                     "recipient": recipient, "request_sha256": req_sha.hex()})
                return dict(self._action_view(t, aid), replayed=False)
        except _Denied as d:
            self._deny(p, "custody.propose", d, correlation_id)

    # ------------------------------------------------------------------ decide
    def decide(self, p, action_id: str, *, decision: str, reason: str, valid_until: dt.datetime | None,
               correlation_id: str) -> dict:
        action_id = self._uuid(action_id)
        if decision not in ("APPROVED", "DENIED"):
            raise BadRequest("decision must be APPROVED or DENIED")
        if not isinstance(reason, str) or not 10 <= len(reason.strip()) <= 2000:
            raise BadRequest("a decision reason of 10 to 2000 characters is required")
        if valid_until is not None and valid_until <= dt.datetime.now(dt.timezone.utc):
            raise BadRequest("valid_until must be in the future")
        try:
            with self.db.tenant_tx(p.tenant_id) as t:
                a = t.one("SELECT * FROM vt.custody_action WHERE action_id = $1 FOR UPDATE", action_id)
                if a is None:
                    raise NotVisible()
                if p.principal_id in (str(a["requested_by"]), str(a["recipient_id"])):
                    raise _Denied(Forbidden("the requester or recipient cannot approve this custody action "
                                            "(separation of duties)"), "SELF_APPROVAL", action_id)
                prior = t.one("SELECT * FROM vt.custody_approval WHERE action_id = $1", action_id)
                if prior is not None:
                    if str(prior["approver_id"]) == p.principal_id and prior["decision"] == decision:
                        return dict(self._action_view(t, action_id), replayed=True)
                    raise _Denied(CustodyConflict("a decision for this action already exists"), "ALREADY_DECIDED",
                                  action_id, "CONFLICT")
                if a["state"] != "PROPOSED":
                    raise _Denied(StateNotReady(f"the action is {a['state']}"), "NOT_PROPOSED", action_id, "CONFLICT")
                new_state = "AUTHORIZED" if decision == "APPROVED" else "REJECTED"
                t.run("INSERT INTO vt.custody_approval (approval_id, tenant_id, action_id, decision, approver_id, reason, "
                      "intent_sha256, valid_until, correlation_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
                      str(uuid.uuid4()), p.tenant_id, action_id, decision, p.principal_id, reason.strip(),
                      bytes(a["request_sha256"]), valid_until, correlation_id)
                t.run("UPDATE vt.custody_action SET state = $2, authorized_at = CASE WHEN $2 = 'AUTHORIZED' THEN now() "
                      "ELSE NULL END WHERE action_id = $1", action_id, new_state)
                audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="custody.decide",
                             resource_type="custody_action", resource_id=action_id, outcome="SUCCESS",
                             correlation_id=correlation_id,
                             detail={"decision": decision, "state": new_state,
                                     "intent_sha256": bytes(a["request_sha256"]).hex(),
                                     "valid_until": valid_until.isoformat() if valid_until else None})
                return dict(self._action_view(t, action_id), replayed=False)
        except _Denied as d:
            self._deny(p, "custody.decide", d, correlation_id)

    # ------------------------------------------------------------------ record / decline
    def record(self, p, action_id: str, *, correlation_id: str) -> dict:
        action_id = self._uuid(action_id)
        try:
            with self.db.tenant_tx(p.tenant_id) as t:
                a = t.one("SELECT * FROM vt.custody_action WHERE action_id = $1", action_id)
                if a is None:
                    raise NotVisible()
                executor = str(a["recipient_id"]) if a["action_kind"] in HANDOVER_KINDS else str(a["requested_by"])
                if a["action_kind"] == "CORRECTION" and a["recipient_id"]:
                    executor = str(a["recipient_id"])
                if p.principal_id != executor:
                    raise _Denied(Forbidden("only the named executor can record this action"), "NOT_EXECUTOR", action_id)
                # Serialize on the item's custody head; then re-read the action under that lock.
                chain = t.one("SELECT * FROM vt.custody_chain WHERE evidence_id = $1 FOR UPDATE", a["evidence_id"])
                a = t.one("SELECT * FROM vt.custody_action WHERE action_id = $1 FOR UPDATE", action_id)
                if a["state"] == "RECORDED":
                    return dict(self._action_view(t, action_id), replayed=True)
                if a["state"] != "AUTHORIZED":
                    raise _Denied(StateNotReady(f"the action is {a['state']}"), "NOT_AUTHORIZED", action_id, "CONFLICT")
                appr = t.one("SELECT * FROM vt.custody_approval WHERE action_id = $1", action_id)
                if appr is None or appr["decision"] != "APPROVED" or bytes(appr["intent_sha256"]) != bytes(a["request_sha256"]):
                    raise _Denied(StateNotReady("no matching approval for this exact intent"), "APPROVAL_MISMATCH",
                                  action_id, "CONFLICT")
                if appr["valid_until"] is not None and appr["valid_until"] <= dt.datetime.now(dt.timezone.utc):
                    raise _Denied(StateNotReady("the approval has expired; a fresh authorization is required"),
                                  "APPROVAL_EXPIRED", action_id, "CONFLICT")
                head = str(chain["head_action_id"]) if chain["head_action_id"] else None
                pred = str(a["predecessor_id"]) if a["predecessor_id"] else None
                problem = None
                if pred != head:
                    problem = ("STALE_PREDECESSOR", "the predecessor moved before this action was recorded")
                elif chain["closed"]:
                    problem = ("CHAIN_CLOSED", "custody of this item was closed")
                else:
                    integrity = self._integrity(t, p.tenant_id, a)
                    if integrity != "VALID":
                        problem = ("EVIDENCE_INTEGRITY_FAILURE",
                                   f"the exact stored original failed verification ({integrity}); custody is not "
                                   f"recorded on an item whose integrity check fails")
                if problem:
                    code, text = problem
                    raise _Denied(CustodyConflict(text), code, action_id, "CONFLICT",
                                  commit=self._dispute_commit(p, a, code, text, correlation_id,
                                                              expected_state="AUTHORIZED"))
                t.run("UPDATE vt.custody_action SET state = 'RECORDED', recorded_by = $2, recorded_at = now() "
                      "WHERE action_id = $1", action_id, p.principal_id)
                kind = a["action_kind"]
                holder = chain["holder_id"]
                if kind == "ESTABLISH":
                    holder = a["recipient_id"] or a["requested_by"]
                elif kind in HANDOVER_KINDS or (kind == "CORRECTION" and a["recipient_id"]):
                    holder = a["recipient_id"]
                location = a["storage_location"] if kind == "STORAGE_ASSIGNMENT" else chain["storage_location"]
                t.run("UPDATE vt.custody_chain SET head_action_id = $2, head_revision = head_revision + 1, holder_id = $3, "
                      "storage_location = $4, closed = $5, updated_at = now() WHERE evidence_id = $1", a["evidence_id"],
                      action_id, holder, location, chain["closed"] or kind == "CLOSE")
                prov = self._provenance(t, p, a, pred, correlation_id)
                audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="custody.record",
                             resource_type="custody_action", resource_id=action_id, outcome="SUCCESS",
                             correlation_id=correlation_id,
                             detail={"evidence_id": str(a["evidence_id"]), "kind": kind, "predecessor": pred,
                                     "previous_holder": str(chain["holder_id"]) if chain["holder_id"] else None,
                                     "new_holder": str(holder) if holder else None,
                                     "head_revision": chain["head_revision"] + 1, "provenance": prov})
                return dict(self._action_view(t, action_id), replayed=False)
        except _Denied as d:
            self._deny(p, "custody.record", d, correlation_id)

    def _integrity(self, t, tenant_id: str, a: dict) -> str:
        ev = t.one("SELECT storage_ref, raw_sha256, size_bytes FROM vt.evidence WHERE evidence_id = $1", a["evidence_id"])
        if ev is None or bytes(ev["raw_sha256"]) != bytes(a["evidence_sha256"]):
            return "INVALID"
        try:
            ok = self.store.verify(ev["storage_ref"], tenant_id, bytes(ev["raw_sha256"]), ev["size_bytes"])
        except Exception:  # noqa: BLE001 - an unreadable original is never treated as intact
            return "UNAVAILABLE"
        return "VALID" if ok else "INVALID"

    def _dispute_commit(self, p, a: dict, code: str, text: str, correlation_id: str, expected_state: str):
        action_id, evidence_id = str(a["action_id"]), str(a["evidence_id"])

        def commit(t):
            cur = t.one("SELECT state FROM vt.custody_action WHERE action_id = $1 FOR UPDATE", action_id)
            if cur is None or cur["state"] != expected_state:
                return
            cid = self.prov.record_conflict(t, p.tenant_id, p.principal_id, f"CUSTODY_{code}",
                                            [f"custody_action:{action_id}", f"evidence:{evidence_id}"], text, None,
                                            correlation_id)
            t.run("UPDATE vt.custody_action SET state = 'DISPUTED', disputed_at = now(), dispute_conflict_id = $2 "
                  "WHERE action_id = $1", action_id, cid)
        return commit

    def decline(self, p, action_id: str, *, reason: str, correlation_id: str) -> dict:
        """The named recipient refuses an authorized handover: AUTHORIZED -> DISPUTED with the stated reason."""
        action_id = self._uuid(action_id)
        if not isinstance(reason, str) or not 10 <= len(reason.strip()) <= 2000:
            raise BadRequest("a reason of 10 to 2000 characters is required")
        try:
            with self.db.tenant_tx(p.tenant_id) as t:
                a = t.one("SELECT * FROM vt.custody_action WHERE action_id = $1 FOR UPDATE", action_id)
                if a is None:
                    raise NotVisible()
                if str(a["recipient_id"]) != p.principal_id:
                    raise _Denied(Forbidden("only the named recipient can decline"), "NOT_RECIPIENT", action_id)
                if a["state"] != "AUTHORIZED":
                    raise _Denied(StateNotReady(f"the action is {a['state']}"), "NOT_AUTHORIZED", action_id, "CONFLICT")
                self._dispute_commit(p, a, "RECIPIENT_DECLINED", reason.strip(), correlation_id, "AUTHORIZED")(t)
                audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="custody.decline",
                             resource_type="custody_action", resource_id=action_id, outcome="SUCCESS",
                             correlation_id=correlation_id, detail={"evidence_id": str(a["evidence_id"])})
                return self._action_view(t, action_id)
        except _Denied as d:
            self._deny(p, "custody.decline", d, correlation_id)

    def challenge(self, p, action_id: str, *, reason: str, supporting_refs: list | None, correlation_id: str) -> dict:
        """RECORDED -> DISPUTED by an authorized reviewer; the recorded facts and head remain unchanged."""
        action_id = self._uuid(action_id)
        if not isinstance(reason, str) or not 10 <= len(reason.strip()) <= 2000:
            raise BadRequest("a reason of 10 to 2000 characters is required")
        refs = [str(x)[:200] for x in (supporting_refs or [])][:32]
        try:
            with self.db.tenant_tx(p.tenant_id) as t:
                a = t.one("SELECT * FROM vt.custody_action WHERE action_id = $1 FOR UPDATE", action_id)
                if a is None:
                    raise NotVisible()
                if p.principal_id in (str(a["requested_by"]), str(a["recorded_by"])):
                    raise _Denied(Forbidden("a party to the action cannot adjudicate a challenge against it"),
                                  "SELF_CHALLENGE", action_id)
                if a["state"] != "RECORDED":
                    raise _Denied(StateNotReady(f"the action is {a['state']}"), "NOT_RECORDED", action_id, "CONFLICT")
                cid = self.prov.record_conflict(t, p.tenant_id, p.principal_id, "CUSTODY_CHALLENGE",
                                                [f"custody_action:{action_id}", f"evidence:{a['evidence_id']}"],
                                                reason.strip(), {"supporting_refs": refs}, correlation_id)
                t.run("UPDATE vt.custody_action SET state = 'DISPUTED', disputed_at = now(), dispute_conflict_id = $2 "
                      "WHERE action_id = $1", action_id, cid)
                audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="custody.challenge",
                             resource_type="custody_action", resource_id=action_id, outcome="SUCCESS",
                             correlation_id=correlation_id, detail={"conflict_id": cid})
                return self._action_view(t, action_id)
        except _Denied as d:
            self._deny(p, "custody.challenge", d, correlation_id)

    # ------------------------------------------------------------------ provenance linkage
    def _provenance(self, t, p, a: dict, pred: str | None, correlation_id: str) -> dict:
        ev_node = self.prov.evidence_node(t, p.tenant_id, p.principal_id, str(a["evidence_id"]), correlation_id)
        ms = to_ms(dt.datetime.now(dt.timezone.utc))
        node = self.prov.ensure_node(t, p.tenant_id, p.principal_id, "CUSTODY_ACTION", str(a["action_id"]), 1,
                                     interval=(ms, ms), subject_node_id=ev_node,
                                     subject_digest=bytes(a["evidence_sha256"]), correlation_id=correlation_id)
        out = {"node_id": node}
        if pred:
            pnode = self.prov.find_node(t, "CUSTODY_ACTION", pred, 1)
            if pnode:
                try:
                    out["edge"] = self.prov.append_edge(t, p.tenant_id, p.principal_id, "custody_successor", node, pnode,
                                                        evidence_node_id=ev_node, basis="EVIDENCE_SUPPORTED",
                                                        correlation_id=correlation_id)
                except ProvenanceRejected as e:  # never expected: the head lock already orders the chain
                    raise RuntimeError(f"custody provenance refused: {e.detail}") from e
        return out

    # ------------------------------------------------------------------ reads
    def _action_view(self, t, action_id: str) -> dict:
        a = t.one("SELECT a.*, rq.username AS requester, rc.username AS recipient, rb.username AS recorder "
                  "FROM vt.custody_action a JOIN vt.principal rq ON rq.principal_id = a.requested_by "
                  "LEFT JOIN vt.principal rc ON rc.principal_id = a.recipient_id "
                  "LEFT JOIN vt.principal rb ON rb.principal_id = a.recorded_by WHERE a.action_id = $1", action_id)
        appr = t.one("SELECT c.decision, c.approver_id, p.username, c.reason, c.valid_until, c.decided_at, c.intent_sha256 "
                     "FROM vt.custody_approval c JOIN vt.principal p ON p.principal_id = c.approver_id "
                     "WHERE c.action_id = $1", action_id)
        return _jsonable({
            "action_id": str(a["action_id"]), "evidence_id": str(a["evidence_id"]), "evidence_version": a["evidence_version"],
            "evidence_sha256": bytes(a["evidence_sha256"]).hex(), "kind": a["action_kind"], "state": a["state"],
            "predecessor_id": a["predecessor_id"], "corrects_action_id": a["corrects_action_id"],
            "requested_by": {"principal_id": str(a["requested_by"]), "username": a["requester"]},
            "recipient": {"principal_id": str(a["recipient_id"]), "username": a["recipient"]} if a["recipient_id"] else None,
            "storage_location": a["storage_location"], "reason": a["reason"],
            "request_sha256": bytes(a["request_sha256"]).hex(), "proposed_at": a["proposed_at"],
            "approval": None if appr is None else {
                "decision": appr["decision"], "approver": {"principal_id": str(appr["approver_id"]),
                                                           "username": appr["username"]},
                "reason": appr["reason"], "valid_until": appr["valid_until"], "decided_at": appr["decided_at"],
                "intent_sha256": bytes(appr["intent_sha256"]).hex()},
            "recorded_by": {"principal_id": str(a["recorded_by"]), "username": a["recorder"]} if a["recorded_by"] else None,
            "recorded_at": a["recorded_at"], "disputed_at": a["disputed_at"],
            "dispute_conflict_id": a["dispute_conflict_id"], "correlation_id": a["correlation_id"]})

    def action(self, p, action_id: str) -> dict:
        action_id = self._uuid(action_id)
        with self.db.tenant_tx(p.tenant_id) as t:
            if t.one("SELECT 1 AS x FROM vt.custody_action WHERE action_id = $1", action_id) is None:
                raise NotVisible()
            return self._action_view(t, action_id)

    def summary(self, p, evidence_id: str) -> dict:
        """Return one evidence item's current custody counters without loading its action history."""
        evidence_id = self._uuid(evidence_id)
        with self.db.tenant_tx(p.tenant_id, isolation="REPEATABLE READ") as t:
            evidence = t.one("SELECT c.head_action_id, c.head_revision, c.closed FROM vt.evidence e "
                             "LEFT JOIN vt.custody_chain c ON c.tenant_id = e.tenant_id AND c.evidence_id = e.evidence_id "
                             "WHERE e.evidence_id = $1", evidence_id)
            if evidence is None:
                raise NotVisible()
            rows = t.q("SELECT state, count(*) AS n FROM vt.custody_action "
                       "WHERE evidence_id = $1 GROUP BY state ORDER BY state", evidence_id)
        head = evidence["head_action_id"]
        state = "CLOSED" if evidence["closed"] else "OPEN" if head else "UNESTABLISHED"
        return {"evidence_id": evidence_id, "chain_state": state, "head_action_id": str(head) if head else None,
                "head_revision": evidence["head_revision"] or 0,
                "action_counts": {row["state"]: row["n"] for row in rows}}

    def timeline(self, p, evidence_id: str) -> dict:
        """Historical custody reconstruction: every action (including refused, rejected and disputed ones), the
        recorded chain walked from the head through predecessors, holders over time and open conflicts."""
        evidence_id = self._uuid(evidence_id)
        with self.db.tenant_tx(p.tenant_id) as t:
            ev = t.one("SELECT evidence_id, raw_sha256 FROM vt.evidence WHERE evidence_id = $1", evidence_id)
            if ev is None:
                raise NotVisible()
            chain = t.one("SELECT * FROM vt.custody_chain WHERE evidence_id = $1", evidence_id)
            ids = [str(r["action_id"]) for r in t.q("SELECT action_id FROM vt.custody_action WHERE evidence_id = $1 "
                                                    "ORDER BY proposed_at, action_id", evidence_id)]
            actions = [self._action_view(t, i) for i in ids]
            by_id = {a["action_id"]: a for a in actions}
            walk, seen = [], set()
            cur = str(chain["head_action_id"]) if chain and chain["head_action_id"] else None
            while cur and cur not in seen and len(walk) < 10_000:
                seen.add(cur)
                walk.append(cur)
                cur = by_id[cur]["predecessor_id"]
            walk.reverse()
            holders = []
            for aid in walk:
                a = by_id[aid]
                holders.append({"action_id": aid, "kind": a["kind"], "state": a["state"],
                                "holder_after": (a["recipient"] or a["requested_by"])["username"]
                                if a["kind"] in ("ESTABLISH",) + HANDOVER_KINDS or (a["kind"] == "CORRECTION" and
                                                                                     a["recipient"]) else None,
                                "recorded_at": a["recorded_at"], "recorded_by": a["recorded_by"]})
            refs = [f"custody_action:{i}" for i in ids] + [f"evidence:{evidence_id}"]
            conflicts = [c for c in self.prov.conflicts_for(t, refs) if c["category"].startswith("CUSTODY_")]
            holder = t.one("SELECT username FROM vt.principal WHERE principal_id = $1", chain["holder_id"]) \
                if chain and chain["holder_id"] else None
        disputed = [a["action_id"] for a in actions if a["state"] == "DISPUTED"]
        return _jsonable({
            "schema": "veritrace.custody-timeline/v1", "evidence_id": evidence_id,
            "evidence_sha256": bytes(ev["raw_sha256"]).hex(),
            "head": {"action_id": str(chain["head_action_id"]) if chain and chain["head_action_id"] else None,
                     "revision": chain["head_revision"] if chain else 0,
                     "holder": holder["username"] if holder else None,
                     "storage_location": chain["storage_location"] if chain else None,
                     "closed": bool(chain["closed"]) if chain else False},
            "status": "NOT_ESTABLISHED" if not walk else ("DISPUTED" if any(by_id[i]["state"] == "DISPUTED"
                                                                             for i in walk) else "CONSISTENT"),
            "recorded_chain": walk, "holders": holders, "actions": actions, "disputed_actions": disputed,
            "conflicts": conflicts,
            "assurance": {"custody": "custody records are attributed observations of authorized actions",
                          "integrity": "evidence integrity is checked separately at each recording",
                          "receipt_attestation": "BLOCKED (PD-02): external disclosure receipt is not attested",
                          "record_signature": "UNSIGNED (PD-04): custody records carry no per-record signature; "
                                              "independent custody-check returns at best INCONCLUSIVE"}})

    def pending(self, p) -> list[dict]:
        """Actions awaiting a decision or recording that this principal may act on, plus their own requests."""
        with self.db.tenant_tx(p.tenant_id) as t:
            rows = t.q("SELECT action_id FROM vt.custody_action WHERE state IN ('PROPOSED','AUTHORIZED') "
                       "ORDER BY proposed_at DESC LIMIT 200")
            return [self._action_view(t, str(r["action_id"])) for r in rows]
