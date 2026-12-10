"""Durable CTI activation, revocation and indicator matching (P27; CAP-16-01 review, CAP-16-03).

Corrections (docs/problems/CLOUD_PROBLEM_REGISTER.json):

* PRB-CL-08 — ``CtiTransaction.update`` refused every ``cti_object`` update, so no received version could be
  activated or revoked. Here the SM-10 transition is one revision-checked UPDATE plus its lifecycle history.
* PRB-CL-09 — the published matching index lives in process memory and is empty in every product process. The
  candidate lookup here is the tenant-partitioned ``vt.cti_observable`` index joined to versions whose state is
  ACTIVE, STALE or REVOKED (the same states the in-memory index admits), and intelligence matches are stored in
  ``vt.soc_intel_match``. New events are correlated by the SOC evaluation worker.
* PRB-CL-10 — retrospective correlation of an activated version over a bounded event window.

* PRB-CL-16 — match reads were filtered by CAP-16-03 role only, so matches derived from non-CLEAR collections
  were disclosed to every analyst of the tenant. Reads now apply the collection audience rule of
  ``cti_access`` (creator, or an independently approved ACTIVE audience grant; never a grant for TLP:RED).
* PRB-CL-18 — a TLP:RED version has no independently authorized reviewer under the canonical contract, so its
  activation is refused with the explicit controlled outcome TLP_RED_NO_INDEPENDENTLY_AUTHORIZED_REVIEWER.

* PRB-CL-26 — the durable matcher was built without the M13 hook, so a relevant match never reached the alert
  queue. RELEVANT_ACTIVE and PARTIAL_PATTERN_TERM matches now become the built-in CONTEXT detection
  ``builtin.context.cti-match`` (as in veritrace_soc.service.SocCti) and are correlated into an alert. Alerts are
  visible to every SOC role, so only matches from TLP:CLEAR collections are offered; a restricted match is
  withheld from the alert path with an audited ``cti.match.context`` outcome (COLLECTION_NOT_TENANT_VISIBLE).

A match is context for triage, never proof of compromise.
"""

from __future__ import annotations

from veritrace_soc.common import digest, iso
from veritrace_soc.cti import CtiService
from veritrace_soc.matching import MatchService, match_ref
from veritrace_soc.model import EvidenceKind, EvidenceRef, Uncertainty

from .cti_access import RED, RED_ACTIVATION_REASON, collection_scope, visible_sql
from .cti_records import CtiTransaction
from .errors import BadRequest, Forbidden, NotVisible, StateNotReady
from .soc_audit import SocAudit
from .soc_detection import DetectionRepository, DetectionTransaction, detection_services

MATCH_SCAN_BOUND = 10_000
OBJECT_SCAN_BOUND = 10_000


class MatchingTransaction(CtiTransaction):
    def __init__(self, tx, tenant, actor_id, *, collection=None, event_window=None, viewer=None):
        super().__init__(tx, tenant, actor_id, collection)
        self.event_window = event_window
        self.viewer = viewer  # PRB-CL-16: when set, match reads disclose only collections visible to this principal

    # -------------------------------------------------------------- CTI versions
    def scan(self, table, predicate):
        if table == "cti_object":
            if self.collection is None:
                raise ValueError("CTI object scans require an exact collection")
            rows = self.tx.q("SELECT stix_id, version FROM vt.cti_object WHERE collection_id=$1 "
                             "ORDER BY stix_id, version LIMIT $2", self.collection, OBJECT_SCAN_BOUND)
            records = (self.get("cti_object", f"{self.collection}|{r['stix_id']}|{r['version']}") for r in rows)
            return [r for r in records if r is not None and predicate(r)]
        if table == "intel_match":
            if self.viewer is None:
                rows = self.tx.q("SELECT match_id FROM vt.soc_intel_match ORDER BY event_time, match_id LIMIT $1",
                                 MATCH_SCAN_BOUND)
            else:
                rows = self.tx.q("SELECT m.match_id FROM vt.soc_intel_match m JOIN vt.cti_collection c "
                                 "USING (tenant_id, collection_id) WHERE " + visible_sql("$2") +
                                 " ORDER BY m.event_time, m.match_id LIMIT $1", MATCH_SCAN_BOUND, self.viewer)
            return [m for m in (self._match(str(r["match_id"])) for r in rows) if m is not None and predicate(m)]
        if table == "event":
            return DetectionTransaction.scan(self, table, predicate)
        return super().scan(table, predicate)

    def get(self, table, key):
        if table == "intel_match":
            if self.viewer is not None and self.tx.one(
                    "SELECT 1 FROM vt.soc_intel_match m JOIN vt.cti_collection c USING (tenant_id, collection_id) "
                    "WHERE m.match_id=$1 AND " + visible_sql("$2"), key, self.viewer) is None:
                return None  # same answer as an absent match: no existence disclosure
            return self._match(key)
        record = super().get(table, key)
        if table == "cti_object" and record is not None:
            record["activated_by"] = str(record["activated_by"]) if record.get("activated_by") else None
            record["received_by"] = str(record["received_by"])
            record["tenant_id"] = str(record["tenant_id"])
        return record

    def update(self, table, key, record, *, expected_revision):
        if table != "cti_object":
            return super().update(table, key, record, expected_revision=expected_revision)
        old = self.require(table, key)
        collection, stix_id, version = key.split("|")
        changed = self.tx.run(
            "UPDATE vt.cti_object SET state=$4, activated_by=$5, policy_ref=$6, revision=revision+1 "
            "WHERE collection_id=$1 AND stix_id=$2 AND version=$3 AND revision=$7",
            collection, stix_id, version, record["state"], record.get("activated_by"), record.get("policy_ref"),
            expected_revision,
        )
        if changed != 1:
            from veritrace_soc.store import StaleRevision
            raise StaleRevision(detail={"reason": "STALE_REVISION"})
        for index, entry in enumerate(record["history"][len(old["history"]):], len(old["history"]) + 1):
            self._history("CTI_OBJECT", key, index, entry)
        return self.require(table, key)

    def enqueue(self, kind, subject, payload_digest=None):
        # No worker performs open-ended CTI_CORRELATE jobs; retrospective correlation is an explicit, bounded
        # window operation (POST .../correlations). Recorded so the omission is visible, not silent.
        SocAudit(self.tx).append(tenant_id=self.tenant, principal_id=self.received_by, action="cti.correlate.deferred",
                                 resource_type="cti_object", resource_id=subject, outcome="SUCCESS",
                                 correlation_id="-", detail={"reason": "EXPLICIT_WINDOW_REQUIRED", "kind": kind})

    # -------------------------------------------------------------- intelligence matches
    def insert(self, table, key, record):
        if table != "intel_match":
            return super().insert(table, key, record)
        cti, event = record["cti"], record["event"]
        self.tx.run(
            "INSERT INTO vt.soc_intel_match (tenant_id,match_id,event_id,event_revision,event_field,collection_id,"
            "stix_id,version,obs_type,value_digest,classification,event_time,uncertainty,evaluated_at) "
            "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) ON CONFLICT DO NOTHING",
            self.tenant, key, event["ref_id"], int(event["version"]), record["event_field"], record["collection_id"],
            cti["ref_id"], cti["version"], record["observable"]["type"], record["observable"]["value_digest"],
            record["classification"], record["event_time"], record["uncertainty"], record["evaluated_at"],
        )

    def _match(self, match_id):
        row = self.tx.one(
            "SELECT m.*, e.digest AS event_digest, e.effective_basis, c.digest AS cti_digest, c.assertion_kind, "
            "c.disposition_claim, c.producer_confidence, c.source_id, c.valid_from, c.valid_until "
            "FROM vt.soc_intel_match m JOIN vt.soc_event e USING (tenant_id, event_id, event_revision) "
            "JOIN vt.cti_object c USING (tenant_id, collection_id, stix_id, version) WHERE m.match_id=$1", match_id)
        if row is None:
            return None
        observable = None
        for o in self.tx.q("SELECT value, sco_id FROM vt.cti_observable WHERE collection_id=$1 AND stix_id=$2 "
                           "AND version=$3 AND obs_type=$4", row["collection_id"], row["stix_id"], row["version"],
                           row["obs_type"]):
            if digest({"t": row["obs_type"], "v": o["value"]}) == row["value_digest"]:
                observable = {"type": row["obs_type"], "value": o["value"], "sco_id": o["sco_id"],
                              "value_digest": row["value_digest"]}
        if observable is None:
            return None
        return {
            "match_id": str(row["match_id"]), "tenant_id": self.tenant, "classification": row["classification"],
            "event": EvidenceRef(EvidenceKind.EVENT, str(row["event_id"]), str(row["event_revision"]),
                                 row["event_digest"]).to_dict(),
            "event_field": row["event_field"], "event_time": iso(row["event_time"]),
            "event_time_basis": row["effective_basis"],
            "cti": EvidenceRef(EvidenceKind.CTI_OBJECT, row["stix_id"], row["version"], row["cti_digest"]).to_dict(),
            "collection_id": row["collection_id"], "observable": observable,
            "assertion_kind": row["assertion_kind"], "disposition_claim": row["disposition_claim"],
            "producer_confidence": row["producer_confidence"], "source_id": row["source_id"],
            "validity": {"valid_from": iso(row["valid_from"]), "valid_until": iso(row["valid_until"])},
            "uncertainty": row["uncertainty"],
            "explanation": (f"Exact {row['obs_type']} equality between event field {row['event_field']} and "
                            f"{row['stix_id']} version {row['version']} ({row['classification']}). An indicator "
                            "match is context for triage, not proof of compromise."),
            "not_proof_of_compromise": True, "evaluated_at": iso(row["evaluated_at"]),
        }


class DurableCti(CtiService):
    """CtiService whose candidate lookup is the durable observable index, not process memory."""

    def __init__(self, repo, audit, tx):
        super().__init__(repo, audit)
        self._tx = tx

    def candidates(self, tenant_id, obs_type, value):
        rows = self._tx.q(
            "SELECT o.collection_id || '|' || o.stix_id || '|' || o.version AS key FROM vt.cti_observable o "
            "JOIN vt.cti_object c USING (tenant_id, collection_id, stix_id, version) "
            "WHERE o.obs_type=$1 AND o.value=$2 AND c.state IN ('ACTIVE','STALE','REVOKED')", obs_type, value)
        return {r["key"] for r in rows}

    def _reindex(self, tenant_id, rec):  # the durable index needs no in-memory maintenance
        return None


CONTEXT_RULE = "builtin.context.cti-match"


def _context_signal(t, correlation_id):
    """PRB-CL-26: offer a relevant match to M13 (built-in CONTEXT detection -> alert), TLP:CLEAR only."""
    def offer(actor, m, _event, _ctx):
        scope = t.one("SELECT classification FROM vt.cti_collection WHERE collection_id=$1", m["collection_id"])
        if scope is None or scope["classification"] != "TLP:CLEAR":
            SocAudit(t).append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action="cti.match.context",
                               resource_type="intel_match", resource_id=m["match_id"], outcome="DENIED",
                               correlation_id=correlation_id, detail={"reason": "COLLECTION_NOT_TENANT_VISIBLE"})
            return None
        _rules, detector, _alerts = detection_services(t, actor.tenant_id, correlation_id, writing=True)
        partial = m["classification"] == "PARTIAL_PATTERN_TERM"
        return detector.record_signal(
            actor, rule_id=CONTEXT_RULE, family="CONTEXT", severity="LOW" if partial else "MEDIUM",
            severity_basis="builtin: CTI match is triage context; not derived from producer confidence",
            inputs=[m["event"], m["cti"], match_ref(m)],
            dedup_values={"stix_id": m["cti"]["ref_id"], "observable": m["observable"]["value_digest"]},
            event_time=m["event_time"], uncertainty=Uncertainty.from_reasons(m["uncertainty"]["reasons"]),
            explanation=m["explanation"], correlation_id=f"match:{m['match_id']}")
    return offer


def _services(t, actor, *, collection=None, event_window=None, viewer=None, correlation_id=None):
    transaction = MatchingTransaction(t, actor.tenant_id, actor.principal_id, collection=collection,
                                      event_window=event_window, viewer=viewer)
    repo, audit = DetectionRepository(transaction), SocAudit(t)
    cti = DurableCti(repo, audit, t)
    hook = _context_signal(t, correlation_id) if correlation_id is not None else None
    return cti, MatchService(repo, audit, cti, on_relevant=hook)


def _visible_collection(t, actor, collection):
    return collection_scope(t, actor, collection)


def _key(key):
    if len(key) > 450 or key.count("|") != 2:
        raise NotVisible()
    return key


def cti_transition(db, actor, key, action, body, cid):
    """PRB-CL-08: activate or revoke one exact CTI version (two-person rule enforced by the engine)."""
    allowed = {"activate": {"expected_revision", "policy_ref", "reason"}, "revoke": {"expected_revision", "reason"}}
    if action not in allowed:
        raise NotVisible()
    if set(body) - allowed[action] or not isinstance(body.get("expected_revision"), int) \
            or isinstance(body.get("expected_revision"), bool):
        raise BadRequest("Supply expected_revision and the fields of this action only.")
    key = _key(key)
    try:
        with db.tenant_tx(actor.tenant_id) as t:
            t.run("SELECT pg_advisory_xact_lock(hashtextextended('cti:' || $1::text, 0))", actor.tenant_id)
            collection = key.split("|", 1)[0]
            scope = _visible_collection(t, actor, collection)
            if action == "activate" and scope["classification"] == RED:
                # PRB-CL-18: no grant can carry the source's authorization for a RED recipient and use, so no
                # independent reviewer exists; the version stays inactive with an explicit controlled outcome.
                raise StateNotReady(detail={"reason": RED_ACTIVATION_REASON})
            cti, _ = _services(t, actor, collection=collection)
            args = {k: v for k, v in body.items() if k != "expected_revision"}
            return getattr(cti, action)(actor, key, expected_revision=body["expected_revision"], correlation_id=cid,
                                        **args)
    except (Forbidden, StateNotReady, NotVisible) as refusal:
        with db.tenant_tx(actor.tenant_id) as t:
            SocAudit(t).append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action=f"cti.{action}",
                               resource_type="cti_object", resource_id=key,
                               outcome="DENIED" if isinstance(refusal, (Forbidden, NotVisible)) else
                               "BLOCKED" if (refusal.detail or {}).get("reason") == RED_ACTIVATION_REASON else "REFUSED",
                               correlation_id=cid,
                               detail={"reason": (refusal.detail or {}).get("reason") or refusal.code})
        raise


def correlate_window(db, actor, key, start, end, cid):
    """PRB-CL-10: retrospective correlation of one CTI version over [start, end)."""
    key = _key(key)
    with db.tenant_tx(actor.tenant_id) as t:
        t.run("SELECT pg_advisory_xact_lock(hashtextextended('soc-detection:' || $1::text, 0))", actor.tenant_id)
        _, matcher = _services(t, actor, event_window=(start, end), correlation_id=cid)
        made = matcher.correlate_indicator(actor, key, start=start, end=end, correlation_id=cid)
        try:  # PRB-CL-16: the executing service principal receives only what its audience may see
            collection_scope(t, actor, key.split("|", 1)[0])
        except NotVisible:
            return {"items": [], "withheld": len(made)}
        return {"items": made, "withheld": 0}


def correlate_event_revision(t, actor, event, cid):
    """PRB-CL-09: forward correlation of one evaluated event revision, inside the worker's transaction."""
    _, matcher = _services(t, actor, correlation_id=cid)
    return matcher.correlate_event(actor, event, correlation_id=cid)


def read_matches(db, actor, *, match_id=None, classification=None, limit=50, cursor=None, cid="-"):
    with db.tenant_tx(actor.tenant_id, isolation="REPEATABLE READ") as t:
        _, matcher = _services(t, actor, viewer=actor.principal_id)
        if match_id is not None:
            out = matcher.get(actor, match_id)
        else:
            out = matcher.list(actor, classification=classification, limit=limit, cursor=cursor)
    # A repeatable-read snapshot may predate another writer's audit append.
    # Use a fresh transaction to record the read against the current chain head.
    with db.tenant_tx(actor.tenant_id) as t:
        SocAudit(t).append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action="cti.match.read",
                           resource_type="intel_match", resource_id=match_id or "*", outcome="SUCCESS",
                           correlation_id=cid)
    return out
