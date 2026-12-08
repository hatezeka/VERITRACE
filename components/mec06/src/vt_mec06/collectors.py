"""Secure collector services (P14 M05) and validated evidence admission (P15 M06) on the product backend.

Database-backed, tenant-scoped (FORCE RLS via ``Database.tenant_tx``), audited through the product's
hash-chained audit (``veritrace.audit.append``). Requires candidate schema C01.

Admission reuses the existing product intake and transactional outbox: an admitted DATA submission is
handed to ``EvidenceService.accept`` with a replay key derived from the authenticated replay identity, so
the product still stages, read-back-verifies, commits evidence + intake + SEAL_EVIDENCE outbox atomically,
deduplicates and quarantines conflicts. MEC06 adds what sits in front of it and beside it: enrolled
collector identity, signed envelopes, source profiles, epochs, sequence observations and their receipts.

Order of one DATA submission (US-M05-002, US-M06-001/002, SM-01):

1. authorization (matrix) and tenant scope; the envelope tenant must equal the session tenant;
2. enrollment lookup; the session principal must be the enrolled collector principal; enrollment ACTIVE;
3. Ed25519 signature over the exact canonical envelope; strict schema; profile/enrollment scope match;
4. payload streamed into product staging under min(envelope size, profile bound, product bound) and its
   digest/size compared with the signed envelope;
5. under a per-stream advisory lock: sequence/epoch/replay classification;
6. ADMIT/DUPLICATE/digest CONFLICT go through ``EvidenceService.accept`` (product dedup/quarantine);
   HOLD and REJECT never reach intake; ACQUISITION_ID_REUSE never reaches intake;
7. the observation row (ADMIT, DUPLICATE, CONFLICT, HOLD or REJECT) commits with the lock still held.

If the process dies between 6 and 7, re-delivery of the same envelope finds the product's saved receipt
(same replay key) and step 7 completes: admission is idempotent end to end.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import hashlib
import uuid
from typing import Iterable

from veritrace import audit
from veritrace.db import pgwire
from veritrace.errors import BadRequest, Conflict, Forbidden, NotVisible, PayloadTooLarge, StateNotReady, VeritraceError
from veritrace.evidence import IntakeRequest
from veritrace_math import jcs

from . import envelope as E
from . import permissions as perm
from . import policy
from . import sequence as S
from .manifest import source_provenance

PROFILE_SCHEMA = "veritrace.stream-profile/v1"
#: Product audit outcomes are a closed set (0001: SUCCESS, DENIED, FAILED, NOT_FOUND, CONFLICT, PENDING).
AUDIT_OUTCOME = {"ADMIT": "SUCCESS", "DUPLICATE": "SUCCESS", "CONFLICT": "CONFLICT", "HOLD": "PENDING",
                 "REJECT": "DENIED"}


class Rejected(VeritraceError):
    status, code, public_message = 422, "SUBMISSION_REJECTED", "The submission was rejected."


class Unauthorized(VeritraceError):
    status, code, public_message = 401, "COLLECTOR_UNAUTHENTICATED", "Collector authentication failed."


def replay_key(tenant_id: str, source_id: str, stream_id: str, epoch_no: int, kind: str,
               sequence: int | None, acquisition_id: str) -> str:
    """Stable product replay key for an authenticated replay identity (``[A-Za-z0-9._:-]{8,128}``)."""
    ident = {"t": tenant_id, "src": source_id, "st": stream_id, "ep": epoch_no, "k": kind}
    ident.update({"seq": sequence} if sequence is not None else {"acq": acquisition_id})
    return "vtc1." + hashlib.sha256(jcs.canonicalize_value(ident)).hexdigest()


def _hex(b) -> str | None:
    return None if b is None else bytes(b).hex()


def _uuid_or_404(v: str) -> str:
    try:
        return str(uuid.UUID(str(v)))
    except ValueError as e:
        raise NotVisible() from e


class CollectorService:
    def __init__(self, db, evidence, store, *, product_max_bytes: int):
        self.db, self.evidence, self.store = db, evidence, store
        self.product_max_bytes = product_max_bytes
        self._intake_scoped = {"stream_id", "epoch"} <= {f.name for f in dataclasses.fields(IntakeRequest)}

    # ================================================================ sources and profiles
    def register_source(self, p, *, source_id: str, display_label: str, correlation_id: str) -> dict:
        perm.require(p.roles, "collector.source.register")
        if not E.SOURCE_RE.match(source_id or "") or not (1 <= len(display_label or "") <= 200):
            raise BadRequest("source_id or display_label is invalid")
        try:
            with self.db.tenant_tx(p.tenant_id) as t:
                t.run("INSERT INTO vt.collector_source (tenant_id, source_id, display_label, acquisition_mode, state,"
                      " created_by) VALUES ($1,$2,$3,'SYNTHETIC_FIXTURE','ACTIVE',$4)", p.tenant_id, source_id,
                      display_label, p.principal_id)
                audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="collector.source.register",
                             resource_type="collector_source", resource_id=source_id, outcome="SUCCESS",
                             correlation_id=correlation_id, detail={"acquisition_mode": "SYNTHETIC_FIXTURE"})
        except pgwire.UniqueViolation as e:
            raise Conflict("source already registered") from e
        return {"source_id": source_id, "state": "ACTIVE", "acquisition_mode": "SYNTHETIC_FIXTURE"}

    def propose_profile(self, p, *, source_id: str, stream_id: str, sequence_semantics: str, heartbeat_mode: str,
                        clock_policy: str, max_payload_bytes: int, initial_sequence: int | None = 0,
                        heartbeat_interval_seconds: int | None = None, transport: str = policy.LAB_TRANSPORT,
                        correlation_id: str) -> dict:
        perm.require(p.roles, "collector.profile.propose")
        policy.require_lab_transport(transport)
        if (sequence_semantics not in policy.SEQUENCE_SEMANTICS or heartbeat_mode not in policy.HEARTBEAT_MODES
                or clock_policy not in policy.CLOCK_POLICIES or not E.STREAM_RE.match(stream_id or "")):
            raise BadRequest("profile fields are invalid")
        if not isinstance(max_payload_bytes, int) or not 0 <= max_payload_bytes <= policy.LAB_BOUNDS["payload_max_bytes"]:
            raise BadRequest("max_payload_bytes is out of range")
        if sequence_semantics == "UNSUPPORTED":
            initial_sequence = None
        elif not isinstance(initial_sequence, int) or not 0 <= initial_sequence <= policy.LAB_BOUNDS["sequence_max"]:
            raise BadRequest("initial_sequence is out of range")
        if (heartbeat_mode == "DECLARED_INTERVAL") != isinstance(heartbeat_interval_seconds, int) or (
                heartbeat_interval_seconds is not None and not 1 <= heartbeat_interval_seconds <= 86400):
            raise BadRequest("heartbeat interval must be declared exactly when heartbeats are")
        with self.db.tenant_tx(p.tenant_id) as t:
            if t.one("SELECT 1 AS x FROM vt.collector_source WHERE source_id = $1 AND state = 'ACTIVE'",
                     source_id) is None:
                raise NotVisible()
            t.run("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", f"profile:{p.tenant_id}:{source_id}:{stream_id}")
            last = t.one("SELECT max(profile_version) AS v FROM vt.collector_stream_profile WHERE source_id = $1 "
                         "AND stream_id = $2", source_id, stream_id)
            version = (last["v"] or 0) + 1
            body = {"schema": PROFILE_SCHEMA, "tenant_id": str(p.tenant_id), "source_id": source_id,
                    "stream_id": stream_id, "profile_version": version, "transport": transport,
                    "sequence_semantics": sequence_semantics, "initial_sequence": initial_sequence,
                    "heartbeat": {"mode": heartbeat_mode, "interval_seconds": heartbeat_interval_seconds},
                    "clock_policy": clock_policy, "max_payload_bytes": max_payload_bytes,
                    "epoch_change": policy.EPOCH_AUTHORIZATION,
                    "policy_status": "PD-03_OPEN_LAB_FIXTURE"}
            raw = jcs.canonicalize_value(body)
            if len(raw) > policy.LAB_BOUNDS["profile_max_bytes"]:
                raise BadRequest("profile too large")
            t.run("INSERT INTO vt.collector_stream_profile (tenant_id, source_id, stream_id, profile_version, profile_jcs,"
                  " profile_sha256, sequence_semantics, heartbeat_mode, transport, max_payload_bytes, state, created_by)"
                  " VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'DRAFT',$11)", p.tenant_id, source_id, stream_id, version,
                  raw, hashlib.sha256(raw).digest(), sequence_semantics, heartbeat_mode, transport,
                  max_payload_bytes, p.principal_id)
            audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="collector.profile.propose",
                         resource_type="collector_stream_profile", resource_id=f"{source_id}/{stream_id}/{version}",
                         outcome="SUCCESS", correlation_id=correlation_id,
                         detail={"profile_sha256": hashlib.sha256(raw).hexdigest()})
        return {"source_id": source_id, "stream_id": stream_id, "profile_version": version, "state": "DRAFT",
                "profile_sha256": hashlib.sha256(raw).hexdigest(), "profile": body}

    def approve_profile(self, p, *, source_id: str, stream_id: str, profile_version: int, correlation_id: str) -> dict:
        perm.require(p.roles, "collector.profile.approve")
        with self.db.tenant_tx(p.tenant_id) as t:
            row = t.one("SELECT * FROM vt.collector_stream_profile WHERE source_id=$1 AND stream_id=$2 "
                        "AND profile_version=$3 FOR UPDATE", source_id, stream_id, profile_version)
            if row is None:
                raise NotVisible()
            if str(row["created_by"]) == str(p.principal_id):
                self._deny_audit(p, "collector.profile.approve", f"{source_id}/{stream_id}/{profile_version}",
                                 "SELF_APPROVAL", correlation_id)
                raise Forbidden("a profile cannot be approved by its author")
            if row["state"] != "DRAFT":
                raise StateNotReady("only a DRAFT profile can be approved")
            t.run("UPDATE vt.collector_stream_profile SET state='SUPERSEDED', superseded_at=now() WHERE source_id=$1 "
                  "AND stream_id=$2 AND state='ACTIVE'", source_id, stream_id)
            t.run("UPDATE vt.collector_stream_profile SET state='ACTIVE', approved_by=$4, approved_at=now() "
                  "WHERE source_id=$1 AND stream_id=$2 AND profile_version=$3", source_id, stream_id, profile_version,
                  p.principal_id)
            audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="collector.profile.approve",
                         resource_type="collector_stream_profile",
                         resource_id=f"{source_id}/{stream_id}/{profile_version}", outcome="SUCCESS",
                         correlation_id=correlation_id, detail={"profile_sha256": _hex(row["profile_sha256"])})
        return {"source_id": source_id, "stream_id": stream_id, "profile_version": profile_version, "state": "ACTIVE"}

    # ================================================================ enrollment
    def request_enrollment(self, p, *, collector_principal_id: str, source_id: str, stream_id: str,
                           public_key: bytes, collector_id: str | None = None, correlation_id: str) -> dict:
        perm.require(p.roles, "collector.enrollment.request")
        fp = E.fingerprint(public_key)
        cpid = _uuid_or_404(collector_principal_id)
        try:
            with self.db.tenant_tx(p.tenant_id) as t:
                pr = t.one("SELECT p.kind, p.state, m.roles, m.state AS mstate FROM vt.principal p JOIN vt.membership m "
                           "ON m.tenant_id = p.tenant_id AND m.principal_id = p.principal_id WHERE p.principal_id = $1",
                           cpid)
                if pr is None:
                    raise NotVisible()
                if pr["kind"] != "SERVICE" or "ACT-COLLECTOR" not in (pr["roles"] or []) or pr["state"] != "ACTIVE" \
                        or pr["mstate"] != "ACTIVE":
                    raise BadRequest("the collector principal must be an active SERVICE principal with ACT-COLLECTOR")
                prof = t.one("SELECT profile_version FROM vt.collector_stream_profile WHERE source_id=$1 AND stream_id=$2 "
                             "AND state='ACTIVE'", source_id, stream_id)
                if prof is None:
                    raise StateNotReady("the stream has no ACTIVE profile")
                if collector_id is None:
                    collector_id, version = str(uuid.uuid4()), 1
                else:
                    collector_id = _uuid_or_404(collector_id)
                    t.run("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", f"collector:{collector_id}")
                    prev = t.one("SELECT max(enrollment_version) AS v, max(principal_id::text) AS pid, "
                                 "max(source_id) AS src, max(stream_id) AS st FROM vt.collector_enrollment "
                                 "WHERE collector_id = $1", collector_id)
                    if prev["v"] is None:
                        raise NotVisible()
                    if (prev["pid"], prev["src"], prev["st"]) != (cpid, source_id, stream_id):
                        raise BadRequest("rotation keeps the principal, source and stream of the collector")
                    version = prev["v"] + 1
                t.run("INSERT INTO vt.collector_enrollment (tenant_id, collector_id, enrollment_version, principal_id, "
                      "source_id, stream_id, profile_version, public_key, key_fingerprint, state, requested_by) "
                      "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'REQUESTED',$10)", p.tenant_id, collector_id, version, cpid,
                      source_id, stream_id, prof["profile_version"], public_key, fp, p.principal_id)
                audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id,
                             action="collector.enrollment.request", resource_type="collector_enrollment",
                             resource_id=f"{collector_id}/{version}", outcome="SUCCESS", correlation_id=correlation_id,
                             detail={"key_fingerprint": fp, "source_id": source_id, "stream_id": stream_id,
                                     "profile_version": prof["profile_version"]})
        except pgwire.UniqueViolation as e:
            # The credential was used before (any tenant) or another version is already pending.
            self._deny_audit(p, "collector.enrollment.request", collector_id or "new", "NOT_ACCEPTABLE", correlation_id)
            raise BadRequest("the enrollment request is not acceptable") from e
        return {"collector_id": collector_id, "enrollment_version": version, "state": "REQUESTED",
                "key_fingerprint": fp, "profile_version": prof["profile_version"]}

    def decide_enrollment(self, p, *, collector_id: str, enrollment_version: int, approve: bool, correlation_id: str,
                          reason: str | None = None) -> dict:
        perm.require(p.roles, "collector.enrollment.approve")
        collector_id = _uuid_or_404(collector_id)
        with self.db.tenant_tx(p.tenant_id) as t:
            t.run("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", f"collector:{collector_id}")
            e = t.one("SELECT * FROM vt.collector_enrollment WHERE collector_id=$1 AND enrollment_version=$2 FOR UPDATE",
                      collector_id, enrollment_version)
            if e is None:
                raise NotVisible()
            rid = f"{collector_id}/{enrollment_version}"
            if str(p.principal_id) in (str(e["requested_by"]), str(e["principal_id"])):
                self._deny_audit(p, "collector.enrollment.approve", rid, "SELF_APPROVAL", correlation_id)
                raise Forbidden("enrollment needs an approver distinct from requester and collector")
            if e["state"] != "REQUESTED":
                raise StateNotReady("only a REQUESTED enrollment can be decided")
            if not approve:
                t.run("UPDATE vt.collector_enrollment SET state='REJECTED', revoked_by=$3, revoked_at=now(), "
                      "revoked_reason=$4 WHERE collector_id=$1 AND enrollment_version=$2", collector_id,
                      enrollment_version, p.principal_id, (reason or "rejected by approver")[:500])
                outcome = "REJECTED"
            else:
                prof = t.one("SELECT profile_version, sequence_semantics, profile_jcs FROM vt.collector_stream_profile "
                             "WHERE source_id=$1 AND stream_id=$2 AND state='ACTIVE'", e["source_id"], e["stream_id"])
                if prof is None or prof["profile_version"] != e["profile_version"]:
                    raise StateNotReady("the enrollment references a profile version that is no longer ACTIVE")
                t.run("UPDATE vt.collector_enrollment SET state='SUPERSEDED' WHERE collector_id=$1 "
                      "AND state IN ('ACTIVE','SUSPENDED')", collector_id)
                t.run("UPDATE vt.collector_enrollment SET state='ACTIVE', approved_by=$3, approved_at=now() "
                      "WHERE collector_id=$1 AND enrollment_version=$2", collector_id, enrollment_version, p.principal_id)
                has_epoch = t.one("SELECT 1 AS x FROM vt.collector_epoch WHERE source_id=$1 AND stream_id=$2 LIMIT 1",
                                  e["source_id"], e["stream_id"])
                if has_epoch is None:
                    start = jcs.parse_strict(bytes(prof["profile_jcs"]))["initial_sequence"]
                    t.run("INSERT INTO vt.collector_epoch (tenant_id, source_id, stream_id, epoch_no, epoch_id, state, "
                          "start_sequence, basis, authorized_by, authorized_at) VALUES ($1,$2,$3,1,$4,'ACTIVE',$5,"
                          "'ENROLLMENT_APPROVAL',$6, now())", p.tenant_id, e["source_id"], e["stream_id"],
                          str(uuid.uuid4()), None if start is None else int(start), p.principal_id)
                outcome = "ACTIVE"
            audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="collector.enrollment.decide",
                         resource_type="collector_enrollment", resource_id=rid, outcome="SUCCESS",
                         correlation_id=correlation_id, detail={"decision": outcome})
        return {"collector_id": collector_id, "enrollment_version": enrollment_version, "state": outcome}

    def revoke_enrollment(self, p, *, collector_id: str, enrollment_version: int, reason: str, suspend: bool = False,
                          correlation_id: str) -> dict:
        perm.require(p.roles, "collector.enrollment.revoke")
        collector_id = _uuid_or_404(collector_id)
        if not reason or not 3 <= len(reason) <= 500:
            raise BadRequest("a reason is required")
        with self.db.tenant_tx(p.tenant_id) as t:
            e = t.one("SELECT state FROM vt.collector_enrollment WHERE collector_id=$1 AND enrollment_version=$2 "
                      "FOR UPDATE", collector_id, enrollment_version)
            if e is None:
                raise NotVisible()
            new = "SUSPENDED" if suspend else "REVOKED"
            if e["state"] not in ("ACTIVE", "SUSPENDED") or (suspend and e["state"] != "ACTIVE"):
                raise StateNotReady("enrollment is not in force")
            t.run("UPDATE vt.collector_enrollment SET state=$3, revoked_by=$4, revoked_at=now(), revoked_reason=$5 "
                  "WHERE collector_id=$1 AND enrollment_version=$2", collector_id, enrollment_version, new,
                  p.principal_id, reason)
            audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="collector.enrollment.revoke",
                         resource_type="collector_enrollment", resource_id=f"{collector_id}/{enrollment_version}",
                         outcome="SUCCESS", correlation_id=correlation_id, detail={"state": new})
        return {"collector_id": collector_id, "enrollment_version": enrollment_version, "state": new}

    def authorize_epoch(self, p, *, source_id: str, stream_id: str, epoch_no: int, approve: bool, reason: str,
                        correlation_id: str) -> dict:
        """PD-03: collector-asserted restarts are authorized by a separate principal, never automatically."""
        perm.require(p.roles, "collector.epoch.authorize")
        if not reason or not 3 <= len(reason) <= 500:
            raise BadRequest("a reason is required")
        with self.db.tenant_tx(p.tenant_id) as t:
            t.run("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", f"stream:{p.tenant_id}:{source_id}:{stream_id}")
            ep = t.one("SELECT * FROM vt.collector_epoch WHERE source_id=$1 AND stream_id=$2 AND epoch_no=$3 FOR UPDATE",
                       source_id, stream_id, epoch_no)
            if ep is None:
                raise NotVisible()
            if ep["state"] != "PENDING_AUTHORIZATION":
                raise StateNotReady("epoch is not pending authorization")
            proposer = t.one("SELECT principal_id FROM vt.collector_enrollment WHERE collector_id=$1 AND "
                             "enrollment_version=$2", ep["proposed_by_collector"], ep["proposed_enrollment_version"])
            if proposer and str(proposer["principal_id"]) == str(p.principal_id):
                self._deny_audit(p, "collector.epoch.authorize", f"{source_id}/{stream_id}/{epoch_no}", "SELF_APPROVAL",
                                 correlation_id)
                raise Forbidden("the proposing collector cannot authorize its own restart")
            if approve:
                t.run("UPDATE vt.collector_epoch SET state='ENDED', ended_at=now(), decision_reason=$4 WHERE "
                      "source_id=$1 AND stream_id=$2 AND epoch_no=$3 AND state='ACTIVE'", source_id, stream_id,
                      ep["prior_epoch_no"], f"superseded by authenticated restart to epoch {epoch_no}")
                state = "ACTIVE"
            else:
                state = "REJECTED"
            t.run("UPDATE vt.collector_epoch SET state=$4, authorized_by=$5, authorized_at=now(), decision_reason=$6 "
                  "WHERE source_id=$1 AND stream_id=$2 AND epoch_no=$3", source_id, stream_id, epoch_no, state,
                  p.principal_id, reason)
            audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="collector.epoch.authorize",
                         resource_type="collector_epoch", resource_id=f"{source_id}/{stream_id}/{epoch_no}",
                         outcome="SUCCESS", correlation_id=correlation_id,
                         detail={"decision": state, "prior_epoch_no": ep["prior_epoch_no"]})
        return {"source_id": source_id, "stream_id": stream_id, "epoch_no": epoch_no, "state": state}

    # ================================================================ submission
    def _deny_audit(self, p, action: str, rid: str, reason: str, correlation_id: str, tenant_id=None) -> None:
        """Denials are audited in their own transaction so they survive the caller's rollback (cf. DR-02)."""
        with self.db.tenant_tx(tenant_id or p.tenant_id) as t:
            audit.append(t, tenant_id=tenant_id or p.tenant_id, principal_id=p.principal_id, action=action,
                         resource_type="collector", resource_id=rid[:128], outcome="DENIED",
                         correlation_id=correlation_id, detail={"reason": reason})

    def _load_enrollment(self, p, canonical: bytes, correlation_id: str):
        try:
            tenant_id, collector_id, version = E.peek_identity(canonical)
        except E.EnvelopeError as e:
            self._deny_audit(p, "collector.submit", "unknown", e.reason, correlation_id)
            raise Rejected(e.reason) from e
        if tenant_id != str(p.tenant_id):
            # Never confirm the existence of anything in another tenant.
            self._deny_audit(p, "collector.submit", collector_id, "TENANT_SCOPE_MISMATCH", correlation_id)
            raise NotVisible()
        with self.db.tenant_tx(p.tenant_id) as t:
            enr = t.one("SELECT * FROM vt.collector_enrollment WHERE collector_id=$1 AND enrollment_version=$2",
                        collector_id, version)
        if enr is None or str(enr["principal_id"]) != str(p.principal_id):
            self._deny_audit(p, "collector.submit", collector_id, "ENROLLMENT_NOT_BOUND_TO_PRINCIPAL", correlation_id)
            raise Unauthorized()
        if enr["state"] != "ACTIVE":
            self._deny_audit(p, "collector.submit", collector_id, f"ENROLLMENT_{enr['state']}", correlation_id)
            raise Unauthorized()
        return enr

    def submit(self, p, *, canonical: bytes, signature: bytes, payload: Iterable[bytes] | None,
               correlation_id: str, original_name: str | None = None) -> dict:
        """Authenticate, bound, classify and (when admitted) durably accept one collector submission."""
        if not (perm.allowed(tuple(p.roles), "collector.submit") or perm.allowed(tuple(p.roles), "collector.observe")):
            raise Forbidden()
        enr = self._load_enrollment(p, canonical, correlation_id)
        try:
            sub = E.parse_and_verify(canonical, signature, bytes(enr["public_key"]))
        except E.EnvelopeError as e:
            self._deny_audit(p, "collector.submit", str(enr["collector_id"]), e.reason, correlation_id)
            raise (Unauthorized() if e.reason == "SIGNATURE_INVALID" else Rejected(e.reason)) from e
        perm.require(p.roles, "collector.observe" if sub.kind == "HEARTBEAT" else "collector.submit")
        if (sub.source_id, sub.stream_id) != (enr["source_id"], enr["stream_id"]):
            self._deny_audit(p, "collector.submit", sub.collector_id, "SCOPE_NOT_ENROLLED", correlation_id)
            raise Forbidden("the collector is not enrolled for this source and stream")
        with self.db.tenant_tx(p.tenant_id) as t:
            prof = t.one("SELECT * FROM vt.collector_stream_profile WHERE source_id=$1 AND stream_id=$2 AND state='ACTIVE'",
                         sub.source_id, sub.stream_id)
        if prof is None or prof["profile_version"] != sub.profile_version or \
                prof["profile_version"] != enr["profile_version"]:
            self._deny_audit(p, "collector.submit", sub.collector_id, "PROFILE_VERSION_MISMATCH", correlation_id)
            raise Rejected("PROFILE_VERSION_MISMATCH")
        staged = None
        if sub.kind == "DATA":
            bound = min(sub.payload_size, prof["max_payload_bytes"], self.product_max_bytes)
            if sub.payload_size > min(prof["max_payload_bytes"], self.product_max_bytes):
                self._deny_audit(p, "collector.submit", sub.collector_id, "PAYLOAD_EXCEEDS_PROFILE_BOUND", correlation_id)
                raise PayloadTooLarge(detail={"max_bytes": min(prof["max_payload_bytes"], self.product_max_bytes)})
            w = self.store.writer(bound)
            try:
                for chunk in payload or ():
                    w.write(chunk)
                staged = w.finish()
            except PayloadTooLarge:
                self._deny_audit(p, "collector.submit", sub.collector_id, "PAYLOAD_LONGER_THAN_SIGNED", correlation_id)
                raise
            except BaseException:
                w.abort()
                raise
            if staged.sha256 != sub.payload_sha256 or staged.size != sub.payload_size:
                staged.path.unlink(missing_ok=True)
                return self._record_only(p, sub, enr, prof, S.Decision(S.REJECT, "PAYLOAD_MISMATCH",
                                                                       "PAYLOAD_DIGEST_OR_SIZE_MISMATCH"),
                                         correlation_id, raise_as=Rejected("PAYLOAD_DIGEST_OR_SIZE_MISMATCH"))
        elif payload:
            raise Rejected("PAYLOAD_NOT_PERMITTED")
        try:
            if sub.kind == "RESTART":
                return self._restart(p, sub, enr, prof, signature, correlation_id)
            return self._admit(p, sub, enr, prof, staged, correlation_id, original_name)
        finally:
            if staged is not None:
                staged.path.unlink(missing_ok=True)   # product accept consumes it on success; no-op then

    # ---------------------------------------------------------------- classification + admission
    def _view(self, t, sub, prof) -> S.StreamView:
        epochs = {r["epoch_no"]: S.EpochView(r["epoch_no"], r["state"], r["start_sequence"],
                                              r["prior_last_sequence_claimed"])
                  for r in t.q("SELECT epoch_no, state, start_sequence, prior_last_sequence_claimed FROM "
                               "vt.collector_epoch WHERE source_id=$1 AND stream_id=$2", sub.source_id, sub.stream_id)}
        kind = "HEARTBEAT" if sub.kind == "HEARTBEAT" else "DATA"
        by_seq, by_acq, hw = {}, {}, None
        if sub.sequence is not None:
            r = t.one("SELECT coalesce(payload_sha256, envelope_sha256) AS payload_sha256 FROM vt.collector_observation "
                      "WHERE source_id=$1 AND stream_id=$2 AND epoch_no=$3 AND kind=$4 AND sequence=$5 AND outcome='ADMIT'", sub.source_id, sub.stream_id,
                      sub.epoch_no, kind, sub.sequence)
            if r:
                by_seq[sub.sequence] = bytes(r["payload_sha256"] or b"")
        r = t.one("SELECT sequence, coalesce(payload_sha256, envelope_sha256) AS payload_sha256 FROM "
                  "vt.collector_observation WHERE source_id=$1 AND stream_id=$2 AND epoch_no=$3 AND acquisition_id=$4 "
                  "AND outcome='ADMIT'", sub.source_id, sub.stream_id,
                  sub.epoch_no, sub.acquisition_id)
        if r:
            by_acq[sub.acquisition_id] = (r["sequence"], bytes(r["payload_sha256"] or b""))
        r = t.one("SELECT max(sequence) AS hw FROM vt.collector_observation WHERE source_id=$1 AND stream_id=$2 AND "
                  "epoch_no=$3 AND kind=$4 AND outcome='ADMIT'", sub.source_id, sub.stream_id, sub.epoch_no, kind)
        hw = r["hw"] if r else None
        return S.StreamView(prof["sequence_semantics"], prof["heartbeat_mode"], epochs, by_seq, by_acq, hw)

    def _insert_obs(self, t, p, sub, enr, prof, d: S.Decision, correlation_id, *, intake_id=None, evidence_id=None,
                    rkey=None, kind=None, epoch_no=None) -> dict:
        oid = str(uuid.uuid4())
        received = dt.datetime.now(dt.timezone.utc)
        t.run("INSERT INTO vt.collector_observation (observation_id, tenant_id, source_id, stream_id, epoch_no, kind, "
              "sequence, acquisition_id, payload_sha256, payload_size, outcome, classification, reason, gap_from, gap_to,"
              " policy_decision, collector_id, enrollment_version, key_fingerprint, profile_version, envelope_sha256, "
              "acquired_at_claimed, emitted_at_claimed, received_at, intake_id, evidence_id, replay_key, correlation_id)"
              " VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,"
              "$27,$28)", oid, p.tenant_id, sub.source_id, sub.stream_id, epoch_no or sub.epoch_no, kind or sub.kind,
              sub.sequence, sub.acquisition_id, sub.payload_sha256, sub.payload_size, d.outcome, d.classification,
              d.reason, d.gap[0] if d.gap else None, d.gap[1] if d.gap else None, d.policy_decision,
              enr["collector_id"], enr["enrollment_version"], enr["key_fingerprint"], prof["profile_version"],
              sub.envelope_sha256, sub.acquired_at_claimed, sub.emitted_at_claimed, received, intake_id, evidence_id,
              rkey, correlation_id)
        audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="collector.submit",
                     resource_type="collector_observation", resource_id=oid,
                     outcome=AUDIT_OUTCOME[d.outcome],
                     correlation_id=correlation_id,
                     detail={"classification": d.classification, "reason": d.reason, "kind": kind or sub.kind,
                             "stream_id": sub.stream_id, "epoch_no": epoch_no or sub.epoch_no,
                             "sequence": sub.sequence, "acquisition_id": sub.acquisition_id,
                             "payload_sha256": _hex(sub.payload_sha256), "envelope_sha256": sub.envelope_sha256.hex(),
                             "evidence_id": evidence_id, "gap": list(d.gap) if d.gap else None,
                             "policy_decision": d.policy_decision})
        return {"observation_id": oid, "received_at": received.isoformat()}

    def _receipt(self, sub, d: S.Decision, obs: dict, *, intake=None, acquisition_id=None) -> dict:
        return {"disposition": d.outcome, "classification": d.classification, "reason": d.reason,
                "gap": list(d.gap) if d.gap else None, "policy_decision": d.policy_decision,
                "observation_id": obs["observation_id"], "received_at": obs["received_at"],
                "stream_id": sub.stream_id, "epoch_no": sub.epoch_no, "sequence": sub.sequence,
                "acquisition_id": acquisition_id or sub.acquisition_id, "envelope_sha256": sub.envelope_sha256.hex(),
                "intake_id": intake["intake_id"] if intake else None,
                "evidence_id": intake["evidence_id"] if intake else None,
                "raw_sha256": intake["raw_sha256"] if intake else _hex(sub.payload_sha256),
                "size_bytes": intake["size_bytes"] if intake else sub.payload_size,
                "product_replayed": intake["replayed"] if intake else None,
                "product_chain_scope": "STREAM_EPOCH" if self._intake_scoped else "PRODUCT_DEFAULT_STREAM_EPOCH"}

    def _record_only(self, p, sub, enr, prof, d, correlation_id, *, raise_as=None):
        with self.db.tenant_tx(p.tenant_id) as t:
            exists = t.one("SELECT 1 AS x FROM vt.collector_epoch WHERE source_id=$1 AND stream_id=$2 AND epoch_no=$3",
                           sub.source_id, sub.stream_id, sub.epoch_no)
            if exists is None:
                obs = {"observation_id": None, "received_at": dt.datetime.now(dt.timezone.utc).isoformat()}
                audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="collector.submit",
                             resource_type="collector", resource_id=sub.collector_id, outcome=AUDIT_OUTCOME[d.outcome],
                             correlation_id=correlation_id,
                             detail={"classification": d.classification, "reason": d.reason,
                                     "epoch_no": sub.epoch_no, "envelope_sha256": sub.envelope_sha256.hex()})
            else:
                obs = self._insert_obs(t, p, sub, enr, prof, d, correlation_id)
        if raise_as is not None:
            raise_as.detail = {"reason": d.reason, "classification": d.classification}
            raise raise_as
        return self._receipt(sub, d, obs)

    def _admit(self, p, sub, enr, prof, staged, correlation_id, original_name):
        kind = "HEARTBEAT" if sub.kind == "HEARTBEAT" else "DATA"
        rkey = replay_key(str(p.tenant_id), sub.source_id, sub.stream_id, sub.epoch_no, kind, sub.sequence,
                          sub.acquisition_id)
        digest = sub.payload_sha256 if kind == "DATA" else sub.envelope_sha256
        with self.db.tenant_tx(p.tenant_id) as t:
            t.run("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
                  f"stream:{p.tenant_id}:{sub.source_id}:{sub.stream_id}")
            view = self._view(t, sub, prof)
            d = S.classify_data(view, epoch_no=sub.epoch_no, sequence=sub.sequence, acquisition_id=sub.acquisition_id,
                                digest=digest, kind=kind)
            if d.outcome in (S.REJECT, S.HOLD) or d.classification == "ACQUISITION_ID_REUSE" or \
                    (d.outcome == S.CONFLICT and kind != "DATA"):
                if sub.epoch_no in view.epochs:
                    obs = self._insert_obs(t, p, sub, enr, prof, d, correlation_id)
                else:
                    obs = {"observation_id": None, "received_at": dt.datetime.now(dt.timezone.utc).isoformat()}
                    audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="collector.submit",
                                 resource_type="collector", resource_id=sub.collector_id, outcome=AUDIT_OUTCOME[d.outcome],
                                 correlation_id=correlation_id,
                                 detail={"classification": d.classification, "reason": d.reason,
                                         "epoch_no": sub.epoch_no, "envelope_sha256": sub.envelope_sha256.hex()})
                if d.outcome == S.HOLD:
                    return self._receipt(sub, d, obs)
                if d.outcome == S.CONFLICT:
                    pending = Conflict("The acquisition identity is already bound to other content.",
                                       detail={"reason": d.reason, "classification": d.classification})
                else:
                    pending = Rejected(d.reason or d.classification)
                    pending.detail = {"reason": d.reason, "classification": d.classification}
            else:
                pending = None
                intake = None
                if kind == "DATA":
                    req_kw = dict(source_id=sub.source_id, replay_key=rkey, media_type=sub.media_type,
                                  original_name=original_name, acquired_at=sub.acquired_at_claimed)
                    if self._intake_scoped:      # MEC06-INT-01 applied: bind product chain to stream/epoch
                        req_kw.update(stream_id=sub.stream_id, epoch=sub.epoch_no)
                    try:
                        intake = self.evidence.accept(p, IntakeRequest(**req_kw), staged, correlation_id=correlation_id)
                    except Conflict as c:
                        # Product quarantined the conflicting attempt; record our attributable observation.
                        cd = S.Decision(S.CONFLICT, "DIGEST_CONFLICT", "REPLAY_DIGEST_CONFLICT")
                        self._insert_obs(t, p, sub, enr, prof, cd, correlation_id, rkey=rkey,
                                         intake_id=c.detail.get("quarantined_intake_id"))
                        pending = c
                if pending is None:
                    acq = sub.acquisition_id
                    if d.outcome == S.DUPLICATE:
                        r = t.one("SELECT acquisition_id FROM vt.collector_observation WHERE source_id=$1 AND "
                                  "stream_id=$2 AND epoch_no=$3 AND outcome='ADMIT' AND (acquisition_id=$4 OR "
                                  "(kind=$5 AND sequence=$6)) LIMIT 1", sub.source_id, sub.stream_id, sub.epoch_no,
                                  sub.acquisition_id, kind, sub.sequence)
                        acq = r["acquisition_id"] if r else acq
                    obs = self._insert_obs(t, p, sub, enr, prof, d, correlation_id, rkey=rkey,
                                           intake_id=intake["intake_id"] if intake else None,
                                           evidence_id=intake["evidence_id"] if intake else None)
                    if kind == "DATA" and intake and d.outcome == S.ADMIT and intake["replayed"]:
                        # Recovery path: product accepted earlier, our observation commit was lost.
                        d = dataclasses.replace(d, reason="RECOVERED_AFTER_INTERRUPTED_RECORDING")
                    return self._receipt(sub, d, obs, intake=intake, acquisition_id=acq)
        raise pending

    def _restart(self, p, sub, enr, prof, signature: bytes, correlation_id):
        """Signed restart evidence (US-M05-003): recorded PENDING_AUTHORIZATION or rejected; the prior epoch is
        never changed here and no clean sequence reset is asserted."""
        r = sub.restart
        if sub.epoch_no != r["prior_epoch_no"]:
            raise Rejected("RESTART_MUST_BE_SENT_IN_PRIOR_EPOCH")
        with self.db.tenant_tx(p.tenant_id) as t:
            t.run("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
                  f"stream:{p.tenant_id}:{sub.source_id}:{sub.stream_id}")
            view = self._view(t, dataclasses.replace(sub, kind="DATA", sequence=None), prof)
            rd = S.evaluate_restart(view, prior_epoch_no=r["prior_epoch_no"],
                                    prior_last_sequence=r["prior_last_sequence"], new_epoch_no=r["new_epoch_no"])
            if rd.outcome == S.REJECT:
                d = S.Decision(S.REJECT, "RESTART_REJECTED", rd.reason)
                obs = self._insert_obs(t, p, sub, enr, prof, d, correlation_id) if sub.epoch_no in view.epochs \
                    else None
                pending = Rejected(rd.reason)
                pending.detail = {"reason": rd.reason, "observation_id": obs and obs["observation_id"]}
            else:
                start = None if prof["sequence_semantics"] == "UNSUPPORTED" else \
                    jcs.parse_strict(bytes(prof["profile_jcs"]))["initial_sequence"]
                t.run("INSERT INTO vt.collector_epoch (tenant_id, source_id, stream_id, epoch_no, epoch_id, state, "
                      "start_sequence, prior_epoch_no, prior_last_sequence_claimed, basis, restart_envelope, "
                      "restart_signature, restart_envelope_sha256, coverage_note, proposed_by_collector, "
                      "proposed_enrollment_version) VALUES ($1,$2,$3,$4,$5,'PENDING_AUTHORIZATION',$6,$7,$8,"
                      "'AUTHENTICATED_RESTART',$9,$10,$11,$12,$13,$14)", p.tenant_id, sub.source_id, sub.stream_id,
                      r["new_epoch_no"], str(uuid.uuid4()), None if start is None else int(start), r["prior_epoch_no"],
                      r["prior_last_sequence"], sub.canonical, signature, sub.envelope_sha256, rd.coverage_note,
                      enr["collector_id"], enr["enrollment_version"])
                d = S.Decision(S.HOLD, "RESTART_PENDING_AUTHORIZATION", "EPOCH_CHANGE_NEEDS_SEPARATE_AUTHORIZATION",
                               policy_decision=rd.policy_decision)
                obs = self._insert_obs(t, p, sub, enr, prof, d, correlation_id)
                rec = self._receipt(sub, d, obs)
                rec.update(proposed_epoch_no=r["new_epoch_no"], coverage_note=rd.coverage_note)
                return rec
        raise pending

    # ================================================================ reads
    def stream_status(self, p, *, source_id: str, stream_id: str) -> dict:
        perm.require(p.roles, "collector.read", resource_scoped=True)
        with self.db.tenant_tx(p.tenant_id) as t:
            prof = t.one("SELECT profile_version, profile_sha256, sequence_semantics, heartbeat_mode, state FROM "
                         "vt.collector_stream_profile WHERE source_id=$1 AND stream_id=$2 AND state='ACTIVE'",
                         source_id, stream_id)
            if prof is None:
                raise NotVisible()
            epochs = t.q("SELECT epoch_no, state, basis, start_sequence, prior_epoch_no, prior_last_sequence_claimed, "
                         "coverage_note, authorized_by, authorized_at, ended_at FROM vt.collector_epoch WHERE "
                         "source_id=$1 AND stream_id=$2 ORDER BY epoch_no", source_id, stream_id)
            for e in epochs:
                e["counts"] = {r["outcome"]: r["n"] for r in t.q(
                    "SELECT outcome, count(*) AS n FROM vt.collector_observation WHERE source_id=$1 AND stream_id=$2 "
                    "AND epoch_no=$3 GROUP BY outcome", source_id, stream_id, e["epoch_no"])}
                hw = t.one("SELECT max(sequence) AS hw FROM vt.collector_observation WHERE source_id=$1 AND "
                           "stream_id=$2 AND epoch_no=$3 AND kind='DATA' AND outcome='ADMIT'", source_id, stream_id,
                           e["epoch_no"])
                e["high_water"] = hw["hw"] if hw else None
                e["observed_gaps"] = [[g["gap_from"], g["gap_to"]] for g in t.q(
                    "SELECT gap_from, gap_to FROM vt.collector_observation WHERE source_id=$1 AND stream_id=$2 AND "
                    "epoch_no=$3 AND gap_from IS NOT NULL ORDER BY gap_from", source_id, stream_id, e["epoch_no"])]
                filled = {r["sequence"] for r in t.q(
                    "SELECT sequence FROM vt.collector_observation WHERE source_id=$1 AND stream_id=$2 AND epoch_no=$3"
                    " AND classification='LATE_FILL' AND outcome='ADMIT'", source_id, stream_id, e["epoch_no"])}
                e["late_filled_sequences"] = sorted(filled)
                hb = t.one("SELECT max(received_at) AS last FROM vt.collector_observation WHERE source_id=$1 AND "
                           "stream_id=$2 AND epoch_no=$3 AND kind='HEARTBEAT' AND outcome='ADMIT'", source_id,
                           stream_id, e["epoch_no"])
                e["last_heartbeat_received_at"] = hb["last"] if hb else None
        prof["profile_sha256"] = _hex(prof["profile_sha256"])
        return {"source_id": source_id, "stream_id": stream_id, "profile": prof, "epochs": epochs,
                "note": "Observed gaps are ranges the receiver did not see; nothing is synthesized for them."}

    def provenance(self, p, evidence_id: str, *, attribution_resolver=None) -> dict:
        perm.require(p.roles, "collector.provenance.read", resource_scoped=True)
        evidence_id = _uuid_or_404(evidence_id)
        with self.db.tenant_tx(p.tenant_id) as t:
            o = t.one("SELECT * FROM vt.collector_observation WHERE evidence_id=$1 AND outcome='ADMIT' "
                      "ORDER BY received_at LIMIT 1", evidence_id)
            if o is None:
                raise NotVisible()
            prof = t.one("SELECT profile_version, profile_sha256, sequence_semantics FROM vt.collector_stream_profile "
                         "WHERE source_id=$1 AND stream_id=$2 AND profile_version=$3", o["source_id"], o["stream_id"],
                         o["profile_version"])
            attribution = attribution_resolver(t, o["source_id"], o["acquired_at_claimed"] or o["received_at"]) \
                if attribution_resolver else None
        obs = {k: (_hex(v) if isinstance(v, (bytes, bytearray, memoryview)) else
                   v.isoformat() if isinstance(v, dt.datetime) else v) for k, v in o.items()}
        obs["gap"] = [o["gap_from"], o["gap_to"]] if o["gap_from"] is not None else None
        prof = {"profile_version": prof["profile_version"], "profile_sha256": _hex(prof["profile_sha256"]),
                "sequence_semantics": prof["sequence_semantics"]}
        return source_provenance(obs, profile=prof, attribution=attribution)
