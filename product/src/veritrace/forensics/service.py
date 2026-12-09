"""Forensic examination service (P19, M09; CAP-09-01, CAP-09-02; IF-11).

Scope and authority (M09, ENT-FORENSIC):
- an examination is a tenant-scoped forensic scope with assigned investigators, an evidence scope whose input
  digests are fixed at association, and the M09 lifecycle PROPOSED, RUNNING, PAUSED, COMPLETED, FAILED,
  REVIEWED. Incident (P25, M15) case assignment and closure are not implemented here;
- runs are immutable versions of a recipe over the exact stored originals; tool observations, analyst
  findings and derived artifacts are separate records; an analyst finding never becomes a verified fact;
- review is performed by a separately eligible reviewer (CAP-09-01 ``review``) who is not an assigned examiner.

Original evidence bytes are only ever read. Derived bytes are stored as separate content-addressed objects
with their own identity and lineage. Nothing here claims legal admissibility or regulatory certification.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import uuid

from veritrace_c02.common import Interval
from veritrace_math import jcs

from .. import audit, permissions
from ..errors import BadRequest, Conflict, Forbidden, NotVisible, StateNotReady, VeritraceError
from ..provenance import ProvenanceService, now_ms, to_ms
from ..storage import AUTHENTICATION_FAILURES, StorageIntegrityError
from . import examine as X

TRANSITIONS = {("PROPOSED", "RUNNING"), ("RUNNING", "PAUSED"), ("PAUSED", "RUNNING"), ("RUNNING", "COMPLETED"),
               ("RUNNING", "FAILED"), ("PAUSED", "FAILED"), ("COMPLETED", "REVIEWED"), ("FAILED", "REVIEWED"),
               ("COMPLETED", "RUNNING"), ("FAILED", "RUNNING")}
MAX_DERIVED_BYTES = 16 * 1024 * 1024
DISCLAIMER = ("Forensic observations and findings are attributed records of an isolated laboratory examination. "
              "They are not a legal admissibility determination or regulatory certification. Examiner findings "
              "are assertions, not cryptographically verified facts.")


class _Denied(Exception):
    def __init__(self, error: VeritraceError, reason: str, rtype: str, rid: str | None):
        super().__init__(reason)
        self.error, self.reason, self.rtype, self.rid = error, reason, rtype, rid


def _sha(obj) -> bytes:
    return hashlib.sha256(jcs.canonicalize_value(obj)).digest()


def _jsonable(o):
    import json
    return json.loads(json.dumps(o, default=lambda x: x.isoformat() if hasattr(x, "isoformat") else
                                 (x.hex() if isinstance(x, (bytes, bytearray, memoryview)) else str(x))))


def _interval(value) -> tuple[int, int] | None:
    if value is None:
        return None
    if (not isinstance(value, (list, tuple)) or len(value) != 2 or
            not all(isinstance(x, int) and not isinstance(x, bool) for x in value) or value[0] > value[1]):
        raise BadRequest("interval_ms must be [lo, hi] integers with lo <= hi")
    return int(value[0]), int(value[1])


class ForensicService:
    def __init__(self, db, store, provenance: ProvenanceService):
        self.db, self.store, self.prov = db, store, provenance

    # ------------------------------------------------------------------ helpers
    def _deny(self, p, action: str, d: _Denied, correlation_id: str):
        with self.db.tenant_tx(p.tenant_id) as t:
            audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action=action,
                         resource_type=d.rtype, resource_id=d.rid,
                         outcome="DENIED" if isinstance(d.error, (Forbidden, NotVisible)) else "CONFLICT",
                         correlation_id=correlation_id, detail={"reason": d.reason})
        raise d.error

    @staticmethod
    def _assigned(t, examination_id: str, principal_id: str) -> bool:
        return t.one("SELECT 1 AS x FROM vt.forensic_assignment WHERE examination_id = $1 AND principal_id = $2 "
                     "AND revoked_at IS NULL", examination_id, principal_id) is not None

    def _exam(self, t, p, examination_id: str, *, write: bool, lock: bool = False) -> dict:
        try:
            uuid.UUID(str(examination_id))
        except ValueError as e:
            raise NotVisible() from e
        ex = t.one("SELECT * FROM vt.forensic_examination WHERE examination_id = $1" + (" FOR UPDATE" if lock else ""),
                   examination_id)
        if ex is None:
            raise NotVisible()
        assigned = self._assigned(t, examination_id, p.principal_id)
        if write:
            if not (permissions.allowed(p.roles, "forensic.prepare") and assigned):
                raise _Denied(NotVisible(), "NOT_ASSIGNED_EXAMINER", "forensic_examination", examination_id)
        else:
            # Access boundary: assigned investigators, plus roles whose matrix grant is review/read (custodian,
            # auditor, incident). An unassigned examiner does not see other examinations.
            reviewer = permissions.allowed(p.roles, "forensic.review") or permissions.allowed(p.roles, "forensic.read_any")
            if not (assigned or reviewer):
                raise NotVisible()
        return ex

    def _status_event(self, t, p, ex: dict, to_status: str, revision: int, reason, correlation_id: str):
        t.run("INSERT INTO vt.forensic_status_event (event_id, tenant_id, examination_id, revision, from_status, "
              "to_status, actor_id, reason, correlation_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)", str(uuid.uuid4()),
              p.tenant_id, ex["examination_id"], revision, ex["status"] if revision > 1 else None, to_status,
              p.principal_id, reason, correlation_id)

    # ------------------------------------------------------------------ examination lifecycle
    def create(self, p, *, title: str, purpose: str, idempotency_key: str, correlation_id: str) -> dict:
        if not isinstance(title, str) or not 1 <= len(title.strip()) <= 200:
            raise BadRequest("title of 1 to 200 characters is required")
        if not isinstance(purpose, str) or not 1 <= len(purpose.strip()) <= 2000:
            raise BadRequest("purpose of 1 to 2000 characters is required")
        if not isinstance(idempotency_key, str) or not 1 <= len(idempotency_key) <= 128:
            raise BadRequest("an Idempotency-Key header of 1 to 128 characters is required")
        req = _sha({"title": title.strip(), "purpose": purpose.strip()})
        with self.db.tenant_tx(p.tenant_id) as t:
            prior = t.one("SELECT examination_id, request_sha256 FROM vt.forensic_examination "
                          "WHERE idempotency_key = $1", idempotency_key)
            if prior is not None:
                if bytes(prior["request_sha256"]) != req:
                    raise Conflict("the Idempotency-Key was already used for a different examination request")
                eid = str(prior["examination_id"])
                replayed = True
            else:
                eid, replayed = str(uuid.uuid4()), False
                t.run("INSERT INTO vt.forensic_examination (examination_id, tenant_id, title, purpose, created_by, "
                      "idempotency_key, request_sha256) VALUES ($1,$2,$3,$4,$5,$6,$7)", eid, p.tenant_id,
                      title.strip(), purpose.strip(), p.principal_id, idempotency_key, req)
                t.run("INSERT INTO vt.forensic_status_event (event_id, tenant_id, examination_id, revision, "
                      "from_status, to_status, actor_id, reason, correlation_id) VALUES ($1,$2,$3,1,NULL,'PROPOSED',"
                      "$4,$5,$6)", str(uuid.uuid4()), p.tenant_id, eid, p.principal_id, "created", correlation_id)
                t.run("INSERT INTO vt.forensic_assignment (assignment_id, tenant_id, examination_id, principal_id, "
                      "assigned_by) VALUES ($1,$2,$3,$4,$4)", str(uuid.uuid4()), p.tenant_id, eid, p.principal_id)
                audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="forensic.create",
                             resource_type="forensic_examination", resource_id=eid, outcome="SUCCESS",
                             correlation_id=correlation_id, detail={"title_sha256": req.hex()})
        d = self.detail(p, eid)
        d["replayed"] = replayed
        return d

    def assign(self, p, examination_id: str, *, username: str, correlation_id: str) -> dict:
        try:
            with self.db.tenant_tx(p.tenant_id) as t:
                ex = self._exam(t, p, examination_id, write=True, lock=True)
                if ex["status"] == "REVIEWED":
                    raise _Denied(StateNotReady("a reviewed examination is closed"), "CLOSED",
                                  "forensic_examination", examination_id)
                target = t.one("SELECT p.principal_id, m.roles, m.state FROM vt.principal p JOIN vt.membership m "
                               "USING (tenant_id, principal_id) WHERE p.username = $1", username)
                if target is None or target["state"] != "ACTIVE" or \
                        not permissions.allowed(list(target["roles"]), "forensic.prepare"):
                    raise _Denied(BadRequest("the principal is not an eligible forensic examiner in this tenant"),
                                  "INELIGIBLE_ASSIGNEE", "forensic_examination", examination_id)
                if self._assigned(t, examination_id, str(target["principal_id"])):
                    return self.detail(p, examination_id, t=t)
                t.run("INSERT INTO vt.forensic_assignment (assignment_id, tenant_id, examination_id, principal_id, "
                      "assigned_by) VALUES ($1,$2,$3,$4,$5)", str(uuid.uuid4()), p.tenant_id, examination_id,
                      str(target["principal_id"]), p.principal_id)
                audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="forensic.assign",
                             resource_type="forensic_examination", resource_id=examination_id, outcome="SUCCESS",
                             correlation_id=correlation_id, detail={"assignee": str(target["principal_id"])})
                return self.detail(p, examination_id, t=t)
        except _Denied as d:
            self._deny(p, "forensic.assign", d, correlation_id)

    def revoke(self, p, examination_id: str, *, username: str, correlation_id: str) -> dict:
        try:
            with self.db.tenant_tx(p.tenant_id) as t:
                self._exam(t, p, examination_id, write=True, lock=True)
                target = t.one("SELECT principal_id FROM vt.principal WHERE username = $1", username)
                if target is None or not self._assigned(t, examination_id, str(target["principal_id"])):
                    raise NotVisible()
                active = t.one("SELECT count(*) AS n FROM vt.forensic_assignment WHERE examination_id = $1 "
                               "AND revoked_at IS NULL", examination_id)["n"]
                if active <= 1:
                    raise _Denied(Conflict("an examination keeps at least one assigned examiner",
                                           detail={"reason": "LAST_EXAMINER"}), "LAST_EXAMINER",
                                  "forensic_examination", examination_id)
                t.run("UPDATE vt.forensic_assignment SET revoked_by = $3, revoked_at = now() WHERE examination_id = $1 "
                      "AND principal_id = $2 AND revoked_at IS NULL", examination_id, str(target["principal_id"]),
                      p.principal_id)
                audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="forensic.revoke",
                             resource_type="forensic_examination", resource_id=examination_id, outcome="SUCCESS",
                             correlation_id=correlation_id, detail={"assignee": str(target["principal_id"])})
                return self.detail(p, examination_id, t=t)
        except _Denied as d:
            self._deny(p, "forensic.revoke", d, correlation_id)

    def add_evidence(self, p, examination_id: str, *, evidence_id: str, correlation_id: str) -> dict:
        try:
            uuid.UUID(str(evidence_id))
        except ValueError as e:
            raise NotVisible() from e
        try:
            with self.db.tenant_tx(p.tenant_id) as t:
                ex = self._exam(t, p, examination_id, write=True, lock=True)
                if ex["status"] == "REVIEWED":
                    raise _Denied(StateNotReady("a reviewed examination is closed"), "CLOSED",
                                  "forensic_examination", examination_id)
                ev = t.one("SELECT evidence_id, version, raw_sha256 FROM vt.evidence WHERE evidence_id = $1",
                           evidence_id)
                if ev is None:
                    raise NotVisible()
                if t.one("SELECT 1 AS x FROM vt.forensic_scope_item WHERE examination_id = $1 AND evidence_id = $2",
                         examination_id, evidence_id) is None:
                    t.run("INSERT INTO vt.forensic_scope_item (tenant_id, examination_id, evidence_id, evidence_version, "
                          "evidence_sha256, added_by) VALUES ($1,$2,$3,$4,$5,$6)", p.tenant_id, examination_id,
                          evidence_id, ev["version"], bytes(ev["raw_sha256"]), p.principal_id)
                    self.prov.evidence_node(t, p.tenant_id, p.principal_id, evidence_id, correlation_id)
                    audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="forensic.scope_add",
                                 resource_type="forensic_examination", resource_id=examination_id, outcome="SUCCESS",
                                 correlation_id=correlation_id,
                                 detail={"evidence_id": evidence_id, "sha256": bytes(ev["raw_sha256"]).hex()})
                return self.detail(p, examination_id, t=t)
        except _Denied as d:
            self._deny(p, "forensic.scope_add", d, correlation_id)

    def transition(self, p, examination_id: str, *, to_status: str, expected_revision: int, reason: str | None,
                   correlation_id: str) -> dict:
        if not isinstance(expected_revision, int) or isinstance(expected_revision, bool):
            raise BadRequest("expected_revision (integer) is required")
        if reason is not None and (not isinstance(reason, str) or len(reason) > 2000):
            raise BadRequest("reason must be a string of at most 2000 characters")
        try:
            with self.db.tenant_tx(p.tenant_id) as t:
                if to_status == "REVIEWED":
                    ex = self._exam(t, p, examination_id, write=False, lock=True)
                    if not permissions.allowed(p.roles, "forensic.review"):
                        raise _Denied(Forbidden("review requires the CAP-09-01 review grant"), "NO_REVIEW_GRANT",
                                      "forensic_examination", examination_id)
                    examiners = {str(r["principal_id"]) for r in t.q(
                        "SELECT principal_id FROM vt.forensic_assignment WHERE examination_id = $1", examination_id)}
                    if p.principal_id in examiners or str(ex["created_by"]) == p.principal_id:
                        raise _Denied(Forbidden("an examiner cannot review their own examination"), "SELF_REVIEW",
                                      "forensic_examination", examination_id)
                    if not reason or len(reason.strip()) < 10:
                        raise BadRequest("a review note of at least 10 characters is required")
                else:
                    ex = self._exam(t, p, examination_id, write=True, lock=True)
                if ex["revision"] != expected_revision:
                    raise _Denied(Conflict(f"stale revision: examination is at revision {ex['revision']}"),
                                  "STALE_REVISION", "forensic_examination", examination_id)
                if (ex["status"], to_status) not in TRANSITIONS:
                    raise _Denied(Conflict(f"transition {ex['status']} -> {to_status} is not permitted"),
                                  "INVALID_TRANSITION", "forensic_examination", examination_id)
                if to_status == "COMPLETED" and t.one("SELECT 1 AS x FROM vt.forensic_run WHERE examination_id = $1",
                                                      examination_id) is None:
                    raise _Denied(StateNotReady("an examination completes only after at least one run"), "NO_RUN",
                                  "forensic_examination", examination_id)
                rev = ex["revision"] + 1
                t.run("UPDATE vt.forensic_examination SET status = $2, revision = $3 WHERE examination_id = $1",
                      examination_id, to_status, rev)
                self._status_event(t, p, ex, to_status, rev, reason, correlation_id)
                audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="forensic.transition",
                             resource_type="forensic_examination", resource_id=examination_id, outcome="SUCCESS",
                             correlation_id=correlation_id,
                             detail={"from": ex["status"], "to": to_status, "revision": rev})
                return self.detail(p, examination_id, t=t)
        except _Denied as d:
            self._deny(p, "forensic.transition", d, correlation_id)

    # ------------------------------------------------------------------ runs
    def _read_original(self, tenant_id: str, ev: dict) -> tuple[bytes | None, str | None]:
        limit = X.STAT_BYTES * 8
        try:
            with self.store.open_original(ev["storage_ref"], tenant_id) as original:
                data = original.read(limit + 1)
        except FileNotFoundError:
            return None, "MISSING"
        except StorageIntegrityError as e:
            # SC-06: an encrypted original whose stored bytes fail authentication was altered at rest. Record it as
            # an integrity contradiction, like a digest mismatch on a plaintext original, not as mere unavailability.
            if (e.detail or {}).get("reason") in AUTHENTICATION_FAILURES:
                return None, "INTEGRITY_FAILURE"
            return None, "UNAVAILABLE"
        except OSError:
            return None, "UNAVAILABLE"
        if len(data) > limit:
            return None, "UNAVAILABLE"
        # The examination hashes these exact bytes and records a contradiction for a digest mismatch.
        return data, None

    def run(self, p, examination_id: str, *, correlation_id: str, reproduce_run_id: str | None = None) -> dict:
        started = dt.datetime.now(dt.timezone.utc)
        try:
            with self.db.tenant_tx(p.tenant_id) as t:
                ex = self._exam(t, p, examination_id, write=True, lock=True)
                if ex["status"] != "RUNNING":
                    raise _Denied(StateNotReady("runs require a RUNNING examination"), "NOT_RUNNING",
                                  "forensic_examination", examination_id)
                prior = None
                if reproduce_run_id:
                    try:
                        uuid.UUID(str(reproduce_run_id))
                    except ValueError as e:
                        raise NotVisible() from e
                    prior = t.one("SELECT * FROM vt.forensic_run WHERE run_id = $1 AND examination_id = $2",
                                  reproduce_run_id, examination_id)
                    if prior is None:
                        raise NotVisible()
                    if bytes(prior["recipe_sha256"]) != X.recipe_digest():
                        raise _Denied(Conflict("the original run used a different recipe; it cannot be reproduced "
                                               "by this product version"), "RECIPE_CHANGED",
                                      "forensic_run", reproduce_run_id)
                    inputs = prior["inputs"]
                else:
                    inputs = [{"evidence_id": str(r["evidence_id"]), "version": r["evidence_version"],
                               "sha256": bytes(r["evidence_sha256"]).hex()} for r in t.q(
                        "SELECT evidence_id, evidence_version, evidence_sha256 FROM vt.forensic_scope_item "
                        "WHERE examination_id = $1 ORDER BY added_at, evidence_id", examination_id)]
                if not inputs:
                    raise _Denied(StateNotReady("the examination has no evidence in scope"), "EMPTY_SCOPE",
                                  "forensic_examination", examination_id)
                run_version = t.one("SELECT COALESCE(max(run_version), 0) + 1 AS v FROM vt.forensic_run "
                                    "WHERE examination_id = $1", examination_id)["v"]
                run_id = str(uuid.uuid4())
                all_obs: list[tuple[str, dict]] = []
                for inp in inputs:
                    ev = t.one("SELECT * FROM vt.evidence WHERE evidence_id = $1", inp["evidence_id"])
                    record = {"sha256": bytes.fromhex(inp["sha256"]), "size_bytes": ev["size_bytes"],
                              "media_type": ev["media_type"], "received_at": ev["received_at"],
                              "acquired_at": ev["acquired_at"]}
                    data, why = self._read_original(p.tenant_id, ev)
                    obs = X.examine(data, record, missing_reason=why)
                    if data is not None and bytes(ev["raw_sha256"]).hex() != inp["sha256"]:
                        obs.append({"kind": "INPUT_DIGEST_DRIFT", "outcome": "INVALID",
                                    "value": {"fixed_at_association": inp["sha256"],
                                              "evidence_record": bytes(ev["raw_sha256"]).hex()},
                                    "interval_ms": None, "clock_source": None, "deterministic": True})
                    obs += self._manifest_observation(t, ev)
                    obs += self._duplicate_observation(t, ev)
                    all_obs += [(inp["evidence_id"], o) for o in obs]
                status = "COMPLETED"
                if any(o["outcome"] in ("MISSING", "UNAVAILABLE") for _, o in all_obs):
                    status = "PARTIAL"
                digest = X.output_digest([dict(o, evidence_id=e) for e, o in all_obs])
                outcome = None
                if prior is not None:
                    outcome = "REPRODUCED" if bytes(prior["output_sha256"] or b"") == digest else "NOT_REPRODUCED"
                completed = dt.datetime.now(dt.timezone.utc)
                t.run("INSERT INTO vt.forensic_run (run_id, tenant_id, examination_id, run_version, tool_name, "
                      "tool_version, recipe_id, recipe_sha256, inputs, status, output_sha256, reproduction_of, "
                      "reproduction_outcome, started_by, started_at, completed_at, correlation_id) "
                      "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)", run_id, p.tenant_id,
                      examination_id, run_version, X.TOOL_NAME, X.TOOL_VERSION, X.RECIPE_ID, X.recipe_digest(),
                      inputs, status, digest, reproduce_run_id, outcome, p.principal_id, started, completed,
                      correlation_id)
                conflicts = []
                for i, (eid, o) in enumerate(all_obs):
                    oid = str(uuid.uuid4())
                    iv = o["interval_ms"]
                    t.run("INSERT INTO vt.forensic_observation (observation_id, tenant_id, run_id, evidence_id, ordinal, "
                          "kind, outcome, value, interval_lo_ms, interval_hi_ms, clock_source) VALUES "
                          "($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)", oid, p.tenant_id, run_id, eid, i, o["kind"],
                          o["outcome"], _jsonable(dict(o["value"], deterministic=o["deterministic"])),
                          iv[0] if iv else None, iv[1] if iv else None, o["clock_source"])
                    # Contradictory observations are kept as attributable conflicts; nothing is overwritten.
                    if o["outcome"] == "INVALID" and o["kind"] in ("SHA256_VERIFICATION", "DECLARED_TYPE_CONSISTENCY",
                                                                   "CLAIMED_ACQUISITION_TIME", "EMBEDDED_TIMESTAMP",
                                                                   "MANIFEST_CONSISTENCY", "INPUT_DIGEST_DRIFT"):
                        conflicts.append(self.prov.record_conflict(
                            t, p.tenant_id, p.principal_id, f"FORENSIC_{o['kind']}",
                            [f"observation:{oid}", f"evidence:{eid}", f"run:{run_id}"],
                            f"{o['kind']} contradicts the evidence record or another claim", None, correlation_id))
                derived = self._register_report(t, p, ex, run_id, run_version, inputs, all_obs, digest, correlation_id)
                audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="forensic.run",
                             resource_type="forensic_run", resource_id=run_id, outcome="SUCCESS",
                             correlation_id=correlation_id,
                             detail={"examination_id": examination_id, "run_version": run_version, "status": status,
                                     "output_sha256": digest.hex(), "reproduction_of": reproduce_run_id,
                                     "reproduction_outcome": outcome, "conflicts": conflicts,
                                     "report_derived_id": derived})
            return self.run_detail(p, examination_id, run_id)
        except _Denied as d:
            self._deny(p, "forensic.run", d, correlation_id)

    def _manifest_observation(self, t, ev: dict) -> list[dict]:
        from veritrace_math import signature as engine_f
        from veritrace_math.outcomes import Outcome
        m = t.one("SELECT m.manifest_jcs, m.manifest_sha256, m.signature, m.key_id, k.public_key, k.state, k.purpose "
                  "FROM vt.manifest m JOIN vt.keyref k USING (key_id) WHERE m.evidence_id = $1", ev["evidence_id"])
        base = {"kind": "MANIFEST_CONSISTENCY", "interval_ms": None, "clock_source": None, "deterministic": False}
        if m is None:
            return [dict(base, outcome="MISSING", value={"reason": "no sealed manifest for this evidence version"})]
        checks = {}
        raw = bytes(m["manifest_jcs"])
        checks["manifest_digest"] = hashlib.sha256(raw).digest() == bytes(m["manifest_sha256"])
        try:
            import json
            doc = json.loads(raw)
            orig = doc.get("original", {})
            checks["manifest_names_evidence"] = doc.get("evidence_id") == str(ev["evidence_id"])
            checks["original_sha256"] = orig.get("sha256") == bytes(ev["raw_sha256"]).hex()
            checks["original_size"] = orig.get("size") == ev["size_bytes"]
            checks["media_type"] = orig.get("media_type") == ev["media_type"]
        except ValueError:
            checks["manifest_parse"] = False
        sig = engine_f.verify_manifest_signature(bytes(m["public_key"]), bytes(m["manifest_sha256"]),
                                                 bytes(m["signature"]))
        checks["signature"] = sig.outcome is Outcome.VALID
        key_ok = m["state"] == "ACTIVE" and m["purpose"] == "MANIFEST"
        ok = all(checks.values())
        return [dict(base, outcome="VALID" if ok else "INVALID",
                     value={"checks": checks, "key_id": m["key_id"], "key_state": m["state"],
                            "key_purpose": m["purpose"], "signer_authorization": "VALID" if key_ok else "INVALID",
                            "note": "byte and manifest integrity and signature validity are separate from signer "
                                    "authorization, provenance and custody"})]

    @staticmethod
    def _duplicate_observation(t, ev: dict) -> list[dict]:
        rows = t.q("SELECT evidence_id FROM vt.evidence WHERE raw_sha256 = $1 AND evidence_id <> $2 "
                   "ORDER BY received_at LIMIT 50", bytes(ev["raw_sha256"]), ev["evidence_id"])
        if not rows:
            return []
        return [{"kind": "DUPLICATE_CONTENT", "outcome": "OBSERVED", "interval_ms": None, "clock_source": None,
                 "deterministic": False,
                 "value": {"identical_content_evidence_ids": [str(r["evidence_id"]) for r in rows],
                           "note": "identical bytes only; no provenance or custody relationship is inferred"}}]

    def _register_report(self, t, p, ex, run_id, run_version, inputs, all_obs, digest, correlation_id) -> str:
        """The run's structured report is a derived artifact: separate bytes, identity and lineage."""
        report = {"schema": "veritrace.forensic-run-report/v1", "examination_id": str(ex["examination_id"]),
                  "run_id": run_id, "run_version": run_version, "recipe": X.RECIPE, "inputs": inputs,
                  "output_sha256": digest.hex(),
                  "observations": [dict(o, evidence_id=e) for e, o in all_obs], "disclaimer": DISCLAIMER}
        data = jcs.canonicalize_value(_jsonable(report))
        return self._store_derived(t, p, ex, run_id, [{"type": "EVIDENCE", "id": i["evidence_id"],
                                                       "sha256": i["sha256"]} for i in inputs],
                                   data, "application/json", "structured run report of " + X.RECIPE_ID,
                                   X.TOOL_NAME, X.TOOL_VERSION, "reproducible examination record", correlation_id)

    def _store_derived(self, t, p, ex, run_id, parents, data, media_type, transformation, tool_name, tool_version,
                       purpose, correlation_id) -> str:
        w = self.store.writer(MAX_DERIVED_BYTES)
        try:
            w.write(data)
            staged = w.finish()
        except BaseException:
            w.abort()
            raise
        ref = self.store.commit(p.tenant_id, staged)
        did = str(uuid.uuid4())
        t.run("INSERT INTO vt.derived_artifact (derived_id, tenant_id, examination_id, run_id, parents, transformation, "
              "tool_name, tool_version, purpose, media_type, sha256, size_bytes, storage_ref, created_by, "
              "correlation_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)", did, p.tenant_id,
              ex["examination_id"], run_id, parents, transformation, tool_name, tool_version, purpose, media_type,
              staged.sha256, staged.size, ref, p.principal_id, correlation_id)
        # Provenance: DERIVED node with declared parents; derived_from each parent; generated_by the run
        # activity; performed_by the examiner agent (OD-G-1/OD-G-2 endpoint reading of Engine G).
        created = now_ms()
        parent_nodes, declared = [], []
        for par in parents:
            if par["type"] == "EVIDENCE":
                nid = self.prov.evidence_node(t, p.tenant_id, p.principal_id, par["id"], correlation_id)
                prow = t.one("SELECT version FROM vt.prov_node WHERE node_id = $1", nid)
                declared.append({"type": "EVIDENCE", "key": par["id"], "version": prow["version"],
                                 "digest": par["sha256"]})
            else:
                nid = self.prov.find_node(t, "DERIVED", par["id"], 1)
                if nid is None:
                    raise NotVisible()
                declared.append({"type": "DERIVED", "key": par["id"], "version": 1, "digest": par["sha256"]})
            parent_nodes.append(nid)
        dnode = self.prov.ensure_node(t, p.tenant_id, p.principal_id, "DERIVED", did, 1, digest=staged.sha256,
                                      interval=(created, created), declared_parents=declared,
                                      correlation_id=correlation_id)
        for nid in parent_nodes:
            self.prov.append_edge(t, p.tenant_id, p.principal_id, "derived_from", dnode, nid,
                                  basis="EVIDENCE_SUPPORTED", correlation_id=correlation_id)
        if run_id:
            act = self.prov.ensure_node(t, p.tenant_id, p.principal_id, "ACTIVITY", f"forensic_run:{run_id}", 1,
                                        correlation_id=correlation_id)
            agent = self.prov.ensure_node(t, p.tenant_id, p.principal_id, "AGENT", f"principal:{p.principal_id}", 1,
                                          correlation_id=correlation_id)
            self.prov.append_edge(t, p.tenant_id, p.principal_id, "generated_by", dnode, act,
                                  basis="EVIDENCE_SUPPORTED", correlation_id=correlation_id)
            self.prov.append_edge(t, p.tenant_id, p.principal_id, "performed_by", act, agent, basis="DECLARED",
                                  correlation_id=correlation_id)
        return did

    def register_derived(self, p, examination_id: str, *, parents: list, transformation: str, tool_name: str,
                         tool_version: str, purpose: str, media_type: str, data: bytes, correlation_id: str) -> dict:
        for v, n in ((transformation, "transformation"), (purpose, "purpose")):
            if not isinstance(v, str) or not 1 <= len(v.strip()) <= 2000:
                raise BadRequest(f"{n} of 1 to 2000 characters is required")
        for v, n in ((tool_name, "tool_name"), (tool_version, "tool_version")):
            if not isinstance(v, str) or not 1 <= len(v) <= 128:
                raise BadRequest(f"{n} of 1 to 128 characters is required")
        if not isinstance(media_type, str) or not 1 <= len(media_type) <= 127:
            raise BadRequest("media_type is required")
        if not isinstance(parents, list) or not 1 <= len(parents) <= 32:
            raise BadRequest("between 1 and 32 parents are required")
        try:
            with self.db.tenant_tx(p.tenant_id) as t:
                ex = self._exam(t, p, examination_id, write=True, lock=True)
                if ex["status"] not in ("RUNNING", "PAUSED"):
                    raise _Denied(StateNotReady("derived artifacts are registered while the examination is active"),
                                  "NOT_ACTIVE", "forensic_examination", examination_id)
                norm = []
                for par in parents:
                    if not isinstance(par, dict) or par.get("type") not in ("EVIDENCE", "DERIVED"):
                        raise BadRequest("each parent needs type EVIDENCE or DERIVED and an id")
                    try:
                        pid = str(uuid.UUID(str(par.get("id"))))
                    except ValueError as e:
                        raise NotVisible() from e
                    if par["type"] == "EVIDENCE":
                        row = t.one("SELECT evidence_sha256 AS sha FROM vt.forensic_scope_item WHERE examination_id = $1 "
                                    "AND evidence_id = $2", examination_id, pid)
                    else:
                        row = t.one("SELECT sha256 AS sha FROM vt.derived_artifact WHERE derived_id = $1 "
                                    "AND examination_id = $2", pid, examination_id)
                    if row is None:
                        raise NotVisible()
                    observed = par.get("sha256")
                    norm.append({"type": par["type"], "id": pid,
                                 "sha256": observed if isinstance(observed, str) and len(observed) == 64
                                 else bytes(row["sha"]).hex()})
                did = self._store_derived(t, p, ex, None, norm, data, media_type.strip().lower(),
                                          transformation.strip(), tool_name, tool_version, purpose.strip(),
                                          correlation_id)
                audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="forensic.derived",
                             resource_type="derived_artifact", resource_id=did, outcome="SUCCESS",
                             correlation_id=correlation_id,
                             detail={"examination_id": examination_id, "parents": norm,
                                     "sha256": hashlib.sha256(data).hexdigest()})
                return self._derived_view(t, did)
        except _Denied as d:
            self._deny(p, "forensic.derived", d, correlation_id)

    # ------------------------------------------------------------------ findings and timeline
    def add_finding(self, p, examination_id: str, *, statement: str, uncertainty: str, supporting_refs: list,
                    interval_ms=None, supersedes: str | None = None, correlation_id: str) -> dict:
        if not isinstance(statement, str) or not 1 <= len(statement.strip()) <= 4000:
            raise BadRequest("statement of 1 to 4000 characters is required")
        if not isinstance(uncertainty, str) or not 1 <= len(uncertainty.strip()) <= 2000:
            raise BadRequest("an explicit uncertainty statement is required")
        if not isinstance(supporting_refs, list) or not 1 <= len(supporting_refs) <= 64:
            raise BadRequest("between 1 and 64 supporting references are required")
        iv = _interval(interval_ms)
        try:
            with self.db.tenant_tx(p.tenant_id) as t:
                ex = self._exam(t, p, examination_id, write=True, lock=True)
                if ex["status"] not in ("RUNNING", "PAUSED", "COMPLETED"):
                    raise _Denied(StateNotReady("findings are recorded on an active or completed examination"),
                                  "NOT_ACTIVE", "forensic_examination", examination_id)
                refs = []
                for r in supporting_refs:
                    kind, _, rid = str(r).partition(":")
                    try:
                        rid = str(uuid.UUID(rid))
                    except ValueError as e:
                        raise BadRequest(f"unsupported reference {r!r}") from e
                    q = {"observation": "SELECT 1 AS x FROM vt.forensic_observation o JOIN vt.forensic_run r USING "
                                        "(run_id) WHERE o.observation_id = $1 AND r.examination_id = $2",
                         "evidence": "SELECT 1 AS x FROM vt.forensic_scope_item WHERE evidence_id = $1 "
                                     "AND examination_id = $2",
                         "derived": "SELECT 1 AS x FROM vt.derived_artifact WHERE derived_id = $1 AND examination_id = $2",
                         "run": "SELECT 1 AS x FROM vt.forensic_run WHERE run_id = $1 AND examination_id = $2"}.get(kind)
                    if q is None:
                        raise BadRequest(f"unsupported reference kind {kind!r}")
                    if t.one(q, rid, examination_id) is None:
                        raise NotVisible()
                    refs.append(f"{kind}:{rid}")
                if supersedes:
                    try:
                        uuid.UUID(str(supersedes))
                    except ValueError as e:
                        raise NotVisible() from e
                    prev = t.one("SELECT lineage_id, revision FROM vt.forensic_finding WHERE finding_id = $1 "
                                 "AND examination_id = $2", supersedes, examination_id)
                    if prev is None:
                        raise NotVisible()
                    latest = t.one("SELECT max(revision) AS r FROM vt.forensic_finding WHERE lineage_id = $1",
                                   prev["lineage_id"])["r"]
                    if latest != prev["revision"]:
                        raise _Denied(Conflict("a newer revision of this finding exists"), "STALE_FINDING",
                                      "forensic_finding", supersedes)
                    lineage, revision = str(prev["lineage_id"]), prev["revision"] + 1
                else:
                    lineage, revision = str(uuid.uuid4()), 1
                fid = str(uuid.uuid4())
                t.run("INSERT INTO vt.forensic_finding (finding_id, tenant_id, examination_id, lineage_id, revision, "
                      "statement, basis, supporting_refs, uncertainty, interval_lo_ms, interval_hi_ms, asserted_by, "
                      "correlation_id) VALUES ($1,$2,$3,$4,$5,$6,'EXAMINER_ASSERTION',$7,$8,$9,$10,$11,$12)", fid,
                      p.tenant_id, examination_id, lineage, revision, statement.strip(), sorted(set(refs)),
                      uncertainty.strip(), iv[0] if iv else None, iv[1] if iv else None, p.principal_id,
                      correlation_id)
                audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="forensic.finding",
                             resource_type="forensic_finding", resource_id=fid, outcome="SUCCESS",
                             correlation_id=correlation_id,
                             detail={"examination_id": examination_id, "lineage_id": lineage, "revision": revision,
                                     "statement_sha256": hashlib.sha256(statement.strip().encode()).hexdigest()})
                return self._finding_view(t.one("SELECT * FROM vt.forensic_finding WHERE finding_id = $1", fid))
        except _Denied as d:
            self._deny(p, "forensic.finding", d, correlation_id)

    @staticmethod
    def _finding_view(r: dict) -> dict:
        return {"finding_id": str(r["finding_id"]), "lineage_id": str(r["lineage_id"]), "revision": r["revision"],
                "statement": r["statement"], "basis": r["basis"], "support_status": "DECLARED",
                "verification": "NOT_VERIFIED: an examiner assertion; supporting references are listed, not proven",
                "supporting_refs": r["supporting_refs"], "uncertainty": r["uncertainty"],
                "interval_ms": [r["interval_lo_ms"], r["interval_hi_ms"]] if r["interval_lo_ms"] is not None else None,
                "asserted_by": str(r["asserted_by"]), "asserted_at": r["asserted_at"]}

    def _timeline_entries(self, t, examination_id: str) -> list[dict]:
        entries = []
        for r in t.q("SELECT o.observation_id, o.evidence_id, o.kind, o.outcome, o.interval_lo_ms, o.interval_hi_ms, "
                     "o.clock_source, o.value, r.run_version FROM vt.forensic_observation o JOIN vt.forensic_run r "
                     "USING (run_id) WHERE r.examination_id = $1 AND o.interval_lo_ms IS NOT NULL AND r.run_version = "
                     "(SELECT max(run_version) FROM vt.forensic_run WHERE examination_id = $1 AND reproduction_of IS NULL) "
                     "ORDER BY o.ordinal", examination_id):
            entries.append({"ref": f"observation:{r['observation_id']}", "kind": r["kind"],
                            "evidence_id": str(r["evidence_id"]), "interval_ms": [r["interval_lo_ms"],
                                                                                  r["interval_hi_ms"]],
                            "clock_source": r["clock_source"], "outcome": r["outcome"], "basis": "TOOL_OBSERVATION"})
        for r in t.q("SELECT DISTINCT ON (lineage_id) * FROM vt.forensic_finding WHERE examination_id = $1 "
                     "AND interval_lo_ms IS NOT NULL ORDER BY lineage_id, revision DESC", examination_id):
            entries.append({"ref": f"finding:{r['finding_id']}", "kind": "FINDING", "evidence_id": None,
                            "interval_ms": [r["interval_lo_ms"], r["interval_hi_ms"]],
                            "clock_source": "examiner-asserted", "outcome": "DECLARED", "basis": "EXAMINER_ASSERTION"})
        for r in t.q("SELECT a.action_id, a.evidence_id, a.action_kind, a.recorded_at FROM vt.custody_action a JOIN "
                     "vt.forensic_scope_item s ON s.evidence_id = a.evidence_id AND s.examination_id = $1 "
                     "WHERE a.recorded_at IS NOT NULL", examination_id):
            ms = to_ms(r["recorded_at"])
            entries.append({"ref": f"custody_action:{r['action_id']}", "kind": f"CUSTODY_{r['action_kind']}",
                            "evidence_id": str(r["evidence_id"]), "interval_ms": [ms, ms],
                            "clock_source": "server-utc-custody-record", "outcome": "RECORDED",
                            "basis": "CUSTODY_RECORD"})
        entries.sort(key=lambda e: (e["interval_ms"][0], e["interval_ms"][1], e["ref"]))
        return entries

    def timeline(self, p, examination_id: str, *, publish: bool, correlation_id: str) -> dict:
        """Order only what known intervals permit (Engine G Interval.definitely_before); overlapping pairs stay
        unresolved; incompatible claims stay as conflicts with their sources (US-M09-002)."""
        op = "forensic.timeline_publish" if publish else "forensic.timeline_read"
        try:
            with self.db.tenant_tx(p.tenant_id) as t:
                ex = self._exam(t, p, examination_id, write=False, lock=publish)
                if publish and not (permissions.allowed(p.roles, "forensic.adjudicate") and
                                    self._assigned(t, examination_id, p.principal_id)):
                    raise _Denied(NotVisible(), "NOT_ASSIGNED_ADJUDICATOR", "forensic_examination", examination_id)
                entries = self._timeline_entries(t, examination_id)
                ivs = [Interval(*e["interval_ms"]) for e in entries]
                ordered, unresolved = [], []
                for i in range(len(entries)):
                    for j in range(i + 1, len(entries)):
                        if ivs[i].definitely_before(ivs[j]):
                            ordered.append([entries[i]["ref"], entries[j]["ref"]])
                        elif ivs[j].definitely_before(ivs[i]):
                            ordered.append([entries[j]["ref"], entries[i]["ref"]])
                        else:
                            unresolved.append([entries[i]["ref"], entries[j]["ref"]])
                conflicts = self.prov.conflicts_for(t, [e["ref"] for e in entries] +
                                                    [f"evidence:{e['evidence_id']}" for e in entries if e["evidence_id"]])
                content = {"schema": "veritrace.forensic-timeline/v1", "examination_id": examination_id,
                           "entries": entries, "definite_order": ordered[:5000], "unresolved_pairs": unresolved[:5000],
                           "pair_lists_truncated": len(ordered) > 5000 or len(unresolved) > 5000,
                           "conflicts": [{"conflict_id": c["conflict_id"], "category": c["category"],
                                          "status": c["status"], "refs": c["refs"]} for c in conflicts],
                           "rule": "a precedes b only if a.hi < b.lo; overlapping intervals are never ordered"}
                content = _jsonable(content)
                digest = _sha(content)
                body = {"content": content, "content_sha256": digest.hex(), "published": False}
                if publish:
                    rev = t.one("SELECT COALESCE(max(revision), 0) + 1 AS r FROM vt.forensic_timeline "
                                "WHERE examination_id = $1", examination_id)["r"]
                    tid = str(uuid.uuid4())
                    t.run("INSERT INTO vt.forensic_timeline (timeline_id, tenant_id, examination_id, revision, content, "
                          "content_sha256, published_by) VALUES ($1,$2,$3,$4,$5,$6,$7)", tid, p.tenant_id,
                          examination_id, rev, content, digest, p.principal_id)
                    audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="forensic.timeline",
                                 resource_type="forensic_timeline", resource_id=tid, outcome="SUCCESS",
                                 correlation_id=correlation_id,
                                 detail={"examination_id": examination_id, "revision": rev,
                                         "content_sha256": digest.hex()})
                    body.update(published=True, timeline_id=tid, revision=rev)
                return body
        except _Denied as d:
            self._deny(p, op, d, correlation_id)

    # ------------------------------------------------------------------ reads and export
    def detail(self, p, examination_id: str, t=None) -> dict:
        if t is None:
            with self.db.tenant_tx(p.tenant_id) as tx:
                return self.detail(p, examination_id, t=tx)
        ex = self._exam(t, p, examination_id, write=False)
        assignments = t.q("SELECT a.principal_id, p.username, a.assigned_by, a.assigned_at, a.revoked_at "
                          "FROM vt.forensic_assignment a JOIN vt.principal p USING (tenant_id, principal_id) "
                          "WHERE a.examination_id = $1 ORDER BY a.assigned_at", examination_id)
        scope = t.q("SELECT evidence_id, evidence_version, evidence_sha256, added_by, added_at FROM vt.forensic_scope_item "
                    "WHERE examination_id = $1 ORDER BY added_at, evidence_id", examination_id)
        runs = t.q("SELECT run_id, run_version, status, recipe_id, tool_version, output_sha256, reproduction_of, "
                   "reproduction_outcome, started_by, completed_at FROM vt.forensic_run WHERE examination_id = $1 "
                   "ORDER BY run_version", examination_id)
        findings = t.q("SELECT * FROM vt.forensic_finding WHERE examination_id = $1 ORDER BY asserted_at", examination_id)
        derived = t.q("SELECT derived_id FROM vt.derived_artifact WHERE examination_id = $1 ORDER BY created_at",
                      examination_id)
        history = t.q("SELECT revision, from_status, to_status, actor_id, reason, occurred_at FROM "
                      "vt.forensic_status_event WHERE examination_id = $1 ORDER BY revision", examination_id)
        timelines = t.q("SELECT timeline_id, revision, content_sha256, published_by, published_at FROM "
                        "vt.forensic_timeline WHERE examination_id = $1 ORDER BY revision", examination_id)
        return _jsonable({
            "examination_id": str(ex["examination_id"]), "title": ex["title"], "purpose": ex["purpose"],
            "status": ex["status"], "revision": ex["revision"], "created_by": str(ex["created_by"]),
            "created_at": ex["created_at"],
            "assignments": [{"principal_id": str(a["principal_id"]), "username": a["username"],
                             "assigned_by": str(a["assigned_by"]), "assigned_at": a["assigned_at"],
                             "active": a["revoked_at"] is None, "revoked_at": a["revoked_at"]} for a in assignments],
            "evidence_scope": [{"evidence_id": str(s["evidence_id"]), "version": s["evidence_version"],
                                "sha256_fixed": bytes(s["evidence_sha256"]).hex(), "added_at": s["added_at"]}
                               for s in scope],
            "runs": [dict(r, output_sha256=bytes(r["output_sha256"]).hex() if r["output_sha256"] else None)
                     for r in runs],
            "findings": [self._finding_view(f) for f in findings],
            "derived_artifacts": [self._derived_view(t, str(d["derived_id"])) for d in derived],
            "timelines": [dict(x, content_sha256=bytes(x["content_sha256"]).hex()) for x in timelines],
            "lifecycle_history": history, "disclaimer": DISCLAIMER,
        })

    def list(self, p, *, evidence_id: str | None = None) -> list[dict]:
        with self.db.tenant_tx(p.tenant_id) as t:
            sees_all = permissions.allowed(p.roles, "forensic.review") or permissions.allowed(p.roles,
                                                                                               "forensic.read_any")
            rows = t.q("SELECT e.examination_id, e.title, e.status, e.revision, e.created_at, "
                       "(SELECT count(*) FROM vt.forensic_scope_item s WHERE s.examination_id = e.examination_id) AS "
                       "evidence_count, (SELECT count(*) FROM vt.forensic_run r WHERE r.examination_id = e.examination_id) "
                       "AS run_count FROM vt.forensic_examination e WHERE ($1 OR EXISTS (SELECT 1 FROM "
                       "vt.forensic_assignment a WHERE a.examination_id = e.examination_id AND a.principal_id = $2 "
                       "AND a.revoked_at IS NULL)) AND ($3::uuid IS NULL OR EXISTS (SELECT 1 FROM "
                       "vt.forensic_scope_item s WHERE s.examination_id = e.examination_id AND s.evidence_id = $3)) "
                       "ORDER BY e.created_at DESC, e.examination_id DESC LIMIT 200",
                       sees_all, p.principal_id, evidence_id)
        return _jsonable(rows)

    def run_detail(self, p, examination_id: str, run_id: str) -> dict:
        try:
            uuid.UUID(str(run_id))
        except ValueError as e:
            raise NotVisible() from e
        with self.db.tenant_tx(p.tenant_id) as t:
            self._exam(t, p, examination_id, write=False)
            r = t.one("SELECT * FROM vt.forensic_run WHERE run_id = $1 AND examination_id = $2", run_id, examination_id)
            if r is None:
                raise NotVisible()
            obs = t.q("SELECT observation_id, evidence_id, ordinal, kind, outcome, value, interval_lo_ms, "
                      "interval_hi_ms, clock_source FROM vt.forensic_observation WHERE run_id = $1 ORDER BY ordinal",
                      run_id)
            derived = t.q("SELECT derived_id FROM vt.derived_artifact WHERE run_id = $1", run_id)
            conflicts = self.prov.conflicts_for(t, [f"run:{run_id}"])
        return _jsonable({
            "run_id": str(r["run_id"]), "examination_id": examination_id, "run_version": r["run_version"],
            "status": r["status"], "tool": {"name": r["tool_name"], "version": r["tool_version"]},
            "recipe": {"id": r["recipe_id"], "sha256": bytes(r["recipe_sha256"]).hex()}, "inputs": r["inputs"],
            "output_sha256": bytes(r["output_sha256"]).hex() if r["output_sha256"] else None,
            "reproduction_of": r["reproduction_of"], "reproduction_outcome": r["reproduction_outcome"],
            "started_by": str(r["started_by"]), "started_at": r["started_at"], "completed_at": r["completed_at"],
            "observations": [{"observation_id": str(o["observation_id"]), "evidence_id": str(o["evidence_id"]),
                              "ordinal": o["ordinal"], "kind": o["kind"], "outcome": o["outcome"],
                              "value": o["value"], "clock_source": o["clock_source"],
                              "interval_ms": [o["interval_lo_ms"], o["interval_hi_ms"]]
                              if o["interval_lo_ms"] is not None else None, "basis": "TOOL_OBSERVATION"} for o in obs],
            "report_derived_ids": [str(d["derived_id"]) for d in derived], "conflicts": conflicts})

    def _derived_view(self, t, derived_id: str) -> dict:
        d = t.one("SELECT * FROM vt.derived_artifact WHERE derived_id = $1", derived_id)
        node = self.prov.find_node(t, "DERIVED", derived_id, 1)
        return _jsonable({"derived_id": str(d["derived_id"]), "version": d["derived_version"],
                          "examination_id": str(d["examination_id"]), "run_id": d["run_id"], "parents": d["parents"],
                          "transformation": d["transformation"], "tool": {"name": d["tool_name"],
                                                                          "version": d["tool_version"]},
                          "purpose": d["purpose"], "media_type": d["media_type"], "sha256": bytes(d["sha256"]).hex(),
                          "size_bytes": d["size_bytes"], "created_by": str(d["created_by"]),
                          "created_at": d["created_at"], "provenance_node_id": node,
                          "relation_to_original": "separate derived revision; the original bytes are unchanged"})

    def derived_content(self, p, derived_id: str, *, correlation_id: str) -> tuple[bytes, dict]:
        try:
            uuid.UUID(str(derived_id))
        except ValueError as e:
            raise NotVisible() from e
        with self.db.tenant_tx(p.tenant_id) as t:
            d = t.one("SELECT * FROM vt.derived_artifact WHERE derived_id = $1", derived_id)
            if d is None:
                raise NotVisible()
            self._exam(t, p, str(d["examination_id"]), write=False)
            data = self.store.read_verified(d["storage_ref"], p.tenant_id, bytes(d["sha256"]),
                                            expected_size=d["size_bytes"])
            audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="forensic.derived_read",
                         resource_type="derived_artifact", resource_id=derived_id, outcome="SUCCESS",
                         correlation_id=correlation_id, detail={"sha256": bytes(d["sha256"]).hex()})
        return data, {"sha256": bytes(d["sha256"]).hex(), "media_type": d["media_type"]}

    def export(self, p, examination_id: str, *, correlation_id: str) -> dict:
        """Controlled export: an audited, digest-bound report projection (no raw original bytes)."""
        detail = self.detail(p, examination_id)
        with self.db.tenant_tx(p.tenant_id) as t:
            runs = []
            for r in detail["runs"]:
                runs.append(self.run_detail(p, examination_id, r["run_id"]))
            custody = []
            for s in detail["evidence_scope"]:
                custody.append({"evidence_id": s["evidence_id"], "actions": _jsonable(t.q(
                    "SELECT action_id, action_kind, state, predecessor_id, requested_by, recipient_id, recorded_by, "
                    "recorded_at FROM vt.custody_action WHERE evidence_id = $1 ORDER BY proposed_at, action_id",
                    s["evidence_id"]))})
            body = {"schema": "veritrace.forensic-examination-export/v1", "examination": detail, "runs": runs,
                    "custody": custody, "exported_by": p.principal_id,
                    "contains_original_bytes": False, "disclaimer": DISCLAIMER}
            body = _jsonable(body)
            digest = _sha(body).hex()
            audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="forensic.export",
                         resource_type="forensic_examination", resource_id=examination_id, outcome="SUCCESS",
                         correlation_id=correlation_id, detail={"export_sha256": digest})
        return {"export": body, "export_sha256": digest}

    def history(self, p, examination_id: str) -> list[dict]:
        with self.db.tenant_tx(p.tenant_id) as t:
            self._exam(t, p, examination_id, write=False)
            ids = [examination_id] + [str(r["run_id"]) for r in t.q(
                "SELECT run_id FROM vt.forensic_run WHERE examination_id = $1", examination_id)] + \
                [str(r["finding_id"]) for r in t.q("SELECT finding_id FROM vt.forensic_finding WHERE examination_id = $1",
                                                   examination_id)] + \
                [str(r["derived_id"]) for r in t.q("SELECT derived_id FROM vt.derived_artifact WHERE examination_id = $1",
                                                   examination_id)]
            rows = t.q("SELECT seq, occurred_at, principal_id, action, resource_type, resource_id, outcome, correlation_id, "
                       "detail FROM vt.audit WHERE resource_id = ANY($1::text[]) ORDER BY seq", tuple(ids))
        return _jsonable(rows)
