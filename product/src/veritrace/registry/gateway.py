"""Secure Registry gateway: SM-04 commitment requests and SM-05 reconciliation.

Compensating controls for the P04.03L upstream defects (D-3 posture: gateway controls):

1. A Registry 2xx is never a commitment. After every write VERITRACE independently reads
   chain id, contract code, totalVersions and every getChecksum(i) at a pinned block, and
   classifies the result (D-REG-01).
2. Versions are bound by checksum lookup and uniqueness, never ``version - 1`` (D-REG-02).
3. One serialized writer per signer scope (PostgreSQL session advisory lock + process
   lock), with a durable intent and DISPATCHING attempt committed before any network call
   (D-REG-03, D-REG-06).
4. Strict admission: object root, exact JCS bytes, no BOM, no duplicates, bounded (D-REG-04/08).
5. The Registry is reachable only through this gateway; no product route forwards writes (D-REG-05).
6. Every intent carries ``veritrace_intent`` so an uncertain create can be located by
   read-only lookup during reconciliation; absence never proves non-execution.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import json
import threading
import uuid
from urllib.parse import quote

from veritrace_math import jcs
from veritrace_verify import tar_profiles

from .. import audit
from .. import permissions
from ..config import Settings
from ..db.pool import Database
from ..errors import BadRequest, Conflict, NotVisible, StateNotReady
from . import assurance as A
from . import binding as B
from . import commitment as C
from .transport import Rpc, RpcUnavailable, fetch_raw, http_request, read_only

EVIDENCE_PROFILE = "veritrace.evidence-manifest"
BATCH_PROFILE = "veritrace.merkle-evidence-batch"
PROFILE_SUBJECT_NAMESPACE = uuid.UUID("5d1b0d1e-6a39-5b1e-9a4f-7e2a0c3b9f11")  # uuid5 namespace for profile subjects
TERMINAL = {"VERIFIED", "REJECTED", "INVALID"}
MAX_CHAIN_VERSIONS = 4096

_process_writer_lock = threading.Lock()


def _ci(d: dict, key: str):
    for k, v in d.items():
        if k.lower() == key.lower():
            return v
    return None


class RegistryGateway:
    def __init__(self, db: Database, settings: Settings):
        self.db = db
        self.s = settings

    # ------------------------------------------------------------------ intent creation
    def _payload(self, profile: str, fields: dict, intent_id: str, t=None) -> bytes:
        body = {"profile": profile, "profile_version": "1", **fields, "veritrace_intent": intent_id}
        tar = self._verified_profile_tar(t, profile) if t is not None else None
        if tar:
            # G p.1: the record points to the profile TAR that describes its type (DCAP.Web: @context + @type).
            body["@context"], body["@type"] = tar, tar_profiles.record_type(profile)
        payload = jcs.canonicalize_value(body)
        C.admit(payload)
        return payload

    # ------------------------------------------------------------------ TAR Profiles
    @staticmethod
    def profile_subject_id(name: str) -> str:
        return str(uuid.uuid5(PROFILE_SUBJECT_NAMESPACE, name))

    def _verified_profile_tar(self, t, name: str) -> str | None:
        """The tenant's own VERIFIED profile TAR for ``name``. Never another tenant's (RLS) and never an
        unverified one: a record must not point to a profile whose existence on the chain is unconfirmed."""
        row = t.one("SELECT tar_id FROM vt.reg_intent WHERE subject_type = 'TAR_PROFILE' AND subject_id = $1 "
                    "AND state = 'VERIFIED' AND tar_id IS NOT NULL", self.profile_subject_id(name))
        return row["tar_id"] if row else None

    def request_profile_registration(self, principal, name: str, *, correlation_id: str) -> dict:
        """Register one canonical VERITRACE profile document as a TAR (idempotent per tenant and profile)."""
        permissions.require(principal.roles, "registry.request")
        if name not in tar_profiles.PROFILE_NAMES:
            raise BadRequest("unknown TAR profile", detail={"known": list(tar_profiles.PROFILE_NAMES)})
        subject = self.profile_subject_id(name)
        with self.db.tenant_tx(principal.tenant_id) as t:
            existing = t.one("SELECT * FROM vt.reg_intent WHERE subject_type = 'TAR_PROFILE' AND subject_id = $1",
                             subject)
            if existing:
                return self._intent_view(existing)
            intent_id = str(uuid.uuid4())
            payload = jcs.canonicalize_value({**tar_profiles.document(name), "veritrace_intent": intent_id})
            C.admit(payload)
            intent = self._insert_intent(t, principal.tenant_id, intent_id, "TAR_PROFILE", subject, name, payload,
                                         principal.principal_id)
            audit.append(t, tenant_id=principal.tenant_id, principal_id=principal.principal_id,
                         action="registry.request", resource_type="reg_intent", resource_id=intent_id,
                         outcome="PENDING", correlation_id=correlation_id,
                         detail={"subject": "TAR_PROFILE", "profile": name,
                                 "document_sha256": tar_profiles.document_sha256(name),
                                 "payload_sha256": intent["payload_sha256"]})
            return intent

    def request_evidence_commitment(self, principal, evidence_id: str, *, correlation_id: str) -> dict:
        with self.db.tenant_tx(principal.tenant_id) as t:
            row = t.one("SELECT e.state, e.media_type, e.size_bytes, m.manifest_id, m.manifest_sha256, m.key_id "
                        "FROM vt.evidence e LEFT JOIN vt.manifest m ON m.evidence_id = e.evidence_id "
                        "WHERE e.evidence_id = $1", evidence_id)
            if row is None:
                raise NotVisible()
            if row["state"] != "PUBLISHED" or row["manifest_id"] is None:
                raise StateNotReady("Evidence must be sealed and published before external registration.")
            existing = t.one("SELECT * FROM vt.reg_intent WHERE subject_type = 'EVIDENCE_MANIFEST' "
                             "AND subject_id = $1", row["manifest_id"])
            if existing:
                return self._intent_view(existing)
            intent_id = str(uuid.uuid4())
            payload = self._payload(EVIDENCE_PROFILE, {
                "manifest_sha256": row["manifest_sha256"].hex(), "digest_alg": "sha-256",
                "media_type": row["media_type"], "size": row["size_bytes"], "signature_ref": row["key_id"]}, intent_id,
                t)
            intent = self._insert_intent(t, principal.tenant_id, intent_id, "EVIDENCE_MANIFEST", row["manifest_id"],
                                         EVIDENCE_PROFILE, payload, principal.principal_id)
            audit.append(t, tenant_id=principal.tenant_id, principal_id=principal.principal_id,
                         action="registry.request", resource_type="reg_intent", resource_id=intent_id,
                         outcome="PENDING", correlation_id=correlation_id,
                         detail={"subject": "EVIDENCE_MANIFEST", "payload_sha256": intent["payload_sha256"]})
            return intent

    def request_batch_commitment(self, tenant_id: str, batch_id: str, *, requested_by: str,
                                 correlation_id: str) -> dict:
        with self.db.tenant_tx(tenant_id) as t:
            b = t.one("SELECT * FROM vt.batch WHERE batch_id = $1", batch_id)
            if b is None or b["state"] not in ("SEALED", "QUEUED", "BLOCKED", "ANCHORED"):
                raise StateNotReady("batch not sealed")
            existing = t.one("SELECT * FROM vt.reg_intent WHERE subject_type = 'MERKLE_BATCH' AND subject_id = $1",
                             batch_id)
            if existing:
                return self._intent_view(existing)
            intent_id = str(uuid.uuid4())
            payload = self._payload(BATCH_PROFILE, {
                "root": b["root"].hex(), "leaf_count": b["size"], "tree_alg": b["tree_alg"],
                "sealed_at": b["sealed_at"].isoformat()}, intent_id, t)
            intent = self._insert_intent(t, tenant_id, intent_id, "MERKLE_BATCH", batch_id, BATCH_PROFILE, payload,
                                         requested_by)
            t.run("UPDATE vt.batch SET state = 'QUEUED' WHERE batch_id = $1", batch_id)
            audit.append(t, tenant_id=tenant_id, principal_id=None, action="registry.request",
                         resource_type="reg_intent", resource_id=intent_id, outcome="PENDING",
                         correlation_id=correlation_id, detail={"subject": "MERKLE_BATCH", "batch_id": batch_id})
            return intent

    def _insert_intent(self, t, tenant_id, intent_id, subject_type, subject_id, profile, payload, requested_by) -> dict:
        t.run("INSERT INTO vt.reg_intent (intent_id, tenant_id, subject_type, subject_id, operation, profile, payload, "
              "payload_sha256, writer_scope, state, requested_by) VALUES ($1,$2,$3,$4,'CREATE',$5,$6,$7,$8,'QUEUED',$9)",
              intent_id, tenant_id, subject_type, subject_id, profile, payload, hashlib.sha256(payload).digest(),
              self.s.registry_writer_scope, requested_by)
        t.run("INSERT INTO vt.work (work_id, tenant_id, kind, subject_id, state) VALUES ($1,$2,'REGISTRY_COMMIT',$3,"
              "'QUEUED')", str(uuid.uuid4()), tenant_id, intent_id)
        return self._intent_view(t.one("SELECT * FROM vt.reg_intent WHERE intent_id = $1", intent_id))

    @staticmethod
    def _intent_view(r: dict) -> dict:
        out = {k: r[k] for k in ("intent_id", "subject_type", "subject_id", "profile", "state", "reason", "tar_id",
                                 "registry_version", "writer_scope", "created_at", "updated_at")}
        out["upstream_kind"] = r.get("upstream_kind", "UNDECLARED")
        # Only a commitment verified against a declared genuine laboratory is a genuine anchor (PUB-01).
        out["evidence_profile"] = r.get("evidence_profile", "MEC03_V0")
        out["genuine_anchor"] = r["state"] == "VERIFIED" and out["upstream_kind"] == "GENUINE_LAB" and \
            out["evidence_profile"] == "MEC04_V1"
        out["payload_sha256"] = r["payload_sha256"].hex()
        out["payload"] = r["payload"].decode("utf-8")
        return out

    # ------------------------------------------------------------------ state helpers
    def _set_intent(self, t, intent_id, state, reason=None, **extra) -> None:
        sets, params = ["state = $2", "reason = $3", "updated_at = now()"], [intent_id, state, reason]
        for col in ("tar_id", "registry_version"):
            if col in extra:
                params.append(extra[col])
                sets.append(f"{col} = ${len(params)}")
        t.run(f"UPDATE vt.reg_intent SET {', '.join(sets)} WHERE intent_id = $1", *params)

    def _attempt(self, t, tenant_id, intent_id, kind, state, **fields) -> str:
        n = t.one("SELECT coalesce(max(attempt_no), 0) + 1 AS n FROM vt.ext_attempt WHERE intent_id = $1",
                  intent_id)["n"]
        attempt_id = str(uuid.uuid4())
        t.run("INSERT INTO vt.ext_attempt (attempt_id, tenant_id, intent_id, attempt_no, kind, state, http_status, "
              "response_body, error, observations, completed_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
              attempt_id, tenant_id, intent_id, n, kind, state, fields.get("http_status"), fields.get("response_body"),
              fields.get("error"), fields.get("observations", {}),
              None if state in ("DISPATCHING", "OPEN", "OBSERVING") else dt.datetime.now(dt.timezone.utc))
        return attempt_id

    def _finish_attempt(self, t, attempt_id, state, **fields) -> None:
        t.run("UPDATE vt.ext_attempt SET state = $2, http_status = $3, response_body = $4, error = $5, "
              "observations = $6, completed_at = now() WHERE attempt_id = $1", attempt_id, state,
              fields.get("http_status"), fields.get("response_body"), fields.get("error"),
              fields.get("observations", {}))

    @contextlib.contextmanager
    def _writer_guard(self):
        """Serialize writes for this signer scope across threads and processes."""
        with _process_writer_lock:
            with self.db.connection() as conn:
                key = f"registry-writer:{self.s.registry_writer_scope}"
                conn.execute("SELECT pg_advisory_lock(hashtextextended($1, 0))", (key,))
                try:
                    yield
                finally:
                    conn.execute("SELECT pg_advisory_unlock(hashtextextended($1, 0))", (key,))

    # ------------------------------------------------------------------ SM-04 processing
    def process_commit(self, tenant_id: str, intent_id: str, *, correlation_id: str) -> tuple[str, str | None]:
        """Returns a work disposition: COMPLETED | RETRY | RECONCILE | HOLD."""
        if not self.s.registry_configured:
            with self.db.tenant_tx(tenant_id) as t:
                self._set_intent(t, intent_id, "BLOCKED", "REGISTRY_NOT_CONFIGURED")
            return "HOLD", "registry gateway not configured"
        with self._writer_guard():
            with self.db.tenant_tx(tenant_id) as t:
                it = t.one("SELECT * FROM vt.reg_intent WHERE intent_id = $1 FOR UPDATE", intent_id)
                if it is None:
                    return "COMPLETED", "intent not visible"
                state = it["state"]
                if state in TERMINAL:
                    return "COMPLETED", state
                if state in ("AMBIGUOUS", "MANUAL_REVIEW"):
                    return "RECONCILE", state
                if state == "LEASED":
                    # Recovery after a crash: a DISPATCHING attempt may or may not have reached the Registry.
                    t.run("UPDATE vt.ext_attempt SET state = 'UNCERTAIN', error = 'process interrupted during dispatch',"
                          " completed_at = now() WHERE intent_id = $1 AND state = 'DISPATCHING'", intent_id)
                    self._set_intent(t, intent_id, "AMBIGUOUS", "DISPATCH_INTERRUPTED")
                    audit.append(t, tenant_id=tenant_id, principal_id=None, action="registry.recover",
                                 resource_type="reg_intent", resource_id=intent_id, outcome="PENDING",
                                 correlation_id=correlation_id, detail={"reason": "DISPATCH_INTERRUPTED"})
                    return "RECONCILE", "dispatch interrupted"
                if state != "SUBMITTED":
                    self._set_intent(t, intent_id, "LEASED", None)
                    t.run("UPDATE vt.reg_intent SET upstream_kind = $2 WHERE intent_id = $1", intent_id,
                          self.s.upstream_kind)
                    attempt_id = self._attempt(t, tenant_id, intent_id, "DISPATCH", "DISPATCHING")
                payload = it["payload"]
            if state == "SUBMITTED":
                return self._observe_and_record(tenant_id, intent_id, correlation_id=correlation_id)
            ex = http_request(self.s.registry_base_url, "POST", "/api/v1/TAR", payload,
                              content_type="application/json", timeout=self.s.registry_timeout_seconds)
            with self.db.tenant_tx(tenant_id) as t:
                obs = {"outcome": ex.outcome, "elapsed_ms": round(ex.elapsed_ms, 1)}
                if ex.outcome == "NOT_SENT":
                    self._finish_attempt(t, attempt_id, "NOT_SENT", error=ex.error, observations=obs)
                    self._set_intent(t, intent_id, "BLOCKED", "REGISTRY_UNREACHABLE_NOT_SENT")
                    self._audit(t, tenant_id, intent_id, "FAILED", correlation_id, {"reason": "REGISTRY_UNREACHABLE"})
                    return "RETRY", "registry unreachable (request not sent)"
                if ex.outcome == "UNCERTAIN":
                    self._finish_attempt(t, attempt_id, "UNCERTAIN", error=ex.error, observations=obs)
                    self._set_intent(t, intent_id, "AMBIGUOUS", "DISPATCH_OUTCOME_UNKNOWN")
                    self._audit(t, tenant_id, intent_id, "PENDING", correlation_id, {"reason": "DISPATCH_OUTCOME_UNKNOWN"})
                    return "RECONCILE", "dispatch outcome unknown"
                self._finish_attempt(t, attempt_id, "RESPONDED", http_status=ex.status, response_body=ex.body,
                                     observations=obs)
                if ex.status in (200, 201):
                    try:
                        env = json.loads(ex.body)
                        tar_id, version = _ci(env, "id"), int(_ci(env, "version"))
                        chain_id, _ = C.parse_tar_id(tar_id)
                    except (ValueError, TypeError, AttributeError):
                        self._set_intent(t, intent_id, "AMBIGUOUS", "UNPARSEABLE_SUCCESS_RESPONSE")
                        return "RECONCILE", "unparseable success response"
                    if chain_id != self.s.chain_id:
                        self._set_intent(t, intent_id, "INVALID", "TAR_ON_UNEXPECTED_CHAIN", tar_id=tar_id,
                                         registry_version=version)
                        self._audit(t, tenant_id, intent_id, "FAILED", correlation_id, {"reason": "WRONG_CHAIN"})
                        return "COMPLETED", "wrong chain"
                    self._set_intent(t, intent_id, "SUBMITTED", "REGISTRY_ACKNOWLEDGED_UNVERIFIED", tar_id=tar_id,
                                     registry_version=version)
                elif ex.status in (400, 404, 413, 415):
                    self._set_intent(t, intent_id, "REJECTED", f"REGISTRY_REJECTED_HTTP_{ex.status}")
                    self._audit(t, tenant_id, intent_id, "FAILED", correlation_id, {"http_status": ex.status})
                    return "COMPLETED", f"rejected {ex.status}"
                else:
                    self._set_intent(t, intent_id, "AMBIGUOUS", f"REGISTRY_HTTP_{ex.status}")
                    self._audit(t, tenant_id, intent_id, "PENDING", correlation_id, {"http_status": ex.status})
                    return "RECONCILE", f"http {ex.status}"
        return self._observe_and_record(tenant_id, intent_id, correlation_id=correlation_id)

    def _audit(self, t, tenant_id, intent_id, outcome, correlation_id, detail):
        audit.append(t, tenant_id=tenant_id, principal_id=None, action="registry.commit", resource_type="reg_intent",
                     resource_id=str(intent_id), outcome=outcome, correlation_id=correlation_id, detail=detail)

    # ------------------------------------------------------------------ independent observation
    def _registry_crosscheck(self, tar_id: str, registry_version: int, payload: bytes, commitment: str,
                             envelope: dict | None) -> dict:
        """Mandatory Registry references (REG07 version raw, REG09 receipt, REG10 receipt raw). Never fabricated."""
        out: dict = {"outcome": "MATCH", "problems": [], "test_double_observed": False}

        def get(path: str):
            ex = http_request(self.s.registry_base_url, "GET", path, timeout=self.s.registry_timeout_seconds)
            if ex.headers and ex.headers.get("x-test-double"):
                out["test_double_observed"] = True
            return ex

        def raw(path: str):
            r = fetch_raw(self.s.registry_base_url, path, timeout=self.s.registry_timeout_seconds)
            if r.test_double:
                out["test_double_observed"] = True
            out.setdefault("raw_routes", []).append({"route": path.split("/api/v1/TAR/")[-1].split("/")[0] + "/raw",
                                                     "accept": "text/plain", "status": r.status,
                                                     "http_status": r.http_status, "content_type": r.content_type,
                                                     "sha256": hashlib.sha256(r.body).hexdigest() if r.body else None,
                                                     "bytes": len(r.body), "detail": r.detail})
            return r

        def fail(kind: str, detail) -> None:
            out["problems"].append({"kind": kind, "detail": detail})
            rank = {"MATCH": 0, "UNAVAILABLE": 1, "UNSUPPORTED": 2, "MISSING_REFERENCE": 3, "MISMATCH": 4}
            if rank[kind] > rank[out["outcome"]]:
                out["outcome"] = kind
        if registry_version != 1:
            fail("MISMATCH", {"reason": "a CREATE must be Registry version 1", "registry_version": registry_version})
        history = []
        bound = min(registry_version, self.s.registry_history_bound)
        for v in range(1, bound + 1):
            r = raw(f"/api/v1/TAR/version/raw/{quote(tar_id, safe='')}:{v}")
            if r.status == "UNSUPPORTED_REPRESENTATION":
                fail("UNSUPPORTED", {"route": "version/raw", "version": v, "content_type": r.content_type,
                                     "reason": r.detail})
                history = None
                break
            if r.status != "OK":
                fail("UNAVAILABLE", {"route": "version/raw", "version": v, "status": r.status,
                                     "http_status": r.http_status})
                history = None
                break
            # Exact bytes: the Registry returns the stored root-element text, and admitted payloads carry no
            # outer whitespace, so no trimming, unquoting or normalization is applied (P04.03L lexical rule).
            history.append(hashlib.sha256(r.body).hexdigest())
            if v == registry_version:
                out["version_raw_matches_payload"] = r.body == payload
                if not out["version_raw_matches_payload"]:
                    fail("MISMATCH", {"route": "version/raw", "reason": "bytes differ from submitted payload",
                                      "observed_sha256": hashlib.sha256(r.body).hexdigest(),
                                      "expected_sha256": commitment})
        if registry_version > bound:
            fail("UNAVAILABLE", {"reason": "Registry history beyond configured bound"})
        out["history_sha256"] = history
        if history is not None and history.count(commitment) != 1:
            fail("MISMATCH" if history.count(commitment) == 0 else "UNAVAILABLE",
                 {"reason": "commitment not unique in Registry history", "occurrences": history.count(commitment)})
        receipt_id = _ci(envelope, "receipt") if isinstance(envelope, dict) else None
        out["receipt_id"] = receipt_id
        if isinstance(envelope, dict):
            reported = C.parse_registry_checksum(_ci(envelope, "checksum"))
            if _ci(envelope, "id") != tar_id or _ci(envelope, "version") != registry_version or reported != commitment:
                fail("MISMATCH", {"route": "write response", "reason": "envelope identity, version or checksum differs"})
        if not isinstance(receipt_id, str) or len(receipt_id) != 36:
            fail("MISSING_REFERENCE", {"reason": "no Registry receipt reference recorded"})
            return out
        ex = get(f"/api/v1/TAR/receipt/{receipt_id}")
        if ex.outcome != "RESPONDED" or ex.status != 200:
            fail("UNAVAILABLE" if ex.status != 404 else "MISMATCH",
                 {"route": "receipt", "outcome": ex.outcome, "status": ex.status})
        else:
            try:
                model = json.loads(ex.body)
                same = (_ci(model, "id") == tar_id and _ci(model, "version") == registry_version and
                        C.parse_registry_checksum(_ci(model, "checksum")) == commitment and
                        _ci(model, "receipt") == receipt_id)
            except (ValueError, AttributeError):
                same = False
            out["receipt_route_matches"] = same
            if not same:
                fail("MISMATCH", {"route": "receipt", "reason": "receipt reference resolves to a different record"})
        r = raw(f"/api/v1/TAR/receipt/raw/{receipt_id}")
        if r.status == "UNSUPPORTED_REPRESENTATION":
            fail("UNSUPPORTED", {"route": "receipt/raw", "content_type": r.content_type, "reason": r.detail})
        elif r.status == "NOT_FOUND":
            fail("MISMATCH", {"route": "receipt/raw", "reason": "receipt reference does not resolve"})
        elif r.status != "OK":
            fail("UNAVAILABLE", {"route": "receipt/raw", "status": r.status, "http_status": r.http_status})
        elif r.body != payload:
            fail("MISMATCH", {"route": "receipt/raw", "reason": "bytes differ from submitted payload",
                              "observed_sha256": hashlib.sha256(r.body).hexdigest(), "expected_sha256": commitment})
        return out

    def observe(self, tar_id: str, registry_version: int, payload: bytes,
                registry_checksum: str | None = None, envelope: dict | None = None) -> dict:
        """Read-only, independent MEC04 observation of a CREATE: Registry references plus chain binding."""
        commitment = hashlib.sha256(payload).hexdigest()
        obs: dict = {"tar_id": tar_id, "registry_version": registry_version, "payload_sha256": commitment,
                     "registry_reported_checksum": registry_checksum, "evidence_profile": "MEC04_V1"}
        try:
            chain_id, address = C.parse_tar_id(tar_id)
        except ValueError:
            obs.update(classification=C.WRONG_CHAIN, tar_chain_id=None, contract_address=None,
                       upstream_kind=self.s.upstream_kind)
            return obs
        obs.update(tar_chain_id=chain_id, contract_address=address)
        reg = self._registry_crosscheck(tar_id, registry_version, payload, commitment, envelope)
        obs["registry"] = reg
        rpc = Rpc(self.s.rpc_url, timeout=self.s.rpc_timeout_seconds)
        trust = B.Trust(chain_id=self.s.chain_id, genesis_hash=self.s.genesis_hash,
                        runtime_code_sha256=self.s.expected_tar_code_sha256,
                        creation_code_sha256=self.s.expected_creation_code_sha256,
                        creation_code_length=self.s.creation_code_length, min_confirmations=self.s.min_confirmations)
        binding = B.bind_create(rpc, address=address, commitment=commitment, trust=trust) if chain_id == \
            self.s.chain_id else B.Binding(classification=B.WRONG_CHAIN)
        obs["binding"] = {"classification": binding.classification, "checks": binding.checks,
                          "evidence": binding.evidence}
        ev = binding.evidence
        obs.update(block_number=ev.get("block_number"), block_hash=ev.get("block_hash"),
                   code_sha256=ev.get("code_sha256"), code_size=ev.get("code_size"), chain_index=ev.get("chain_index"))
        bc = binding.classification
        if reg["outcome"] == "MISMATCH":
            outcome = C.REGISTRY_MISMATCH
        elif bc == B.MISSING_COMMITMENT_EVENT:
            outcome = C.ON_CHAIN_MISMATCH  # Registry acknowledged; no commitment event (D-REG-01 analogue)
        elif bc in B.INVALID:
            outcome = bc
        elif bc == B.UNPINNED:
            outcome, obs["contract_identity"] = C.INDETERMINATE, "UNPINNED"
        elif bc == B.REPEATED_CHECKSUM:
            outcome, obs["contract_identity"] = C.INDETERMINATE, "NON_UNIQUE"
        elif bc in B.RETRYABLE:
            outcome = bc
        elif reg["outcome"] == "UNSUPPORTED":
            outcome = C.REGISTRY_REPRESENTATION_UNSUPPORTED  # never INVALID, never VERIFIED
        elif reg["outcome"] in ("UNAVAILABLE", "MISSING_REFERENCE"):
            outcome = C.REGISTRY_UNAVAILABLE
        else:
            outcome = C.VERIFIED_INTEGRITY
        if bc == B.BOUND:
            obs["contract_identity"] = "MATCHES_PINNED_CODE"
        # PUB-01: declared versus observed upstream identity.
        observed_double = bool(reg["test_double_observed"] or rpc.test_double_observed)
        obs["test_double_observed"] = observed_double
        obs["declared_upstream_kind"] = self.s.upstream_kind
        obs["upstream_kind"] = "TEST_DOUBLE" if (observed_double or self.s.upstream_kind == "TEST_DOUBLE") \
            else "GENUINE_LAB"
        if observed_double:
            obs["upstream_identity"] = "TEST_DOUBLE_NOT_GENUINE"
        if observed_double and self.s.upstream_kind == "GENUINE_LAB":
            outcome = C.UPSTREAM_IDENTITY_CONFLICT
        obs["verification"] = {"chain_indices": [ev["chain_index"]] if ev.get("chain_index") is not None else []}
        obs["classification"] = outcome
        return obs

    def _observe_and_record(self, tenant_id: str, intent_id: str, *, correlation_id: str,
                            kind: str = "OBSERVE") -> tuple[str, str | None]:
        with self.db.tenant_tx(tenant_id) as t:
            it = t.one("SELECT * FROM vt.reg_intent WHERE intent_id = $1", intent_id)
            budget_used = t.one("SELECT count(*) AS n FROM vt.ext_attempt WHERE intent_id = $1 "
                                "AND kind IN ('OBSERVE','RECONCILE')", intent_id)["n"]
            # The Registry envelope: the write response, or the record located by read-only reconciliation.
            resp = t.one("SELECT response_body FROM vt.ext_attempt WHERE intent_id = $1 AND response_body IS NOT NULL "
                         "AND ((kind = 'DISPATCH' AND state = 'RESPONDED' AND http_status IN (200, 201)) OR "
                         "(kind = 'RECONCILE' AND http_status = 200)) ORDER BY attempt_no DESC LIMIT 1", intent_id)
        reported, envelope = None, None
        if resp and resp["response_body"]:
            try:
                envelope = json.loads(resp["response_body"])
                reported = C.parse_registry_checksum(_ci(envelope, "checksum"))
            except (ValueError, AttributeError):
                envelope, reported = None, None
        obs = self.observe(it["tar_id"], it["registry_version"], it["payload"], reported, envelope)
        cls = obs["classification"]
        exhausted = budget_used + 1 >= self.s.reconcile_max_observations
        with self.db.tenant_tx(tenant_id) as t:
            att_state = {"VERIFIED_INTEGRITY": "RESOLVED_MATCHED_EFFECT"}.get(cls, "INDETERMINATE")
            if cls in C.INVALID_CLASSES:
                att_state = "RESOLVED_INVALID_EFFECT"
            self._attempt(t, tenant_id, intent_id, kind, att_state, observations=_jsonable(obs))
            self._bind(t, tenant_id, intent_id, it, obs)
            t.run("UPDATE vt.reg_intent SET upstream_kind = $2 WHERE intent_id = $1", intent_id, obs["upstream_kind"])
            if cls == C.UPSTREAM_IDENTITY_CONFLICT:
                self._set_intent(t, intent_id, "MANUAL_REVIEW", C.UPSTREAM_IDENTITY_CONFLICT)
                self._audit(t, tenant_id, intent_id, "FAILED", correlation_id, {"classification": cls})
                return "HOLD", cls
            if cls == C.VERIFIED_INTEGRITY:
                self._set_intent(t, intent_id, "VERIFIED", "INDEPENDENTLY_VERIFIED_ON_CHAIN"
                                 if obs["upstream_kind"] == "GENUINE_LAB" else "VERIFIED_AGAINST_TEST_DOUBLE_SIMULATED")
                t.run("UPDATE vt.reg_intent SET evidence_profile = 'MEC04_V1' WHERE intent_id = $1", intent_id)
                if it["subject_type"] == "MERKLE_BATCH":
                    t.run("UPDATE vt.batch SET state = 'ANCHORED' WHERE batch_id = $1", it["subject_id"])
                self._audit(t, tenant_id, intent_id, "SUCCESS", correlation_id,
                            {"classification": cls, "chain_index": obs["verification"]["chain_indices"]})
                self._complete_commit_work(t, intent_id)
                return "COMPLETED", cls
            if cls in C.INVALID_CLASSES:
                self._set_intent(t, intent_id, "INVALID", cls)
                self._audit(t, tenant_id, intent_id, "FAILED", correlation_id, {"classification": cls})
                self._complete_commit_work(t, intent_id)
                return "COMPLETED", cls
            if cls == C.ON_CHAIN_MISMATCH:
                state, reason = ("MANUAL_REVIEW", "REGISTRY_ACK_WITHOUT_CHAIN_COMMITMENT") if exhausted else \
                    ("AMBIGUOUS", "REGISTRY_ACK_WITHOUT_CHAIN_COMMITMENT")
                self._set_intent(t, intent_id, state, reason)
                self._audit(t, tenant_id, intent_id, "PENDING", correlation_id, {"classification": cls})
                return ("HOLD" if exhausted else "RECONCILE"), reason
            if cls in C.RETRYABLE_CLASSES:
                # Missing mandatory evidence never becomes confirmed through timeouts or exhausted retries.
                if exhausted:
                    self._set_intent(t, intent_id, "MANUAL_REVIEW", cls)
                    return "HOLD", cls
                self._set_intent(t, intent_id, it["state"] if it["state"] != "LEASED" else "SUBMITTED", cls)
                return "RETRY", cls
            self._set_intent(t, intent_id, "MANUAL_REVIEW", f"{cls}:{obs.get('contract_identity', 'NON_UNIQUE')}")
            self._audit(t, tenant_id, intent_id, "PENDING", correlation_id, {"classification": cls})
            return "HOLD", cls

    def _complete_commit_work(self, t, intent_id) -> None:
        t.run("UPDATE vt.work SET state = 'COMPLETED', updated_at = now() WHERE subject_id = $1 "
              "AND kind IN ('REGISTRY_COMMIT','REGISTRY_RECONCILE') AND state IN ('RECONCILE','HOLD','RETRY_WAIT',"
              "'QUEUED')", intent_id)

    def _bind(self, t, tenant_id, intent_id, it, obs) -> None:
        cls = obs["classification"]
        status = "VERIFIED" if cls == C.VERIFIED_INTEGRITY else (
            "DISPUTED" if cls in C.INVALID_CLASSES | {C.ON_CHAIN_MISMATCH, C.UPSTREAM_IDENTITY_CONFLICT} else "OBSERVED")
        idx = obs.get("verification", {}).get("chain_indices") or [None]
        ev = (obs.get("binding") or {}).get("evidence", {})
        conf = {C.VERIFIED_INTEGRITY: "CONFIRMED_LAB_POLICY", B.CONFIRMATION_PENDING: "INSUFFICIENT",
                B.REORGANIZED_OR_CONTRADICTORY: "REORGANIZED_OR_CONTRADICTORY",
                B.CHAIN_UNAVAILABLE: "UNAVAILABLE"}.get(cls, "MINED" if ev.get("block_hash") else "PENDING")
        t.run("INSERT INTO vt.ext_bind (bind_id, tenant_id, intent_id, tar_id, registry_version, chain_id, "
              "contract_address, chain_index, block_number, block_hash, code_sha256, status, classification, "
              "upstream_kind, evidence_profile, tx_hash, receipt_status, log_index, genesis_hash, confirmations, "
              "confirmation_status, registry_receipt_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,"
              "'MEC04_V1',$15,$16,$17,$18,$19,$20,$21) "
              "ON CONFLICT (chain_id, contract_address, registry_version, intent_id) DO UPDATE SET "
              "upstream_kind = EXCLUDED.upstream_kind, "
              "status = EXCLUDED.status, classification = EXCLUDED.classification, chain_index = EXCLUDED.chain_index,"
              " block_number = EXCLUDED.block_number, block_hash = EXCLUDED.block_hash, "
              "code_sha256 = EXCLUDED.code_sha256, observed_at = now(), evidence_profile = 'MEC04_V1', "
              "tx_hash = $15, receipt_status = $16, log_index = $17, genesis_hash = $18, confirmations = $19, "
              "confirmation_status = $20, registry_receipt_id = $21",
              str(uuid.uuid4()), tenant_id, intent_id, it["tar_id"], it["registry_version"], obs["tar_chain_id"],
              obs["contract_address"], idx[0] if len(idx) == 1 else None, obs.get("block_number"),
              obs.get("block_hash"), obs.get("code_sha256"), status, _jsonable(obs), obs.get("upstream_kind", "UNDECLARED"),
              ev.get("tx_hash") or None, ev.get("receipt_status"), ev.get("log_index"), ev.get("genesis_hash") or None,
              ev.get("confirmations"), conf, (obs.get("registry") or {}).get("receipt_id"))

    # ------------------------------------------------------------------ SM-05 reconciliation
    def reconcile(self, tenant_id: str, intent_id: str, *, correlation_id: str) -> tuple[str, str | None]:
        if not self.s.registry_configured:
            return "HOLD", "registry gateway not configured"
        with self.db.tenant_tx(tenant_id) as t:
            it = t.one("SELECT * FROM vt.reg_intent WHERE intent_id = $1", intent_id)
        if it is None or it["state"] in TERMINAL:
            return "COMPLETED", None
        if it["tar_id"]:
            return self._observe_and_record(tenant_id, intent_id, correlation_id=correlation_id, kind="RECONCILE")
        # Uncertain create: look for our intent marker with a read-only lookup.
        ex = http_request(self.s.registry_base_url, "POST", "/api/v1/TAR/find",
                          json.dumps({"veritrace_intent": intent_id}).encode(), content_type="application/json",
                          timeout=self.s.registry_timeout_seconds)
        matches: list[dict] = []
        if ex.outcome == "RESPONDED" and ex.status == 200:
            try:
                for env in json.loads(ex.body):
                    data = _ci(env, "data")
                    if isinstance(data, dict) and data.get("veritrace_intent") == intent_id:
                        matches.append(env)
            except (ValueError, TypeError, AttributeError):
                pass
        with self.db.tenant_tx(tenant_id) as t:
            budget_used = t.one("SELECT count(*) AS n FROM vt.ext_attempt WHERE intent_id = $1 "
                                "AND kind IN ('OBSERVE','RECONCILE')", intent_id)["n"]
            exhausted = budget_used + 1 >= self.s.reconcile_max_observations
            obs = {"lookup": ex.outcome, "http_status": ex.status, "matches": len(matches)}
            if len(matches) == 1:
                tar_id, version = _ci(matches[0], "id"), int(_ci(matches[0], "version"))
                self._attempt(t, tenant_id, intent_id, "RECONCILE", "OBSERVING", observations=obs, http_status=200,
                              response_body=json.dumps(matches[0], separators=(",", ":")).encode())
                self._set_intent(t, intent_id, "SUBMITTED", "LOCATED_BY_RECONCILIATION", tar_id=tar_id,
                                 registry_version=version)
            elif len(matches) > 1:
                self._attempt(t, tenant_id, intent_id, "RECONCILE", "MANUAL_REVIEW", observations=obs)
                self._set_intent(t, intent_id, "MANUAL_REVIEW", "DUPLICATE_EXTERNAL_EFFECTS")
                return "HOLD", "duplicate external effects"
            else:
                # Absence or unavailability never proves non-execution (orphan payloads, D-REG-06).
                self._attempt(t, tenant_id, intent_id, "RECONCILE",
                              "MANUAL_REVIEW" if exhausted else "INDETERMINATE", observations=obs)
                if exhausted:
                    self._set_intent(t, intent_id, "MANUAL_REVIEW", "EFFECT_NOT_LOCATED_NONEXECUTION_UNPROVEN")
                    return "HOLD", "effect not located"
                return "RETRY", "effect not located yet"
        return self._observe_and_record(tenant_id, intent_id, correlation_id=correlation_id, kind="RECONCILE")

    # ------------------------------------------------------------------ reads
    def list_intents(self, tenant_id: str) -> list[dict]:
        with self.db.tenant_tx(tenant_id) as t:
            return [self._intent_view(r) for r in t.q("SELECT * FROM vt.reg_intent ORDER BY created_at DESC LIMIT 200")]

    # ------------------------------------------------------------------ MEC04.02 read-only requalification
    REQUALIFIABLE_STATES = ("INVALID",)
    STALE_REQUALIFICATION = dt.timedelta(minutes=10)

    def requalify(self, tenant_id: str, principal_id: str, intent_id: str, *, reason: str,
                  correlation_id: str) -> dict:
        """Re-run every mandatory independent check of an already dispatched CREATE, strictly read-only.

        The terminal intent, its attempts and its bindings are left untouched: the original verdict is the
        historical record. The result is a new linked record in vt.reg_requalification. Nothing here can
        write to the Registry or the chain: the observation runs inside transport.read_only(), the gateway
        dispatch path is never called, and the DISPATCH count is checked before and after."""
        reason = (reason or "").strip()
        if not 10 <= len(reason) <= 2000:
            raise BadRequest("a requalification reason of 10 to 2000 characters is required")
        rid = str(uuid.uuid4())
        with self.db.tenant_tx(tenant_id) as t:
            it = t.one("SELECT * FROM vt.reg_intent WHERE intent_id = $1 FOR UPDATE", intent_id)
            if it is None:
                raise NotVisible()
            if it["state"] not in self.REQUALIFIABLE_STATES:
                raise Conflict(f"only a terminal {'/'.join(self.REQUALIFIABLE_STATES)} intent can be requalified; "
                               f"this intent is {it['state']}")
            if not it["tar_id"] or not it["payload"]:
                raise Conflict("the intent has no Registry record to re-observe")
            t.run("UPDATE vt.reg_requalification SET status = 'ABORTED', completed_at = now() WHERE intent_id = $1 "
                  "AND status = 'RUNNING' AND started_at < now() - $2::interval", intent_id,
                  f"{int(self.STALE_REQUALIFICATION.total_seconds())} seconds")
            if t.one("SELECT 1 AS x FROM vt.reg_requalification WHERE intent_id = $1 AND status = 'RUNNING'",
                     intent_id):
                raise Conflict("a requalification of this intent is already running")
            dispatches = t.one("SELECT count(*) AS n FROM vt.ext_attempt WHERE intent_id = $1 AND kind = 'DISPATCH'",
                               intent_id)["n"]
            resp = t.one("SELECT response_body FROM vt.ext_attempt WHERE intent_id = $1 AND response_body IS NOT NULL "
                         "AND ((kind = 'DISPATCH' AND state = 'RESPONDED' AND http_status IN (200, 201)) OR "
                         "(kind = 'RECONCILE' AND http_status = 200)) ORDER BY attempt_no DESC LIMIT 1", intent_id)
            last = t.one("SELECT attempt_id, observations FROM vt.ext_attempt WHERE intent_id = $1 "
                         "AND kind IN ('OBSERVE','RECONCILE') ORDER BY attempt_no DESC LIMIT 1", intent_id)
            bind = t.one("SELECT tx_hash, genesis_hash FROM vt.ext_bind WHERE intent_id = $1 "
                         "ORDER BY observed_at DESC NULLS LAST LIMIT 1", intent_id)
            envelope = None
            if resp and resp["response_body"]:
                try:
                    envelope = json.loads(resp["response_body"])
                except ValueError:
                    envelope = None
            if not isinstance(envelope, dict):
                raise Conflict("no acknowledged Registry record (write response) is retained for this intent")
            orig_ev = ((last or {}).get("observations") or {}).get("binding", {}).get("evidence", {}) \
                if isinstance((last or {}).get("observations"), dict) else {}
            ref_tx = (bind or {}).get("tx_hash") or orig_ev.get("tx_hash")
            ref_genesis = (bind or {}).get("genesis_hash") or orig_ev.get("genesis_hash")
            ref_receipt = _ci(envelope, "receipt")
            payload_sha = hashlib.sha256(it["payload"]).hexdigest()
            try:
                t.run("INSERT INTO vt.reg_requalification (requalification_id, tenant_id, intent_id, requested_by, "
                      "correlation_id, reason, original_state, original_reason, original_attempt_id, ref_tar_id, "
                      "ref_registry_version, ref_payload_sha256, ref_receipt_id, ref_tx_hash, ref_genesis_hash, "
                      "dispatches_before) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)",
                      rid, tenant_id, intent_id, principal_id, correlation_id, reason, it["state"], it["reason"],
                      (last or {}).get("attempt_id"), it["tar_id"], it["registry_version"], payload_sha,
                      ref_receipt if isinstance(ref_receipt, str) else None, ref_tx, ref_genesis, dispatches)
            except Exception as e:  # unique index: a concurrent requalification won the race
                if "reg_requalification_one_running" in str(e):
                    raise Conflict("a requalification of this intent is already running") from e
                raise
            audit.append(t, tenant_id=tenant_id, principal_id=principal_id, action="registry.requalify",
                         resource_type="reg_intent", resource_id=str(intent_id), outcome="PENDING",
                         correlation_id=correlation_id,
                         detail={"requalification_id": rid, "original_state": it["state"],
                                 "original_reason": it["reason"]})
        outcome, obs = "UNRESOLVED", None
        try:
            with read_only():
                reported = C.parse_registry_checksum(_ci(envelope, "checksum"))
                obs = self.observe(it["tar_id"], it["registry_version"], it["payload"], reported, envelope)
            outcome, conflicts = self._requalification_outcome(obs, it, ref_tx, ref_genesis, ref_receipt)
            obs["reference_conflicts"] = conflicts
        except Exception as e:  # noqa: BLE001 - any failure leaves the outcome UNRESOLVED, never VERIFIED
            obs = {"error": f"{type(e).__name__}: {e}"[:500]}
            outcome = "UNRESOLVED"
        finally:
            with self.db.tenant_tx(tenant_id) as t:
                after = t.one("SELECT count(*) AS n FROM vt.ext_attempt WHERE intent_id = $1 AND kind = 'DISPATCH'",
                              intent_id)["n"]
                if after != dispatches:  # cannot happen through this path; recorded and never counted as success
                    outcome = "UNRESOLVED"
                    obs = dict(obs or {}, dispatch_count_changed={"before": dispatches, "after": after})
                t.run("UPDATE vt.reg_requalification SET status = 'COMPLETED', dispatches_after = $2, "
                      "classification = $3, outcome = $4, observations = $5, completed_at = now() "
                      "WHERE requalification_id = $1", rid, after, (obs or {}).get("classification"), outcome,
                      _jsonable(obs or {}))
                audit.append(t, tenant_id=tenant_id, principal_id=principal_id, action="registry.requalify",
                             resource_type="reg_intent", resource_id=str(intent_id),
                             outcome="SUCCESS" if outcome in ("REQUALIFIED_BOUND", "REQUALIFIED_SIMULATED") else "FAILED",
                             correlation_id=correlation_id,
                             detail={"requalification_id": rid, "outcome": outcome,
                                     "classification": (obs or {}).get("classification"),
                                     "dispatches_before": dispatches, "dispatches_after": after})
        return self.requalification_detail(tenant_id, rid)

    @staticmethod
    def _requalification_outcome(obs: dict, it: dict, ref_tx, ref_genesis, ref_receipt) -> tuple[str, list]:
        ev = (obs.get("binding") or {}).get("evidence") or {}
        conflicts = []
        if obs.get("tar_id") != it["tar_id"] or obs.get("registry_version") != it["registry_version"]:
            conflicts.append("tar_or_version")
        if ref_tx and ev.get("tx_hash") and ev["tx_hash"] != ref_tx:
            conflicts.append("transaction")
        if ref_genesis and ev.get("genesis_hash") and ev["genesis_hash"] != ref_genesis:
            conflicts.append("genesis")
        reg_receipt = (obs.get("registry") or {}).get("receipt_id")
        if ref_receipt and reg_receipt and reg_receipt != ref_receipt:
            conflicts.append("registry_receipt")
        # The upstream identity of the original record is historical: a record committed against one upstream
        # kind is never requalified under another (a double is never promoted to genuine, and vice versa).
        if obs.get("upstream_kind") != (it.get("upstream_kind") or "UNDECLARED"):
            conflicts.append("upstream_kind")
        if conflicts:
            return "REFERENCE_CONFLICT", conflicts
        cls = obs.get("classification")
        if cls == C.VERIFIED_INTEGRITY:
            return ("REQUALIFIED_BOUND" if obs.get("upstream_kind") == "GENUINE_LAB" else "REQUALIFIED_SIMULATED"), []
        if cls in C.INVALID_CLASSES:
            return "STILL_INVALID", []
        return "UNRESOLVED", []

    def requalification_detail(self, tenant_id: str, requalification_id: str) -> dict:
        with self.db.tenant_tx(tenant_id) as t:
            r = t.one("SELECT * FROM vt.reg_requalification WHERE requalification_id = $1", requalification_id)
        if r is None:
            raise NotVisible()
        return _jsonable(r)

    def requalifications(self, t, intent_id: str) -> list[dict]:
        rows = t.q("SELECT requalification_id, status, outcome, classification, reason, requested_by, original_state, "
                   "original_reason, ref_tx_hash, dispatches_before, dispatches_after, started_at, completed_at "
                   "FROM vt.reg_requalification WHERE intent_id = $1 ORDER BY started_at", intent_id)
        return [_jsonable(r) for r in rows]

    def intent_detail(self, tenant_id: str, intent_id: str) -> dict:
        try:
            uuid.UUID(str(intent_id))
        except ValueError as e:
            raise NotVisible() from e
        with self.db.tenant_tx(tenant_id) as t:
            it = t.one("SELECT * FROM vt.reg_intent WHERE intent_id = $1", intent_id)
            if it is None:
                raise NotVisible()
            attempts = t.q("SELECT attempt_no, kind, state, http_status, error, observations, started_at, completed_at,"
                           " response_body FROM vt.ext_attempt WHERE intent_id = $1 ORDER BY attempt_no", intent_id)
            binds = t.q("SELECT tar_id, registry_version, chain_id, contract_address, chain_index, block_number, "
                        "block_hash, code_sha256, status, upstream_kind, evidence_profile, tx_hash, receipt_status, "
                        "log_index, genesis_hash, confirmations, confirmation_status, registry_receipt_id, observed_at "
                        "FROM vt.ext_bind "
                        "WHERE intent_id = $1", intent_id)
            requals = self.requalifications(t, intent_id)
            if it["subject_type"] == "MERKLE_BATCH":
                subject = t.one("SELECT state, root FROM vt.batch WHERE batch_id = $1", it["subject_id"])
            elif it["subject_type"] == "TAR_PROFILE":
                subject = {"profile": it["profile"], "payload": it["payload"]}
            else:
                subject = t.one("SELECT m.manifest_jcs, m.manifest_sha256, m.signature, m.key_id, k.public_key "
                                "FROM vt.manifest m JOIN vt.keyref k USING (key_id) WHERE m.manifest_id = $1",
                                it["subject_id"])
        for a in attempts:
            body = a.pop("response_body")
            a["response_sha256"] = hashlib.sha256(body).hexdigest() if body else None
        view = self._intent_view(it)
        done = [r for r in requals if r["status"] == "COMPLETED"]
        latest = done[-1]["outcome"] if done else None
        if latest in ("REQUALIFIED_BOUND", "REQUALIFIED_SIMULATED") and it["state"] == "INVALID":
            # The terminal verdict is kept; no approved transition exists to change it (MEC04.02).
            product = f"{latest}_ORIGINAL_INVALID_RETAINED"
        else:
            product = it["state"]
        return {**view, "attempts": attempts, "bindings": binds,
                "assurance": A.assess(view, attempts, binds, subject), "requalifications": requals,
                "disposition": {"intent_state": it["state"], "intent_reason": it["reason"],
                                "latest_requalification": latest, "product_disposition": product,
                                "genuine": latest == "REQUALIFIED_BOUND"}}


def _jsonable(obj):
    return json.loads(json.dumps(obj, default=str))
