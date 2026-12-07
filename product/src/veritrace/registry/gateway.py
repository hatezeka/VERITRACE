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

from .. import audit
from ..config import Settings
from ..db.pool import Database
from ..errors import NotVisible, StateNotReady
from . import commitment as C
from .transport import Rpc, RpcUnavailable, http_request

EVIDENCE_PROFILE = "veritrace.evidence-manifest"
BATCH_PROFILE = "veritrace.merkle-evidence-batch"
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
    def _payload(self, profile: str, fields: dict, intent_id: str) -> bytes:
        body = {"profile": profile, "profile_version": "1", **fields, "veritrace_intent": intent_id}
        payload = jcs.canonicalize_value(body)
        C.admit(payload)
        return payload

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
                "media_type": row["media_type"], "size": row["size_bytes"], "signature_ref": row["key_id"]}, intent_id)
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
                "sealed_at": b["sealed_at"].isoformat()}, intent_id)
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
        out["genuine_anchor"] = r["state"] == "VERIFIED" and out["upstream_kind"] == "GENUINE_LAB"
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
    def observe(self, tar_id: str, registry_version: int, payload: bytes,
                registry_checksum: str | None = None) -> dict:
        """Read-only, independent observation of one TAR version. Never writes."""
        obs: dict = {"tar_id": tar_id, "registry_version": registry_version,
                     "registry_reported_checksum": registry_checksum}
        chain_id, address = C.parse_tar_id(tar_id)
        obs.update(tar_chain_id=chain_id, contract_address=address)
        # Registry exact representation for every version up to this one (bounded).
        history, raw_v = [], None
        registry_ok = True
        for v in range(1, min(registry_version, 64) + 1):
            ex = http_request(self.s.registry_base_url, "GET",
                              f"/api/v1/TAR/version/raw/{quote(tar_id, safe='')}:{v}",
                              timeout=self.s.registry_timeout_seconds)
            if ex.outcome != "RESPONDED" or ex.status != 200:
                registry_ok = False
                obs["registry_error"] = {"version": v, "outcome": ex.outcome, "status": ex.status}
                break
            history.append(hashlib.sha256(C.root_slice(ex.body)).hexdigest())
            if ex.headers and ex.headers.get("x-test-double"):
                obs["upstream_identity"] = "TEST_DOUBLE_NOT_GENUINE"
                obs["test_double_observed"] = True
            if v == registry_version:
                raw_v = C.root_slice(ex.body)
        if registry_version > 64:
            registry_ok = False
            obs["registry_error"] = "history beyond bound"
        obs["registry_raw_matches_submitted"] = (raw_v == payload) if raw_v is not None else None
        obs["registry_history_sha256"] = history
        rpc = Rpc(self.s.rpc_url, timeout=self.s.rpc_timeout_seconds)
        chain_checksums = observed_chain = None
        try:
            observed_chain = rpc.chain_id()
            block, block_hash = rpc.block()
            ref_block = block - self.s.min_confirmations
            if ref_block < 0:
                raise RpcUnavailable("insufficient confirmations")
            code = rpc.code(address, ref_block)
            obs.update(observed_chain_id=observed_chain, block_number=block, block_hash=block_hash,
                       reference_block=ref_block, code_sha256=hashlib.sha256(code).hexdigest(), code_size=len(code))
            if code:
                total = rpc.total_versions(address, ref_block)
                obs["total_versions"] = total
                if total <= MAX_CHAIN_VERSIONS:
                    chain_checksums = [rpc.checksum(address, i, ref_block) for i in range(total)]
                    obs["chain_checksums"] = chain_checksums
        except (RpcUnavailable, ValueError, KeyError, TypeError) as e:
            obs["rpc_error"] = str(e)[:300]
            chain_checksums = None if "observed_chain_id" not in obs else chain_checksums
        verification = C.verify_version(
            payload=payload, registry_version=registry_version, registry_checksum=registry_checksum,
            chain_checksums=chain_checksums if "rpc_error" not in obs else None,
            expected_chain_id=self.s.chain_id, observed_chain_id=observed_chain if "rpc_error" not in obs else None,
            registry_history_digests=history if registry_ok else None)
        outcome = verification.outcome
        # Contract identity: no code is a wrong/absent contract; unpinned code cannot be VERIFIED.
        if "rpc_error" not in obs:
            if obs.get("code_size") == 0:
                outcome = C.WRONG_CONTRACT
            elif self.s.expected_tar_code_sha256 is None and outcome == C.VERIFIED_INTEGRITY:
                outcome, obs["contract_identity"] = C.INDETERMINATE, "UNPINNED"
            elif self.s.expected_tar_code_sha256 and obs["code_sha256"] != self.s.expected_tar_code_sha256:
                outcome, obs["contract_identity"] = C.WRONG_CONTRACT, "MISMATCH"
            else:
                obs["contract_identity"] = "MATCHES_PINNED_CODE"
        if chain_id != self.s.chain_id:
            outcome = C.WRONG_CHAIN
        if obs["registry_raw_matches_submitted"] is False and outcome == C.VERIFIED_INTEGRITY:
            outcome = C.REGISTRY_MISMATCH
        if not registry_ok and outcome in (C.VERIFIED_INTEGRITY, C.INDETERMINATE):
            outcome = C.REGISTRY_UNAVAILABLE
        # PUB-01: declared versus observed upstream identity. A self-identifying TEST DOUBLE behind a
        # configuration that declares the genuine laboratory is a conflict and is never verified.
        observed_double = bool(obs.get("test_double_observed") or rpc.test_double_observed)
        obs["test_double_observed"] = observed_double
        obs["declared_upstream_kind"] = self.s.upstream_kind
        obs["upstream_kind"] = "TEST_DOUBLE" if (observed_double or self.s.upstream_kind == "TEST_DOUBLE") \
            else "GENUINE_LAB"
        if observed_double:
            obs["upstream_identity"] = "TEST_DOUBLE_NOT_GENUINE"
        if observed_double and self.s.upstream_kind == "GENUINE_LAB":
            outcome = C.UPSTREAM_IDENTITY_CONFLICT
        obs["verification"] = verification.to_dict()
        obs["classification"] = outcome
        return obs

    def _observe_and_record(self, tenant_id: str, intent_id: str, *, correlation_id: str,
                            kind: str = "OBSERVE") -> tuple[str, str | None]:
        with self.db.tenant_tx(tenant_id) as t:
            it = t.one("SELECT * FROM vt.reg_intent WHERE intent_id = $1", intent_id)
            budget_used = t.one("SELECT count(*) AS n FROM vt.ext_attempt WHERE intent_id = $1 "
                                "AND kind IN ('OBSERVE','RECONCILE')", intent_id)["n"]
            resp = t.one("SELECT response_body FROM vt.ext_attempt WHERE intent_id = $1 AND kind = 'DISPATCH' "
                         "AND state = 'RESPONDED' AND http_status IN (200, 201) ORDER BY attempt_no DESC LIMIT 1",
                         intent_id)
        reported = None
        if resp and resp["response_body"]:
            try:
                reported = C.parse_registry_checksum(_ci(json.loads(resp["response_body"]), "checksum"))
            except (ValueError, AttributeError):
                reported = None
        obs = self.observe(it["tar_id"], it["registry_version"], it["payload"], reported)
        cls = obs["classification"]
        exhausted = budget_used + 1 >= self.s.reconcile_max_observations
        with self.db.tenant_tx(tenant_id) as t:
            att_state = {"VERIFIED_INTEGRITY": "RESOLVED_MATCHED_EFFECT"}.get(cls, "INDETERMINATE")
            if cls in (C.REGISTRY_MISMATCH, C.WRONG_CHAIN, C.WRONG_VERSION, C.WRONG_CONTRACT):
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
                if it["subject_type"] == "MERKLE_BATCH":
                    t.run("UPDATE vt.batch SET state = 'ANCHORED' WHERE batch_id = $1", it["subject_id"])
                self._audit(t, tenant_id, intent_id, "SUCCESS", correlation_id,
                            {"classification": cls, "chain_index": obs["verification"]["chain_indices"]})
                self._complete_commit_work(t, intent_id)
                return "COMPLETED", cls
            if cls in (C.REGISTRY_MISMATCH, C.WRONG_CHAIN, C.WRONG_VERSION, C.WRONG_CONTRACT):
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
            if cls in (C.BLOCKCHAIN_UNAVAILABLE, C.REGISTRY_UNAVAILABLE):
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
            "DISPUTED" if cls in (C.REGISTRY_MISMATCH, C.WRONG_VERSION, C.WRONG_CONTRACT, C.WRONG_CHAIN,
                                  C.ON_CHAIN_MISMATCH, C.UPSTREAM_IDENTITY_CONFLICT) else "OBSERVED")
        idx = obs.get("verification", {}).get("chain_indices") or [None]
        t.run("INSERT INTO vt.ext_bind (bind_id, tenant_id, intent_id, tar_id, registry_version, chain_id, "
              "contract_address, chain_index, block_number, block_hash, code_sha256, status, classification, "
              "upstream_kind) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) "
              "ON CONFLICT (chain_id, contract_address, registry_version, intent_id) DO UPDATE SET "
              "upstream_kind = EXCLUDED.upstream_kind, "
              "status = EXCLUDED.status, classification = EXCLUDED.classification, chain_index = EXCLUDED.chain_index,"
              " block_number = EXCLUDED.block_number, block_hash = EXCLUDED.block_hash, "
              "code_sha256 = EXCLUDED.code_sha256, observed_at = now()",
              str(uuid.uuid4()), tenant_id, intent_id, it["tar_id"], it["registry_version"], obs["tar_chain_id"],
              obs["contract_address"], idx[0] if len(idx) == 1 else None, obs.get("block_number"),
              obs.get("block_hash"), obs.get("code_sha256"), status, _jsonable(obs), obs.get("upstream_kind", "UNDECLARED"))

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
                self._attempt(t, tenant_id, intent_id, "RECONCILE", "OBSERVING", observations=obs)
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
                        "block_hash, code_sha256, status, upstream_kind, observed_at FROM vt.ext_bind "
                        "WHERE intent_id = $1", intent_id)
        for a in attempts:
            body = a.pop("response_body")
            a["response_sha256"] = hashlib.sha256(body).hexdigest() if body else None
        return {**self._intent_view(it), "attempts": attempts, "bindings": binds}


def _jsonable(obj):
    return json.loads(json.dumps(obj, default=str))
