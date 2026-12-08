"""Evidence intake (M06), cryptographic sealing (M07) and vault publication (M08).

SM-01: RECEIVED -> STAGED -> DURABLE -> SEALED -> PUBLISHED, with REJECTED/QUARANTINED.
* The HTTP layer streams exact bytes into staging under a byte bound (STAGED).
* ``accept`` commits the object (read-back verified), then atomically persists intake,
  evidence and the SEAL_EVIDENCE outbox item (DURABLE). Only then is a receipt returned.
* Replay identity = (tenant, source_id, replay_key). Same digest -> the saved receipt;
  different digest -> a QUARANTINED attempt and 409, the original untouched.
* ``seal`` (worker) re-verifies stored bytes, builds the canonical manifest (Engine B),
  signs it (Engine F), links the per-epoch hash chain (Engine D), signs a laboratory
  checkpoint, and publishes. A missing signing key delays sealing; the original stays accepted.
* ``seal_batch`` (worker, CAP-07-04) freezes a deadline-bounded Merkle batch (Engine E).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import re
import uuid
from dataclasses import dataclass

from veritrace_math import hashchain, jcs, merkle

from . import audit
from .db.pool import Database
from .db import pgwire
from .errors import BadRequest, Conflict, NotVisible
from .keys import CHECKPOINT_DOMAIN, Keyring, KeyNotProvisioned
from .storage import ObjectStore, Staged

MANIFEST_SCHEMA = "veritrace.evidence-manifest/v1"
CHECKPOINT_SCHEMA = "veritrace-lab.chain-checkpoint/v0"
_SOURCE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_REPLAY = re.compile(r"^[A-Za-z0-9._:-]{8,128}$")
_MEDIA = re.compile(r"^[a-z0-9!#$&^_.+-]{1,63}/[a-z0-9!#$&^_.+-]{1,63}$")
_STREAM = re.compile(r"[A-Za-z0-9._:-]{1,64}")


@dataclass
class IntakeRequest:
    source_id: str
    replay_key: str
    media_type: str
    original_name: str | None
    acquired_at: dt.datetime | None
    stream_id: str = "default"
    epoch: int = 1

    def validate(self) -> None:
        if not _SOURCE.match(self.source_id):
            raise BadRequest("source_id must match [A-Za-z0-9._:-]{1,128}")
        if not _REPLAY.match(self.replay_key):
            raise BadRequest("Idempotency-Key must match [A-Za-z0-9._:-]{8,128}")
        if not _MEDIA.match(self.media_type):
            raise BadRequest("media_type must be a type/subtype token")
        if self.original_name is not None and (len(self.original_name) > 255 or any(
                ord(c) < 0x20 or c in "/\\" for c in self.original_name)):
            raise BadRequest("original_name is invalid")
        if not isinstance(self.stream_id, str) or not _STREAM.fullmatch(self.stream_id) or \
                type(self.epoch) is not int or not 1 <= self.epoch <= 2 ** 31 - 1:
            raise BadRequest("stream_id or epoch is invalid")


def _receipt(row: dict, *, replayed: bool) -> dict:
    return {"intake_id": row["intake_id"], "evidence_id": row["evidence_id"], "state": row["state"],
            "raw_sha256": row["raw_sha256"].hex(), "size_bytes": row["size_bytes"],
            "received_at": row["received_at"].isoformat(), "replayed": replayed}


class EvidenceService:
    def __init__(self, db: Database, store: ObjectStore, keyring: Keyring):
        self.db, self.store, self.keyring = db, store, keyring

    # ------------------------------------------------------------------ intake
    def _existing(self, t, tenant_id, req: IntakeRequest):
        return t.one("SELECT i.intake_id, i.evidence_id, e.state, i.raw_sha256, i.size_bytes, i.received_at "
                     "FROM vt.intake i JOIN vt.evidence e ON e.evidence_id = i.evidence_id "
                     "WHERE i.tenant_id = $1 AND i.source_id = $2 AND i.replay_key = $3 "
                     "AND i.state NOT IN ('REJECTED','QUARANTINED')", tenant_id, req.source_id, req.replay_key)

    def _replay_or_conflict(self, principal, req: IntakeRequest, staged: Staged, correlation_id: str):
        with self.db.tenant_tx(principal.tenant_id) as t:
            row = self._existing(t, principal.tenant_id, req)
            if row is None:
                return None
            if row["raw_sha256"] == staged.sha256 and row["size_bytes"] == staged.size:
                audit.append(t, tenant_id=principal.tenant_id, principal_id=principal.principal_id,
                             action="evidence.submit", resource_type="evidence", resource_id=row["evidence_id"],
                             outcome="SUCCESS", correlation_id=correlation_id, detail={"replayed": True})
                return _receipt(row, replayed=True)
            attempt = str(uuid.uuid4())
            t.run("INSERT INTO vt.intake (intake_id, tenant_id, source_id, replay_key, principal_id, state, "
                  "raw_sha256, size_bytes, reason) VALUES ($1,$2,$3,$4,$5,'QUARANTINED',$6,$7,"
                  "'REPLAY_DIGEST_CONFLICT')", attempt, principal.tenant_id, req.source_id, req.replay_key,
                  principal.principal_id, staged.sha256, staged.size)
            audit.append(t, tenant_id=principal.tenant_id, principal_id=principal.principal_id,
                         action="evidence.submit", resource_type="intake", resource_id=attempt, outcome="CONFLICT",
                         correlation_id=correlation_id,
                         detail={"reason": "REPLAY_DIGEST_CONFLICT", "original_evidence_id": row["evidence_id"],
                                 "attempt_sha256": staged.sha256.hex()})
        raise Conflict("The replay identity was already accepted with different bytes; this attempt is quarantined.",
                       detail={"quarantined_intake_id": attempt, "original_evidence_id": row["evidence_id"]})

    def accept(self, principal, req: IntakeRequest, staged: Staged, *, correlation_id: str) -> dict:
        req.validate()
        try:
            prior = self._replay_or_conflict(principal, req, staged, correlation_id)
        except Conflict:
            staged.path.unlink(missing_ok=True)
            raise
        if prior is not None:
            staged.path.unlink(missing_ok=True)
            return prior
        storage_ref = self.store.commit(principal.tenant_id, staged)  # read-back verified
        intake_id, evidence_id, work_id = str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4())
        received_at = dt.datetime.now(dt.timezone.utc)
        try:
            with self.db.tenant_tx(principal.tenant_id) as t:
                t.run("INSERT INTO vt.intake (intake_id, tenant_id, source_id, replay_key, principal_id, state, "
                      "raw_sha256, size_bytes, evidence_id, received_at) VALUES ($1,$2,$3,$4,$5,'DURABLE',$6,$7,$8,$9)",
                      intake_id, principal.tenant_id, req.source_id, req.replay_key, principal.principal_id,
                      staged.sha256, staged.size, evidence_id, received_at)
                t.run("INSERT INTO vt.evidence (evidence_id, tenant_id, intake_id, source_id, media_type, original_name,"
                      " raw_sha256, size_bytes, storage_ref, acquired_at, received_at, created_by, state, stream_id, "
                      "epoch) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'DURABLE',$13,$14)",
                      evidence_id, principal.tenant_id, intake_id, req.source_id, req.media_type, req.original_name,
                      staged.sha256, staged.size, storage_ref, req.acquired_at, received_at, principal.principal_id,
                      req.stream_id, req.epoch)
                t.run("INSERT INTO vt.work (work_id, tenant_id, kind, subject_id, state) "
                      "VALUES ($1,$2,'SEAL_EVIDENCE',$3,'QUEUED')", work_id, principal.tenant_id, evidence_id)
                audit.append(t, tenant_id=principal.tenant_id, principal_id=principal.principal_id,
                             action="evidence.submit", resource_type="evidence", resource_id=evidence_id,
                             outcome="SUCCESS", correlation_id=correlation_id,
                             detail={"raw_sha256": staged.sha256.hex(), "size_bytes": staged.size,
                                     "source_id": req.source_id})
        except pgwire.UniqueViolation:
            # A concurrent delivery with the same replay identity committed first.
            prior = self._replay_or_conflict(principal, req, staged, correlation_id)
            if prior is not None:
                return prior
            raise
        return {"intake_id": intake_id, "evidence_id": evidence_id, "state": "DURABLE",
                "raw_sha256": staged.sha256.hex(), "size_bytes": staged.size,
                "received_at": received_at.isoformat(), "replayed": False}

    # ------------------------------------------------------------------ sealing
    def seal(self, tenant_id: str, evidence_id: str, *, correlation_id: str) -> str:
        """Returns 'SEALED' when done or 'ALREADY_SEALED'. Raises KeyNotProvisioned to defer."""
        keyring = self.keyring.for_tenant(tenant_id)
        with self.db.tenant_tx(tenant_id) as t:
            ev = t.one("SELECT * FROM vt.evidence WHERE evidence_id = $1 FOR UPDATE", evidence_id)
            if ev is None:
                raise NotVisible()
            if ev["state"] != "DURABLE":
                return "ALREADY_SEALED"
            if not self.store.verify(ev["storage_ref"], tenant_id, ev["raw_sha256"], ev["size_bytes"]):
                raise RuntimeError("stored original failed read-back verification; sealing refused")
            intake = t.one("SELECT replay_key, principal_id FROM vt.intake WHERE intake_id = $1", ev["intake_id"])
            manifest = {
                "schema": MANIFEST_SCHEMA,
                "tenant_id": str(tenant_id),
                "evidence_id": str(evidence_id),
                "evidence_version": ev["version"],
                "intake_id": str(ev["intake_id"]),
                "original": {"digest_alg": "sha-256", "sha256": ev["raw_sha256"].hex(),
                             "size": ev["size_bytes"], "media_type": ev["media_type"]},
                "source": {"source_id": ev["source_id"], "stream_id": ev["stream_id"], "epoch": ev["epoch"],
                           "acquisition_identity": intake["replay_key"],
                           "submitting_principal": str(intake["principal_id"]), "sequence": None,
                           "sequence_status": "UNSUPPORTED_BY_PROFILE"},
                "times": {"received_at": ev["received_at"].isoformat(), "receipt_clock": "server-utc",
                          "acquired_at_claimed": ev["acquired_at"].isoformat() if ev["acquired_at"] else None},
                "scope_note": "Integrity of exact bytes only; not authenticity, completeness or factual correctness.",
            }
            manifest_jcs = jcs.canonicalize_value(manifest)
            h_m = hashlib.sha256(manifest_jcs).digest()
            key_id, sig = keyring.sign_manifest(t, h_m)
            manifest_id = str(uuid.uuid4())
            t.run("INSERT INTO vt.manifest (manifest_id, tenant_id, evidence_id, schema_id, manifest_jcs, "
                  "manifest_sha256, signature, key_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
                  manifest_id, tenant_id, evidence_id, MANIFEST_SCHEMA, manifest_jcs, h_m, sig, key_id)
            # Per-epoch hash chain: serialize the head for (tenant, stream, epoch).
            t.run("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
                  f"chain:{tenant_id}:{ev['stream_id']}:{ev['epoch']}")
            last = t.one("SELECT position, head FROM vt.chain_entry WHERE tenant_id=$1 AND stream_id=$2 AND epoch=$3 "
                         "ORDER BY position DESC LIMIT 1", tenant_id, ev["stream_id"], ev["epoch"])
            prev_head, position = (last["head"], last["position"] + 1) if last else (hashchain.GENESIS, 1)
            head = hashchain.link(prev_head, h_m)
            checkpoint = {"schema": CHECKPOINT_SCHEMA, "tenant_id": str(tenant_id), "stream_id": ev["stream_id"],
                          "epoch": ev["epoch"], "position": position, "prev_head": prev_head.hex(),
                          "manifest_sha256": h_m.hex(), "head": head.hex()}
            checkpoint_jcs = jcs.canonicalize_value(checkpoint)
            ck_key, ck_sig = keyring.sign_domain(t, "CHECKPOINT", CHECKPOINT_DOMAIN, checkpoint_jcs)
            t.run("INSERT INTO vt.chain_entry (tenant_id, stream_id, epoch, position, manifest_id, prev_head, "
                  "manifest_sha256, head, checkpoint_jcs, checkpoint_sig, key_id) "
                  "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)", tenant_id, ev["stream_id"], ev["epoch"], position,
                  manifest_id, prev_head, h_m, head, checkpoint_jcs, ck_sig, ck_key)
            t.run("UPDATE vt.evidence SET state = 'PUBLISHED', sealed_at = now(), published_at = now() "
                  "WHERE evidence_id = $1", evidence_id)
            t.run("UPDATE vt.intake SET state = 'PUBLISHED' WHERE intake_id = $1", ev["intake_id"])
            audit.append(t, tenant_id=tenant_id, principal_id=None, action="evidence.seal", resource_type="evidence",
                         resource_id=str(evidence_id), outcome="SUCCESS", correlation_id=correlation_id,
                         detail={"manifest_sha256": h_m.hex(), "chain_position": position, "chain_head": head.hex(),
                                 "manifest_key_id": key_id})
            # Schedule (or nudge) deadline-aware batch sealing for this tenant.
            t.run("INSERT INTO vt.work (work_id, tenant_id, kind, subject_id, state, not_before) "
                  "VALUES ($1,$2,'SEAL_BATCH',$2,'QUEUED', now() + interval '5 seconds') "
                  "ON CONFLICT (tenant_id, kind, subject_id) DO UPDATE SET state = 'QUEUED', "
                  "not_before = LEAST(vt.work.not_before, EXCLUDED.not_before), updated_at = now() "
                  "WHERE vt.work.state IN ('COMPLETED','FAILED','CANCELLED')",
                  str(uuid.uuid4()), tenant_id)
        return "SEALED"

    # ------------------------------------------------------------------ batches
    def seal_batch(self, tenant_id: str, *, max_leaves: int = 256, correlation_id: str) -> dict | None:
        """Freeze one Merkle batch over sealed manifests not yet in a batch (chain order)."""
        with self.db.tenant_tx(tenant_id) as t:
            t.run("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", f"batch:{tenant_id}")
            rows = t.q("SELECT m.manifest_id, m.manifest_sha256 FROM vt.manifest m "
                       "JOIN vt.chain_entry c ON c.manifest_id = m.manifest_id "
                       "LEFT JOIN vt.batch_member b ON b.manifest_id = m.manifest_id "
                       "WHERE b.manifest_id IS NULL ORDER BY c.stream_id, c.epoch, c.position LIMIT $1", max_leaves)
            if not rows:
                return None
            tree = merkle.MerkleTree.from_manifest_digests([r["manifest_sha256"] for r in rows])
            batch_id = str(uuid.uuid4())
            t.run("INSERT INTO vt.batch (batch_id, tenant_id, state, size, root, sealed_at) "
                  "VALUES ($1,$2,'SEALED',$3,$4, now())", batch_id, tenant_id, tree.size, tree.root)
            for i, r in enumerate(rows):
                t.run("INSERT INTO vt.batch_member (tenant_id, batch_id, leaf_index, manifest_id, manifest_sha256) "
                      "VALUES ($1,$2,$3,$4,$5)", tenant_id, batch_id, i, r["manifest_id"], r["manifest_sha256"])
            audit.append(t, tenant_id=tenant_id, principal_id=None, action="batch.seal", resource_type="batch",
                         resource_id=batch_id, outcome="SUCCESS", correlation_id=correlation_id,
                         detail={"root": tree.root.hex(), "size": tree.size})
        return {"batch_id": batch_id, "root": tree.root.hex(), "size": tree.size}

    # ------------------------------------------------------------------ reads
    def list(self, tenant_id: str, *, limit: int = 100) -> list[dict]:
        with self.db.tenant_tx(tenant_id) as t:
            rows = t.q("SELECT e.evidence_id, e.source_id, e.media_type, e.original_name, e.raw_sha256, e.size_bytes,"
                       " e.state, e.received_at, e.sealed_at, i.state AS registry_state, i.upstream_kind, i.evidence_profile, i.intent_id "
                       "FROM vt.evidence e LEFT JOIN vt.reg_intent i ON i.subject_type = 'EVIDENCE_MANIFEST' "
                       "AND i.subject_id = (SELECT m.manifest_id FROM vt.manifest m WHERE m.evidence_id = e.evidence_id) "
                       "ORDER BY e.received_at DESC LIMIT $1", min(max(limit, 1), 500))
        for r in rows:
            r["raw_sha256"] = r["raw_sha256"].hex()
            r["registry_status"] = registry_status(r.pop("registry_state"), r.get("upstream_kind"),
                                                   r.get("evidence_profile"))
        return rows

    def detail(self, tenant_id: str, evidence_id: str) -> dict:
        try:
            uuid.UUID(str(evidence_id))
        except ValueError as e:
            raise NotVisible() from e
        with self.db.tenant_tx(tenant_id) as t:
            ev = t.one("SELECT * FROM vt.evidence WHERE evidence_id = $1", evidence_id)
            if ev is None:
                raise NotVisible()
            man = t.one("SELECT manifest_id, schema_id, manifest_jcs, manifest_sha256, signature, key_id, signed_at "
                        "FROM vt.manifest WHERE evidence_id = $1", evidence_id)
            chain = batch = None
            intents: list[dict] = []
            if man:
                chain = t.one("SELECT stream_id, epoch, position, prev_head, head, key_id, created_at "
                              "FROM vt.chain_entry WHERE manifest_id = $1", man["manifest_id"])
                batch = t.one("SELECT b.batch_id, b.state, b.size, b.root, b.sealed_at, m.leaf_index "
                              "FROM vt.batch_member m JOIN vt.batch b ON b.batch_id = m.batch_id "
                              "WHERE m.manifest_id = $1", man["manifest_id"])
                subj = [man["manifest_id"]] + ([batch["batch_id"]] if batch else [])
                intents = t.q("SELECT intent_id, subject_type, subject_id, state, reason, tar_id, registry_version, "
                              "upstream_kind, evidence_profile, created_at, updated_at FROM vt.reg_intent WHERE subject_id = ANY($1::uuid[]) "
                              "ORDER BY created_at", tuple(subj))
        out = {k: ev[k] for k in ("evidence_id", "source_id", "stream_id", "epoch", "media_type", "original_name",
                                  "size_bytes", "state", "received_at", "acquired_at", "sealed_at", "published_at")}
        out["raw_sha256"] = ev["raw_sha256"].hex()
        out["manifest"] = None if man is None else {
            "manifest_id": man["manifest_id"], "schema": man["schema_id"], "sha256": man["manifest_sha256"].hex(),
            "signature_hex": man["signature"].hex(), "key_id": man["key_id"], "signed_at": man["signed_at"],
            "canonical_json": man["manifest_jcs"].decode("utf-8")}
        out["chain"] = None if chain is None else {**chain, "prev_head": chain["prev_head"].hex(),
                                                   "head": chain["head"].hex()}
        out["batch"] = None if batch is None else {**batch, "root": batch["root"].hex()}
        out["registry_intents"] = intents
        primary = next((i for i in intents if i["subject_type"] == "EVIDENCE_MANIFEST"), None)
        out["registry_status"] = registry_status(primary["state"] if primary else None,
                                                 primary["upstream_kind"] if primary else None,
                                                 primary["evidence_profile"] if primary else None)
        for i in intents:
            i["genuine_anchor"] = i["state"] == "VERIFIED" and i["upstream_kind"] == "GENUINE_LAB" and \
                i["evidence_profile"] == "MEC04_V1"
        return out


def registry_status(intent_state: str | None, upstream_kind: str | None = None,
                    evidence_profile: str | None = "MEC04_V1") -> str:
    """Evidence-level presentation of SM-04 states (canonical states stay on the intent).

    PUB-01: CONFIRMED_COMMITMENT is reserved for a commitment verified against a declared genuine
    laboratory. A TEST DOUBLE result is SIMULATED, and a result recorded before the upstream kind
    was tracked is never presented as confirmed.
    """
    if intent_state == "VERIFIED" and upstream_kind != "GENUINE_LAB":
        return "SIMULATED_COMMITMENT_TEST_DOUBLE" if upstream_kind == "TEST_DOUBLE" else \
            "UNDECLARED_UPSTREAM_NOT_CONFIRMED"
    if intent_state == "VERIFIED" and evidence_profile != "MEC04_V1":
        # MEC04: a commitment verified before receipt/event/genesis binding existed is not confirmed.
        return "LEGACY_UNBOUND_NOT_CONFIRMED"
    return {
        None: "LOCAL_ONLY",
        "QUEUED": "PENDING_REGISTRATION", "LEASED": "PENDING_REGISTRATION", "SUBMITTED": "PENDING_VERIFICATION",
        "BLOCKED": "BLOCKED_DEPENDENCY", "VERIFIED": "CONFIRMED_COMMITMENT", "REJECTED": "FAILED",
        "INVALID": "FAILED", "AMBIGUOUS": "AMBIGUOUS_EXTERNAL_OUTCOME", "MANUAL_REVIEW": "RECONCILIATION_REQUIRED",
    }[intent_state]


__all__ = ["EvidenceService", "IntakeRequest", "KeyNotProvisioned", "registry_status"]
