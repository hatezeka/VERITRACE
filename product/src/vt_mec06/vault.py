"""Evidence vault services (P18 M08, IF-08, US-M08-001/002/003) over the product object store layout.

The product ``ObjectStore`` keeps originals at ``<data>/objects/<tenant>/<aa>/<sha256>`` and staging at
``<data>/staging/*.part``. This module does not create a second evidence repository. It adds:

* tenant-scoped, exact-version retrieval with bounded, link-refusing reads at *every* path component and an
  access audit record per attempt (success, integrity failure or denial) without payload;
* ENT-VAULT records (``vt.vault_object``) registered only after read-back verification, with the encryption
  status stated as ``NOT_APPLIED_PD04_OPEN`` or, with a laboratory key, ``LAB_AES256GCM_NOT_PD04``;
* a physically separate, content-addressed namespace for derived artifacts (``<data>/derived/...``), so a
  derivative can never occupy or replace an original's name;
* safe archive inspection with the F04 ``vault_guard.inspect_zip`` 1.0.0 contract on bounded in-memory bytes
  (no path handed to ``zipfile``, nothing extracted, nothing executed);
* partial-write recovery for staging and an orphan report for objects without a committed owner;
* retention, hold and disposal requests that are recorded and HELD on PD-02 (no effect is possible).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import re
import uuid
from pathlib import Path
from typing import Iterable

from veritrace import audit
from veritrace.errors import BadRequest, NotVisible, StateNotReady, VeritraceError

from . import permissions as perm
from . import policy
from . import vault_io
from ._vendor import vault_guard

VAULT_GUARD_SHA256 = "593ef6db89eb853eece973b3931284c6e38c9169a1ad810276d139485d6ad671"
_OBJ = re.compile(r"^obj:([0-9a-f-]{36})/([0-9a-f]{64})$")
_DRV = re.compile(r"^drv:([0-9a-f-]{36})/([0-9a-f]{64})$")


def vendored_guard_digest() -> str:
    return hashlib.sha256(Path(vault_guard.__file__).read_bytes()).hexdigest()


class VaultIntegrityFailure(VeritraceError):
    status, code, public_message = 500, "VAULT_INTEGRITY", "Stored bytes failed integrity verification."


class VaultUnavailableError(VeritraceError):
    status, code, public_message = 503, "VAULT_UNAVAILABLE", "The evidence vault is unavailable."


class PolicyHeld(VeritraceError):
    status, code, public_message = 409, "POLICY_DECISION_REQUIRED", "An approved policy decision is required."


def locator_parts(locator: str, tenant_id: str) -> tuple[str, ...]:
    """Map a product (``obj:``) or MEC06 derived (``drv:``) locator to vault path components in-tenant."""
    for rx, ns in ((_OBJ, "objects"), (_DRV, "derived")):
        m = rx.match(locator or "")
        if m:
            if m.group(1) != str(tenant_id):
                raise NotVisible()
            return (ns, m.group(1), m.group(2)[:2], m.group(2))
    raise NotVisible()


class VaultService:
    def __init__(self, db, data_dir: Path, *, read_max_bytes: int | None = None):
        if vendored_guard_digest() != VAULT_GUARD_SHA256:
            raise RuntimeError("vendored F04 vault_guard differs from the published 1.0.0 contract")
        self.db, self.root = db, Path(data_dir)
        self.read_max = read_max_bytes or policy.LAB_BOUNDS["vault_read_max_bytes"]

    # ---------------------------------------------------------------- audit helper (own transaction)
    _OUTCOME = {"SUCCESS": "SUCCESS", "DENIED": "DENIED", "REFUSED": "DENIED", "INTEGRITY_FAILURE": "FAILED",
                "UNAVAILABLE": "FAILED"}

    def _audit(self, p, action, rid, outcome, cid, detail, tenant_id=None):
        """Own transaction, so denials and integrity failures are recorded even when the caller fails."""
        with self.db.tenant_tx(tenant_id or p.tenant_id) as t:
            audit.append(t, tenant_id=tenant_id or p.tenant_id, principal_id=p.principal_id if p else None,
                         action=action, resource_type="evidence", resource_id=rid, outcome=self._OUTCOME[outcome],
                         correlation_id=cid, detail=dict(detail, vault_outcome=outcome))

    # ---------------------------------------------------------------- retrieval
    def read_original(self, p, evidence_id: str, *, purpose: str, correlation_id: str,
                      expected_sha256: str | None = None, max_bytes: int | None = None) -> tuple[bytes, dict]:
        """Exact-version retrieval: membership/grant recheck (matrix + RLS), digest-bound response, audit."""
        if not purpose or not 3 <= len(purpose) <= 200:
            raise BadRequest("a purpose is required")
        perm.require(p.roles, "vault.read", resource_scoped=True)
        try:
            eid = str(uuid.UUID(str(evidence_id)))
        except ValueError as e:
            raise NotVisible() from e
        with self.db.tenant_tx(p.tenant_id) as t:
            ev = t.one("SELECT evidence_id, version, storage_ref, raw_sha256, size_bytes, media_type, state "
                       "FROM vt.evidence WHERE evidence_id = $1", eid)
        if ev is None:
            self._audit(p, "vault.read_original", eid, "DENIED", correlation_id, {"reason": "NOT_VISIBLE",
                                                                                 "purpose": purpose})
            raise NotVisible()
        digest = bytes(ev["raw_sha256"])
        if expected_sha256 is not None and expected_sha256 != digest.hex():
            # The caller is bound to a different version than the one held: withhold content.
            self._audit(p, "vault.read_original", eid, "DENIED", correlation_id,
                        {"reason": "VERSION_DIGEST_NOT_GRANTED", "purpose": purpose})
            raise NotVisible()
        bound = min(max_bytes or self.read_max, self.read_max)
        try:
            data, stored_status = vault_io.read_beneath_with_status(
                self.root, locator_parts(ev["storage_ref"], str(p.tenant_id)), max_bytes=bound,
                expected_sha256=digest, expected_size=ev["size_bytes"])
        except vault_io.VaultBoundExceeded as e:
            self._audit(p, "vault.read_original", eid, "REFUSED", correlation_id,
                        {"reason": e.reason, "purpose": purpose, "max_bytes": bound})
            raise StateNotReady("the object exceeds the permitted read bound") from e
        except (vault_io.VaultIntegrityError, vault_io.VaultMissing) as e:
            self._audit(p, "vault.read_original", eid, "INTEGRITY_FAILURE", correlation_id,
                        {"reason": e.reason, "purpose": purpose, "expected_sha256": digest.hex()})
            self._mark(p.tenant_id, eid, "QUARANTINED" if isinstance(e, vault_io.VaultIntegrityError)
                       else "UNAVAILABLE")
            raise VaultIntegrityFailure(detail={"reason": e.reason}) from e
        except vault_io.VaultUnavailable as e:
            self._audit(p, "vault.read_original", eid, "UNAVAILABLE", correlation_id, {"reason": e.reason})
            raise VaultUnavailableError() from e
        self._audit(p, "vault.read_original", eid, "SUCCESS", correlation_id,
                    {"purpose": purpose, "sha256": digest.hex(), "size_bytes": len(data),
                     "evidence_version": ev["version"]})
        meta = {"evidence_id": eid, "evidence_version": ev["version"], "sha256": digest.hex(),
                "size_bytes": len(data), "media_type": ev["media_type"], "state": ev["state"],
                # The stored object's own state (header of the descriptor read), not the reading process's key.
                "encryption_status": stored_status}
        return data, meta

    def _mark(self, tenant_id, evidence_id, state):
        with self.db.tenant_tx(tenant_id) as t:
            t.run("UPDATE vt.vault_object SET state=$2 WHERE evidence_id=$1 AND object_class='ORIGINAL'",
                  evidence_id, state)

    # ---------------------------------------------------------------- ENT-VAULT registration
    def register_original(self, p, evidence_id: str, *, correlation_id: str) -> dict:
        """Record the ENT-VAULT object for a durable original after verified read-back (idempotent)."""
        perm.require(p.roles, "vault.register", resource_scoped=True)
        eid = str(uuid.UUID(str(evidence_id)))
        with self.db.tenant_tx(p.tenant_id) as t:
            ev = t.one("SELECT storage_ref, raw_sha256, size_bytes, state FROM vt.evidence WHERE evidence_id=$1", eid)
            if ev is None:
                raise NotVisible()
            existing = t.one("SELECT vault_object_id, state FROM vt.vault_object WHERE evidence_id=$1 AND "
                             "object_class='ORIGINAL'", eid)
            if existing:
                return {"vault_object_id": str(existing["vault_object_id"]), "state": existing["state"],
                        "replayed": True}
        parts = locator_parts(ev["storage_ref"], str(p.tenant_id))
        try:
            # PRB-CL-30: record the stored object's own encryption state, not the process's key state.
            digest, size, stored_status = vault_io.inspect_beneath(self.root, parts)
        except vault_io.VaultError as e:
            self._audit(p, "vault.register", eid, "INTEGRITY_FAILURE", correlation_id, {"reason": e.reason})
            raise VaultIntegrityFailure(detail={"reason": e.reason}) from e
        if digest != bytes(ev["raw_sha256"]) or size != ev["size_bytes"]:
            self._audit(p, "vault.register", eid, "INTEGRITY_FAILURE", correlation_id, {"reason": "DIGEST_MISMATCH"})
            raise VaultIntegrityFailure(detail={"reason": "DIGEST_MISMATCH"})
        vid = str(uuid.uuid4())
        with self.db.tenant_tx(p.tenant_id) as t:
            t.run("INSERT INTO vt.vault_object (tenant_id, vault_object_id, object_class, evidence_id, sha256, size_bytes,"
                  " locator, encryption_status, state, verified_at) VALUES ($1,$2,'ORIGINAL',$3,$4,$5,$6,$7,'ACTIVE',"
                  "now()) ON CONFLICT DO NOTHING", p.tenant_id, vid, eid, digest, size, ev["storage_ref"],
                  stored_status)
            row = t.one("SELECT vault_object_id, state FROM vt.vault_object WHERE evidence_id=$1 AND "
                        "object_class='ORIGINAL'", eid)
            audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="vault.register",
                         resource_type="vault_object", resource_id=str(row["vault_object_id"]), outcome="SUCCESS",
                         correlation_id=correlation_id, detail={"evidence_id": eid, "sha256": digest.hex(),
                                                               "encryption_status": stored_status})
        return {"vault_object_id": str(row["vault_object_id"]), "state": row["state"],
                "encryption_status": stored_status, "replayed": str(row["vault_object_id"]) != vid}

    # ---------------------------------------------------------------- derived artifacts (separate namespace)
    def put_derived_bytes(self, tenant_id: str, chunks: Iterable[bytes], *, max_bytes: int) -> dict:
        """Store derivative bytes in ``derived/<tenant>/<aa>/<sha>``; never in the originals namespace.

        Returns the ``drv:`` locator. Registration of the derivative's lineage stays with its owner (MEC05
        ``vt.derived_artifact``); see integration requirement MEC06-INT-REQ-07."""
        tenant_id = str(uuid.UUID(str(tenant_id)))
        w = vault_io.BoundedWriter(self.root, ("derived-staging",), max_bytes=max_bytes)
        try:
            for c in chunks:
                w.write(c)
            staged = w.finish()
        except BaseException:
            w.abort()
            raise
        sha = staged.sha256.hex()
        outcome = vault_io.publish_immutable(self.root, staged, ("derived", tenant_id, sha[:2], sha))
        return {"locator": f"drv:{tenant_id}/{sha}", "sha256": sha, "size_bytes": staged.size, "outcome": outcome}

    def read_derived(self, p, derived_id: str, *, purpose: str, correlation_id: str) -> tuple[bytes, dict]:
        """Read a MEC05 derived artifact (``obj:`` today, ``drv:`` after MEC06-INT-REQ-07) safely and audited."""
        perm.require(p.roles, "vault.read", resource_scoped=True)
        try:
            did = str(uuid.UUID(str(derived_id)))
        except ValueError as e:
            raise NotVisible() from e
        with self.db.tenant_tx(p.tenant_id) as t:
            row = t.one("SELECT derived_id, sha256, size_bytes, storage_ref, media_type, parents FROM vt.derived_artifact "
                        "WHERE derived_id=$1", did)
        if row is None:
            raise NotVisible()
        try:
            data = vault_io.read_beneath(self.root, locator_parts(row["storage_ref"], str(p.tenant_id)),
                                         max_bytes=self.read_max, expected_sha256=bytes(row["sha256"]),
                                         expected_size=row["size_bytes"])
        except vault_io.VaultError as e:
            self._audit(p, "vault.read_derived", did, "INTEGRITY_FAILURE", correlation_id, {"reason": e.reason})
            raise VaultIntegrityFailure(detail={"reason": e.reason}) from e
        self._audit(p, "vault.read_derived", did, "SUCCESS", correlation_id,
                    {"purpose": purpose, "sha256": bytes(row["sha256"]).hex()})
        return data, {"derived_id": did, "sha256": bytes(row["sha256"]).hex(), "parents": row["parents"],
                      "object_class": "DERIVED"}

    # ---------------------------------------------------------------- archives
    def inspect_archive(self, p, evidence_id: str, *, correlation_id: str) -> dict:
        """Decide whether an untrusted ZIP original may be read, before any member is decompressed."""
        b = policy.LAB_BOUNDS
        data, meta = self.read_original(p, evidence_id, purpose="archive inspection", correlation_id=correlation_id,
                                        max_bytes=b["archive_max_total"])
        verdict = vault_guard.inspect_zip(io.BytesIO(data), max_entries=b["archive_max_entries"],
                                          max_total=b["archive_max_total"], max_ratio=b["archive_max_ratio"],
                                          max_entry=b["archive_max_entry"])
        out = {"evidence_id": meta["evidence_id"], "sha256": meta["sha256"], "ok": verdict.ok,
               "problems": verdict.problems, "entries": verdict.entries, "declared_total": verdict.declared_total,
               "guard": {"component": "vt_f04.vault_guard", "version": "1.0.0", "sha256": VAULT_GUARD_SHA256},
               "extracted": False, "executed": False}
        self._audit(p, "vault.inspect_archive", meta["evidence_id"], "SUCCESS" if verdict.ok else "REFUSED",
                    correlation_id, {"ok": verdict.ok, "problems": verdict.problems[:20]})
        return out

    # ---------------------------------------------------------------- retention (PD-02)
    def request_retention_action(self, p, *, vault_object_id: str, action: str, reason: str,
                                 correlation_id: str) -> dict:
        perm.require(p.roles, "vault.retention.request")
        if action not in ("HOLD", "RELEASE_HOLD", "DISPOSE", "EXPIRE") or not reason or not 10 <= len(reason) <= 1000:
            raise BadRequest("action or reason is invalid")
        try:
            vid = str(uuid.UUID(str(vault_object_id)))
        except ValueError as e:
            raise NotVisible() from e
        hold = policy.hold_gate() if action in ("HOLD", "RELEASE_HOLD") else policy.disposal_gate()
        rid = str(uuid.uuid4())
        with self.db.tenant_tx(p.tenant_id) as t:
            if t.one("SELECT 1 AS x FROM vt.vault_object WHERE vault_object_id=$1", vid) is None:
                raise NotVisible()
            t.run("INSERT INTO vt.vault_retention_request (tenant_id, request_id, vault_object_id, action, requested_by,"
                  " reason, outcome, policy_decision, correlation_id) VALUES ($1,$2,$3,$4,$5,$6,"
                  "'HELD_POLICY_DECISION_REQUIRED','PD-02',$7)", p.tenant_id, rid, vid, action, p.principal_id, reason,
                  correlation_id)
            audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="vault.retention.request",
                         resource_type="vault_object", resource_id=vid, outcome="PENDING", correlation_id=correlation_id,
                         detail={"request_id": rid, "action": action, **hold.as_dict()})
        err = PolicyHeld(detail={"request_id": rid, **hold.as_dict()})
        raise err

    # ---------------------------------------------------------------- partial-write recovery
    def recover_staging(self, p, *, older_than_seconds: int, correlation_id: str,
                        now: dt.datetime | None = None) -> dict:
        """Recover after interrupted writes without deleting anything that could be the only copy.

        * a staging file whose bytes are already committed (crash between link and unlink) is removed;
        * any other staging file older than the threshold is moved to ``quarantine/`` for review (SM-01: clean
          orphan staging only after proving no committed owner and safe review), never deleted here;
        * links and special files in staging are quarantined as tamper indicators;
        * committed objects with no evidence row in the caller's tenant are *reported* (crash between object
          commit and metadata transaction), never removed.
        """
        perm.require(p.roles, "vault.recover")
        now_ts = (now or dt.datetime.now(dt.timezone.utc)).timestamp()
        report = {"committed_duplicates_removed": 0, "quarantined_partials": 0, "quarantined_links_or_special": 0,
                  "young_partials_left": 0, "orphan_objects_reported": [], "objects_checked": 0}
        for sub in ("staging", "derived-staging"):
            for name, kind in vault_io.list_regular(self.root, (sub,)):
                parts = (sub, name)
                if kind != "REGULAR":
                    vault_io.rename_beneath(self.root, parts, ("quarantine", f"{sub}.{uuid.uuid4().hex}.{name[:60]}"))
                    report["quarantined_links_or_special"] += 1
                    continue
                st = vault_io.stat_beneath(self.root, parts)
                if now_ts - st.st_mtime < older_than_seconds:
                    report["young_partials_left"] += 1
                    continue
                digest, _ = vault_io.hash_beneath(self.root, parts)
                ns = "objects" if sub == "staging" else "derived"
                committed = any(k == "DIRECTORY" and _exists(self.root, (ns, tdir, digest.hex()[:2], digest.hex()),
                                                              digest)
                                for tdir, k in vault_io.list_regular(self.root, (ns,)))
                if committed:
                    vault_io.unlink_beneath(self.root, parts)
                    report["committed_duplicates_removed"] += 1
                else:
                    vault_io.rename_beneath(self.root, parts, ("quarantine", f"{sub}.{uuid.uuid4().hex}.{name[:60]}"))
                    report["quarantined_partials"] += 1
        tdir = str(p.tenant_id)
        with self.db.tenant_tx(p.tenant_id) as t:
            known = {bytes(r["raw_sha256"]).hex() for r in t.q("SELECT raw_sha256 FROM vt.evidence")}
            known |= {bytes(r["sha256"]).hex() for r in t.q("SELECT sha256 FROM vt.derived_artifact")}
        for aa, kind in vault_io.list_regular(self.root, ("objects", tdir)):
            if kind != "DIRECTORY":
                continue
            for name, k2 in vault_io.list_regular(self.root, ("objects", tdir, aa)):
                report["objects_checked"] += 1
                if k2 != "REGULAR" or name not in known:
                    report["orphan_objects_reported"].append({"name": name, "kind": k2})
        self._audit(p, "vault.recover_staging", None, "SUCCESS", correlation_id,
                    {k: (len(v) if isinstance(v, list) else v) for k, v in report.items()})
        return report


def _exists(root: Path, parts: tuple[str, ...], digest: bytes) -> bool:
    try:
        d, _ = vault_io.hash_beneath(root, parts)
        return d == digest
    except vault_io.VaultError:
        return False
