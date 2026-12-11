"""Portable verification packages (ENT-PACKAGE, SM-13) and producer-hosted verification runs.

Package format ``veritrace-lab.verification-package/v0`` (laboratory; P24 freezes the
canonical format). A deterministic ZIP with an inventory whose JCS bytes are signed with
the laboratory PACKAGE key. Every component carries its SHA-256 and size. The package
contains exact retained bytes only: original evidence, canonical manifest, signatures,
checkpoint, Merkle inclusion proof, exact Registry submission and response bytes, and
the producer's observations, which the verifier treats as hints, never as verdicts.

SM-13 separation of duties: the requester cannot approve (code check + DB CHECK), and
only APPROVED/RELEASED packages can be downloaded.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import logging
import subprocess
import sys
import tempfile
import uuid
import zipfile
from pathlib import Path

from veritrace_math import jcs, merkle

from . import __version__, audit
from .db.pool import Database
from .errors import Forbidden, NotVisible, StateNotReady
from .keys import KeyNotProvisioned
from .keys import PACKAGE_DOMAIN, Keyring
from .storage import ObjectStore

PACKAGE_SCHEMA = "veritrace-lab.verification-package/v1"  # MEC04: adds per-commitment chain-evidence.json
log = logging.getLogger(__name__)
_ZIP_TIME = (1980, 1, 1, 0, 0, 0)

LIMITATIONS = [
    "Isolated-laboratory profile: laboratory signing keys (LAB_ONLY_NOT_PD04); signer trust depends solely on the "
    "verifier's independently supplied trust configuration.",
    "Integrity establishes that exact bytes were committed; it does not establish source authenticity, "
    "completeness or factual correctness.",
    "Checkpoint and package signature encodings are laboratory formats pending P17 and P24.",
    "Producer observations in registry/*/producer-observation.json are hints and never a verdict.",
    "An upstream kind of TEST_DOUBLE means the commitment was observed against a simulated Registry and chain; "
    "it is not a genuine Compellio or blockchain commitment.",
]


def _dumps(obj) -> bytes:
    return json.dumps(obj, indent=2, sort_keys=True, default=str).encode("utf-8") + b"\n"


def build_zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name in sorted(files):
            info = zipfile.ZipInfo(name, date_time=_ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zf.writestr(info, files[name])
    return buf.getvalue()


class PackageService:
    def __init__(self, db: Database, store: ObjectStore, keyring: Keyring, verifier_trust_file: Path | None,
                 upstream_kind: str | None = None):
        self.db, self.store, self.keyring = db, store, keyring
        self.trust_file = verifier_trust_file
        # A TEST DOUBLE host can only ever produce a VERIFIED_SIMULATED disposition (PUB-01).
        self.verify_profile = "simulated-anchor" if upstream_kind == "TEST_DOUBLE" else "anchored"

    @staticmethod
    def _profile_subjects(t, payload: bytes) -> list[tuple[str, str]]:
        """The TAR_PROFILE intent whose TAR a record's ``@context`` names (same tenant, by RLS)."""
        try:
            ctx = json.loads(payload).get("@context")
        except (ValueError, AttributeError):
            return []
        if not isinstance(ctx, str):
            return []
        row = t.one("SELECT subject_id FROM vt.reg_intent WHERE subject_type = 'TAR_PROFILE' AND tar_id = $1", ctx)
        return [("TAR_PROFILE", row["subject_id"])] if row else []

    def _assemble(self, t, tenant_id: str, evidence_id: str, package_id: str) -> tuple[dict[str, bytes], dict]:
        ev = t.one("SELECT * FROM vt.evidence WHERE evidence_id = $1", evidence_id)
        if ev is None:
            raise NotVisible()
        man = t.one("SELECT * FROM vt.manifest WHERE evidence_id = $1", evidence_id)
        if ev["state"] != "PUBLISHED" or man is None:
            raise StateNotReady("Evidence must be sealed before a package can be prepared.")
        files: dict[str, bytes] = {}
        files["evidence/original.bin"] = self.store.read_verified(ev["storage_ref"], tenant_id, ev["raw_sha256"],
                                                                 expected_size=ev["size_bytes"])
        files["manifest/manifest.json"] = man["manifest_jcs"]
        files["manifest/manifest.sig.json"] = _dumps({
            "algorithm": "Ed25519", "key_id": man["key_id"], "domain": "VERITRACE/MANIFEST/v1",
            "signed_digest_sha256": man["manifest_sha256"].hex(), "signature_hex": man["signature"].hex()})
        ce = t.one("SELECT * FROM vt.chain_entry WHERE manifest_id = $1", man["manifest_id"])
        files["chain/checkpoint.json"] = ce["checkpoint_jcs"]
        files["chain/checkpoint.sig.json"] = _dumps({
            "algorithm": "Ed25519", "key_id": ce["key_id"], "domain": "VERITRACE-LAB/CHECKPOINT/v0",
            "signature_hex": ce["checkpoint_sig"].hex()})
        members = None
        bm = t.one("SELECT m.batch_id, m.leaf_index, b.size, b.root, b.tree_alg, b.state FROM vt.batch_member m "
                   "JOIN vt.batch b ON b.batch_id = m.batch_id WHERE m.manifest_id = $1", man["manifest_id"])
        if bm:
            members = t.q("SELECT manifest_sha256 FROM vt.batch_member WHERE batch_id = $1 ORDER BY leaf_index",
                          bm["batch_id"])
            tree = merkle.MerkleTree.from_manifest_digests([m["manifest_sha256"] for m in members])
            if tree.root != bm["root"]:
                raise RuntimeError("stored batch root does not match recomputed tree")
            files["merkle/inclusion.json"] = _dumps({
                "batch_id": bm["batch_id"], "tree_alg": bm["tree_alg"], "tree_size": bm["size"],
                "leaf_index": bm["leaf_index"], "root": bm["root"].hex(),
                "leaf": "SHA-256(0x00 || manifest_sha256)",
                "proof": [p.hex() for p in tree.inclusion_proof(bm["leaf_index"])]})
        subjects = [("EVIDENCE_MANIFEST", man["manifest_id"])] + ([("MERKLE_BATCH", bm["batch_id"])] if bm else [])
        # Profile TARs named by the records' @context travel with the package so the verifier can check them.
        for stype, sid in list(subjects):
            it = t.one("SELECT payload FROM vt.reg_intent WHERE subject_type = $1 AND subject_id = $2", stype, sid)
            for extra in (self._profile_subjects(t, it["payload"]) if it else []):
                if extra not in subjects:
                    subjects.append(extra)
        commitments = []
        for n, (stype, sid) in enumerate(subjects, start=1):
            it = t.one("SELECT * FROM vt.reg_intent WHERE subject_type = $1 AND subject_id = $2", stype, sid)
            if it is None or not it["tar_id"]:
                continue
            base = f"registry/{n:02d}-{stype.lower().replace('_', '-')}"
            files[f"{base}/submitted-payload.json"] = it["payload"]
            resp = t.one("SELECT response_body FROM vt.ext_attempt WHERE intent_id = $1 AND kind = 'DISPATCH' AND "
                         "state = 'RESPONDED' AND http_status IN (200,201) ORDER BY attempt_no DESC LIMIT 1",
                         it["intent_id"])
            if resp and resp["response_body"]:
                files[f"{base}/registry-response.json"] = resp["response_body"]
            bind = t.one("SELECT * FROM vt.ext_bind WHERE intent_id = $1 ORDER BY observed_at DESC LIMIT 1",
                         it["intent_id"])
            files[f"{base}/binding.json"] = _dumps({
                "subject_type": stype, "subject_id": sid, "tar_id": it["tar_id"],
                "registry_version": it["registry_version"], "profile": it["profile"],
                "producer_declared_upstream_kind": it["upstream_kind"],
                "chain_id": bind["chain_id"] if bind else None,
                "contract_address": bind["contract_address"] if bind else None})
            if bind and bind["evidence_profile"] == "MEC04_V1" and bind["tx_hash"]:
                # Producer-attested chain references. The verifier re-derives them and only compares.
                files[f"{base}/chain-evidence.json"] = _dumps({
                    "note": "Producer-attested references; the independent verifier re-derives and compares them.",
                    "evidence_profile": bind["evidence_profile"], "tx_hash": bind["tx_hash"],
                    "block_hash": bind["block_hash"], "block_number": bind["block_number"],
                    "log_index": bind["log_index"], "chain_index": bind["chain_index"],
                    "genesis_hash": bind["genesis_hash"], "receipt_status": bind["receipt_status"],
                    "confirmations_at_observation": bind["confirmations"],
                    "confirmation_status": bind["confirmation_status"],
                    "registry_receipt_id": bind["registry_receipt_id"]})
            files[f"{base}/producer-observation.json"] = _dumps({
                "note": "Producer observation; a hint for review, never a verdict.",
                "intent_state": it["state"], "intent_reason": it["reason"],
                "upstream_kind": it["upstream_kind"],
                "evidence_profile": it["evidence_profile"],
                "genuine_anchor": it["state"] == "VERIFIED" and it["upstream_kind"] == "GENUINE_LAB" and
                it["evidence_profile"] == "MEC04_V1",
                "binding_status": bind["status"] if bind else None,
                "chain_index": bind["chain_index"] if bind else None,
                "block_number": bind["block_number"] if bind else None,
                "block_hash": bind["block_hash"] if bind else None,
                "code_sha256": bind["code_sha256"] if bind else None})
            commitments.append({"subject_type": stype, "path": base, "intent_state": it["state"],
                                "producer_declared_upstream_kind": it["upstream_kind"]})
        keys = t.q("SELECT key_id, purpose, public_key FROM vt.keyref WHERE key_id IN ($1, $2) ORDER BY key_id",
                   man["key_id"], ce["key_id"])
        files["keys/public-key-hints.json"] = _dumps({
            "note": "Hints only. Trust comes from the verifier's independent configuration.",
            "keys": [{"key_id": k["key_id"], "purpose": k["purpose"], "public_key_hex": k["public_key"].hex()}
                     for k in keys]})
        inventory = {
            "schema": PACKAGE_SCHEMA, "package_id": package_id,
            "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "producer": {"product": "VERITRACE", "version": __version__, "profile": "isolated-laboratory"},
            "subject": {"tenant_id": str(tenant_id), "evidence_id": str(evidence_id),
                        "manifest_id": str(man["manifest_id"])},
            "components": [{"path": p, "sha256": hashlib.sha256(b).hexdigest(), "size": len(b)}
                           for p, b in sorted(files.items())],
            "commitments": commitments,
            "includes_merkle": bm is not None,
            "limitations": LIMITATIONS,
        }
        inv_bytes = jcs.canonicalize_value(inventory)
        try:
            key_id, sig = self.keyring.for_tenant(tenant_id).sign_domain(t, "PACKAGE", PACKAGE_DOMAIN, inv_bytes)
        except KeyNotProvisioned as e:
            raise StateNotReady("The package requires an active tenant signing key.") from e
        files["veritrace-package.json"] = inv_bytes
        files["veritrace-package.sig.json"] = _dumps({"algorithm": "Ed25519", "key_id": key_id,
                                                      "domain": "VERITRACE-LAB/PACKAGE/v0",
                                                      "signature_hex": sig.hex()})
        return files, {"includes_registry": bool(commitments), "includes_merkle": bm is not None}

    def create(self, principal, evidence_id: str, *, correlation_id: str) -> dict:
        try:
            uuid.UUID(str(evidence_id))
        except ValueError as e:
            raise NotVisible() from e
        package_id = str(uuid.uuid4())
        with self.db.tenant_tx(principal.tenant_id) as t:
            files, flags = self._assemble(t, principal.tenant_id, evidence_id, package_id)
            data = build_zip(files)
            ref = self.store.put_package(principal.tenant_id, package_id, data)
            digest = hashlib.sha256(data).digest()
            t.run("INSERT INTO vt.package (package_id, tenant_id, evidence_id, state, package_sha256, size_bytes, "
                  "storage_ref, includes_registry, includes_merkle, requested_by) "
                  "VALUES ($1,$2,$3,'APPROVAL_PENDING',$4,$5,$6,$7,$8,$9)", package_id, principal.tenant_id,
                  evidence_id, digest, len(data), ref, flags["includes_registry"], flags["includes_merkle"],
                  principal.principal_id)
            audit.append(t, tenant_id=principal.tenant_id, principal_id=principal.principal_id,
                         action="package.request", resource_type="package", resource_id=package_id,
                         outcome="SUCCESS", correlation_id=correlation_id,
                         detail={"package_sha256": digest.hex(), "evidence_id": str(evidence_id), **flags})
        return self.get(principal.tenant_id, package_id)

    def approve(self, principal, package_id: str, *, correlation_id: str) -> dict:
        refusal = None
        with self.db.tenant_tx(principal.tenant_id) as t:
            pk = t.one("SELECT * FROM vt.package WHERE package_id = $1 FOR UPDATE", package_id)
            if pk is None:
                refusal = (NotVisible(), "NOT_VISIBLE")
            elif str(pk["requested_by"]) == str(principal.principal_id):
                refusal = (Forbidden("The requester cannot approve their own package (separation of duties)."),
                           "SELF_APPROVAL")
            elif pk["state"] != "APPROVAL_PENDING":
                refusal = (StateNotReady(), "STATE_NOT_READY")
            else:
                self.store.read_package_verified(pk["storage_ref"], principal.tenant_id, pk["package_sha256"],
                                                 pk["size_bytes"])
                t.run("UPDATE vt.package SET state = 'APPROVED', approved_by = $2, approved_at = now() "
                      "WHERE package_id = $1", package_id, principal.principal_id)
                audit.append(t, tenant_id=principal.tenant_id, principal_id=principal.principal_id,
                             action="package.approve", resource_type="package", resource_id=package_id,
                             outcome="SUCCESS", correlation_id=correlation_id,
                             detail={"package_sha256": pk["package_sha256"].hex()})
            if refusal is not None:
                self._audit_approval_denial(t, principal, package_id if pk is not None else None,
                                            correlation_id, refusal[1])
        if refusal is not None:
            # Raise after commit so the denial remains in the audit chain.
            raise refusal[0]
        return self.get(principal.tenant_id, package_id)

    @staticmethod
    def _audit_approval_denial(t, principal, package_id: str | None, correlation_id: str, reason: str) -> None:
        audit.append(t, tenant_id=principal.tenant_id, principal_id=principal.principal_id,
                     action="package.approve", resource_type="package", resource_id=package_id,
                     outcome="DENIED", correlation_id=correlation_id, detail={"reason": reason})

    def audit_refused_approval(self, principal, package_id: str, *, correlation_id: str) -> None:
        """Record an HTTP role denial while disclosing a resource only to its requester."""
        with self.db.tenant_tx(principal.tenant_id) as t:
            own = t.one("SELECT 1 FROM vt.package WHERE package_id = $1 AND requested_by = $2",
                        package_id, principal.principal_id)
            owned = own is not None
            self._audit_approval_denial(t, principal, package_id if owned else None, correlation_id,
                                        "SELF_APPROVAL" if owned else "ROLE_DENIED")

    def download(self, principal, package_id: str, *, correlation_id: str) -> tuple[bytes, dict]:
        with self.db.tenant_tx(principal.tenant_id) as t:
            pk = t.one("SELECT * FROM vt.package WHERE package_id = $1 FOR UPDATE", package_id)
            if pk is None:
                raise NotVisible()
            if pk["state"] not in ("APPROVED", "RELEASED"):
                raise StateNotReady("The package has not been approved for release.")
            data = self.store.read_package_verified(pk["storage_ref"], principal.tenant_id, pk["package_sha256"],
                                                   pk["size_bytes"])
            if pk["state"] == "APPROVED":
                t.run("UPDATE vt.package SET state = 'RELEASED', released_at = now() WHERE package_id = $1", package_id)
            audit.append(t, tenant_id=principal.tenant_id, principal_id=principal.principal_id,
                         action="package.release", resource_type="package", resource_id=package_id,
                         outcome="SUCCESS", correlation_id=correlation_id,
                         detail={"package_sha256": pk["package_sha256"].hex()})
        return data, {"package_id": package_id, "sha256": pk["package_sha256"].hex()}

    def get(self, tenant_id: str, package_id: str) -> dict:
        try:
            uuid.UUID(str(package_id))
        except ValueError as e:
            raise NotVisible() from e
        with self.db.tenant_tx(tenant_id) as t:
            pk = t.one("SELECT package_id, evidence_id, state, package_sha256, size_bytes, includes_registry, "
                       "includes_merkle, requested_by, approved_by, approved_at, released_at, created_at "
                       "FROM vt.package WHERE package_id = $1", package_id)
            if pk is None:
                raise NotVisible()
            runs = t.q("SELECT run_id, host_kind, state, disposition, exit_code, created_at, completed_at "
                       "FROM vt.verify_run WHERE package_id = $1 ORDER BY created_at DESC", package_id)
        pk["package_sha256"] = pk["package_sha256"].hex()
        pk["verification_runs"] = runs
        return pk

    def list(self, tenant_id: str, evidence_id: str | None = None) -> list[dict]:
        with self.db.tenant_tx(tenant_id) as t:
            rows = t.q("SELECT package_id, evidence_id, state, package_sha256, size_bytes, includes_registry, "
                       "includes_merkle, created_at FROM vt.package WHERE ($1::uuid IS NULL OR evidence_id = $1::uuid) "
                       "ORDER BY created_at DESC LIMIT 200", evidence_id)
        for r in rows:
            r["package_sha256"] = r["package_sha256"].hex()
        return rows

    def verify(self, principal, package_id: str, *, correlation_id: str, timeout: float = 120.0) -> dict:
        """Run the separately executable verifier CLI on the stored package (diagnostic, producer-hosted)."""
        if self.trust_file is None or not Path(self.trust_file).exists():
            raise StateNotReady("No independent verifier trust configuration is installed on this host.")
        with self.db.tenant_tx(principal.tenant_id) as t:
            pk = t.one("SELECT * FROM vt.package WHERE package_id = $1", package_id)
            if pk is None:
                raise NotVisible()
            data = self.store.read_package_verified(pk["storage_ref"], principal.tenant_id, pk["package_sha256"],
                                                   pk["size_bytes"])
            run_id = str(uuid.uuid4())
            t.run("INSERT INTO vt.verify_run (run_id, tenant_id, package_id, host_kind, state, requested_by) "
                  "VALUES ($1,$2,$3,'PRODUCER_HOSTED_DIAGNOSTIC','CREATED',$4)", run_id, principal.tenant_id,
                  package_id, principal.principal_id)
        code = None
        try:
            # The independent process reads a private copy of the exact bytes checked through the vault opener.
            with tempfile.TemporaryDirectory(prefix="vt-verify-") as directory:
                package = Path(directory) / "evidence.zip"
                trust_copy = Path(directory) / "trust.json"
                package.write_bytes(data)
                trust_copy.write_bytes(Path(self.trust_file).read_bytes())
                proc = subprocess.run([sys.executable, "-s", "-m", "veritrace_verify", "verify", str(package),
                                       "--trust", str(trust_copy), "--profile", self.verify_profile, "--format", "json"],
                                      capture_output=True, timeout=timeout,
                                      env={"PYTHONPATH": str(Path(__file__).resolve().parents[1]), "PATH": "/usr/bin:/bin"})
            code = proc.returncode
            report = json.loads(proc.stdout) if proc.stdout else None
            if not isinstance(report, dict) or not isinstance(report.get("package"), dict) or \
                    not isinstance(report.get("checks"), list):
                raise ValueError("verifier output lacks the structured report")
            report["package"].pop("path", None)
            state = "COMPLETED"
        except subprocess.TimeoutExpired:
            report, state, code = {"error": "verifier timed out", "checks": []}, "ABORTED", None
        except ValueError:
            log.warning("Verifier report unavailable (run_id=%s, exit_code=%s)", run_id, code)
            report, state = {"error": "verifier produced no structured report", "checks": []}, "FAILED"
        except OSError:
            log.warning("Verifier could not start (run_id=%s)", run_id)
            report, state, code = {"error": "could not prepare or run verification", "checks": []}, "FAILED", None
        disposition = report.get("disposition") if isinstance(report, dict) else None
        with self.db.tenant_tx(principal.tenant_id) as t:
            t.run("UPDATE vt.verify_run SET state = $2, disposition = $3, exit_code = $4, report = $5, "
                  "completed_at = now() WHERE run_id = $1", run_id, state, disposition, code, report)
            audit.append(t, tenant_id=principal.tenant_id, principal_id=principal.principal_id,
                         action="package.verify", resource_type="package", resource_id=package_id,
                         outcome="SUCCESS" if state == "COMPLETED" else "FAILED", correlation_id=correlation_id,
                         detail={"run_id": run_id, "disposition": disposition, "exit_code": code,
                                 "host_kind": "PRODUCER_HOSTED_DIAGNOSTIC"})
        return {"run_id": run_id, "state": state, "disposition": disposition, "exit_code": code, "report": report,
                "host_kind": "PRODUCER_HOSTED_DIAGNOSTIC", "profile": self.verify_profile,
                "genuine_anchoring": bool(isinstance(report, dict) and report.get("genuine_anchoring")),
                "note": "Run on the producer host for display; independent acceptance requires the recipient's own run."}
