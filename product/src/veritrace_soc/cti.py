"""Private, versioned CTI assertions and quality assessment (ENT-CTI; M16, SM-10; CAP-16-01/02).

Identity is tenant + collection + STIX id + asserted version (``modified``). A version is immutable: the same
version with the same RFC 8785 digest is a duplicate; with a different digest it is a conflict, quarantined
beside the untouched original. An older version never becomes current. Producer confidence, source
reliability and corroboration stay separate; no aggregate score is computed.
"""

from __future__ import annotations

import datetime as dt
import threading
from typing import Callable

from veritrace.errors import Forbidden, NotVisible, StateNotReady

from . import authz
from .audit import AuditSink
from .common import (ValidationFailed, bytes_digest, digest, iso, new_id, parse_rfc3339, require_enum, require_id,
                     require_text, system_clock)
from .model import Actor, EvidenceKind, EvidenceRef
from .stix import admit_envelope, ts_key
from .store import MemoryRepository, page, expect_revision

STATES = ("RECEIVED", "ACCEPTED", "QUARANTINED", "ACTIVE", "STALE", "SUPERSEDED", "REVOKED")
TRANSITIONS = {"RECEIVED": {"ACCEPTED", "QUARANTINED"}, "ACCEPTED": {"ACTIVE"},
               "ACTIVE": {"STALE", "SUPERSEDED", "REVOKED"}, "QUARANTINED": set(), "STALE": set(),
               "SUPERSEDED": set(), "REVOKED": set()}
ASSERTION_KINDS = ("OBSERVED_INDICATOR", "REPORTED_INDICATOR", "REPORTED_RELATIONSHIP", "INFERRED_RELATIONSHIP",
                   "REPORTED_CONTEXT")
RELIABILITY = ("A", "B", "C", "D", "E", "F", "UNKNOWN")   # Admiralty-style source reliability, never derived here
CLASSIFICATIONS = ("TLP:RED", "TLP:AMBER+STRICT", "TLP:AMBER", "TLP:GREEN", "TLP:CLEAR")
MALICIOUS_TYPES = {"malicious-activity", "compromised"}


def object_key(collection_id: str, stix_id: str, version: str) -> str:
    return f"{collection_id}|{stix_id}|{version}"


def disposition_claim(obj: dict) -> str:
    types = set(obj.get("indicator_types") or [])
    mal, ben = bool(types & MALICIOUS_TYPES), "benign" in types
    return "CONFLICTING_CLAIMS" if mal and ben else ("MALICIOUS_CLAIMED" if mal else
                                                    ("BENIGN_CLAIMED" if ben else "UNSPECIFIED"))


class CtiService:
    def __init__(self, repo: MemoryRepository, audit: AuditSink, clock=system_clock,
                 on_activated: Callable[[Actor, dict], object] | None = None):
        self.repo, self.audit, self.clock = repo, audit, clock
        self.on_activated = on_activated
        self._index: dict[str, dict[tuple[str, str], set[str]]] = {}
        self._ilock = threading.RLock()

    def _audit(self, actor, action, rid, outcome, cid, detail=None):
        self.audit.append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action=action,
                          resource_type="cti", resource_id=rid, outcome=outcome, correlation_id=cid, detail=detail)

    # --------------------------------------------------------------- matching index (tenant-partitioned)
    def _reindex(self, tenant_id: str, rec: dict) -> None:
        key = rec["key"]
        with self._ilock:
            idx = self._index.setdefault(tenant_id, {})
            for o in rec["observables"]:
                bucket = idx.setdefault((o["type"], o["value"]), set())
                if rec["state"] in ("ACTIVE", "STALE", "REVOKED"):
                    bucket.add(key)
                else:
                    bucket.discard(key)

    def candidates(self, tenant_id: str, obs_type: str, value: str) -> set[str]:
        with self._ilock:
            return set(self._index.get(tenant_id, {}).get((obs_type, value), ()))

    # --------------------------------------------------------------- collections and sources
    def create_collection(self, actor: Actor, *, collection_id: str, name: str, classification: str,
                          correlation_id: str) -> dict:
        authz.require(actor, "cti.prepare")
        require_id(collection_id, "collection_id")
        require_text(name, "name", max_len=200)
        require_enum(classification, CLASSIFICATIONS, "classification")
        rec = {"collection_id": collection_id, "name": name, "classification": classification,
               "created_by": actor.principal_id, "created_at": iso(self.clock()), "audience": []}
        with self.repo.transaction(actor.tenant_id) as tx:
            tx.insert("cti_collection", collection_id, rec)
        self._audit(actor, "cti.collection.create", collection_id, "SUCCESS", correlation_id)
        return self.repo.read(actor.tenant_id, "cti_collection", collection_id)

    def register_source(self, actor: Actor, *, source_id: str, name: str, reliability: str, basis: str,
                        correlation_id: str) -> dict:
        """Source reliability is an adjudicated input (CAP-16-02), never computed from confidence or matches."""
        authz.require(actor, "cti.assess")
        require_id(source_id, "source_id")
        require_text(name, "name", max_len=200)
        require_enum(reliability, RELIABILITY, "reliability")
        require_text(basis, "basis", max_len=1000)
        with self.repo.transaction(actor.tenant_id) as tx:
            cur = tx.get("cti_source", source_id)
            rec = {"source_id": source_id, "name": name, "reliability": reliability, "basis": basis,
                   "by": actor.principal_id, "at": iso(self.clock()),
                   "history": (cur["history"] if cur else []) + ([{k: cur[k] for k in ("reliability", "basis", "by",
                                                                                        "at")}] if cur else [])}
            if cur:
                tx.update("cti_source", source_id, rec, expected_revision=cur["revision"])
            else:
                tx.insert("cti_source", source_id, rec)
        self._audit(actor, "cti.source.register", source_id, "SUCCESS", correlation_id)
        return self.repo.read(actor.tenant_id, "cti_source", source_id)

    # --------------------------------------------------------------- intake (RECEIVED -> ACCEPTED/QUARANTINED)
    def receive(self, actor: Actor, *, collection_id: str, envelope: bytes, source_id: str, assertion_kind: str,
                evidence: list[dict] | None = None, predecessor: str | None = None,
                correlation_id: str) -> dict:
        authz.require(actor, "cti.prepare")
        require_enum(assertion_kind, ASSERTION_KINDS, "assertion_kind")
        require_id(source_id, "source_id")
        refs = [EvidenceRef.parse(x).to_dict() for x in (evidence or [])]
        if self.repo.read(actor.tenant_id, "cti_collection", collection_id) is None:
            raise NotVisible()
        env = admit_envelope(envelope)
        now = iso(self.clock())
        raw_digest = bytes_digest(envelope if isinstance(envelope, bytes) else envelope.encode())
        results = []
        with self.repo.transaction(actor.tenant_id) as tx:
            if predecessor is not None and tx.get("cti_object", predecessor) is None \
                    and tx.get("cti_quarantine", predecessor) is None:
                raise NotVisible()
            if not env.items:
                qid = new_id()
                tx.insert("cti_quarantine", qid, {"quarantine_id": qid, "collection_id": collection_id,
                                                  "reasons": env.issues, "envelope_digest": raw_digest,
                                                  "received_by": actor.principal_id, "received_at": now,
                                                  "object": None, "source_id": source_id})
                results.append({"outcome": "QUARANTINED", "reasons": env.issues, "quarantine_id": qid})
            for adm in env.items:
                if not adm.ok or env.issues:
                    qid = new_id()
                    tx.insert("cti_quarantine", qid, {
                        "quarantine_id": qid, "collection_id": collection_id, "reasons": adm.issues + env.issues,
                        "stix_id": adm.stix_id, "version": adm.version, "digest": adm.digest,
                        "envelope_digest": raw_digest, "received_by": actor.principal_id, "received_at": now,
                        "source_id": source_id, "state": "QUARANTINED", "predecessor": predecessor})
                    results.append({"outcome": "QUARANTINED", "stix_id": adm.stix_id, "version": adm.version,
                                    "reasons": adm.issues + env.issues, "quarantine_id": qid})
                    continue
                obj = adm.canonical
                if assertion_kind.endswith("RELATIONSHIP") != (adm.stix_type == "relationship"):
                    results.append({"outcome": "REJECTED", "stix_id": adm.stix_id, "version": adm.version,
                                    "reasons": ["ASSERTION_KIND_TYPE_MISMATCH"]})
                    continue
                key = object_key(collection_id, adm.stix_id, adm.version)
                cur = tx.get("cti_object", key)
                if cur is not None:
                    if cur["digest"] == adm.digest:
                        results.append({"outcome": "DUPLICATE", "key": key, "stix_id": adm.stix_id,
                                        "version": adm.version})
                        continue
                    cid = new_id()
                    tx.insert("cti_conflict", cid, {"conflict_id": cid, "key": key, "original_digest": cur["digest"],
                                                    "competing_digest": adm.digest, "competing_object": obj,
                                                    "source_id": source_id, "recorded_at": now, "state": "OPEN"})
                    results.append({"outcome": "CONFLICT_QUARANTINED", "key": key, "stix_id": adm.stix_id,
                                    "version": adm.version, "conflict_id": cid,
                                    "reasons": ["SAME_VERSION_DIFFERENT_DIGEST"]})
                    continue
                siblings = tx.scan("cti_object", lambda r: r["collection_id"] == collection_id
                                   and r["stix_id"] == adm.stix_id)
                newest = max((s["version"] for s in siblings if s["version"] != "unversioned-sco"),
                             key=ts_key, default=None)
                older = (newest is not None and adm.version != "unversioned-sco"
                         and ts_key(adm.version) < ts_key(newest))
                rec = {"key": key, "tenant_id": actor.tenant_id, "collection_id": collection_id,
                       "stix_id": adm.stix_id, "stix_type": adm.stix_type, "version": adm.version,
                       "digest": adm.digest, "object": obj, "state": "ACCEPTED", "assertion_kind": assertion_kind,
                       "source_id": source_id, "producer": obj.get("created_by_ref"),
                       "producer_confidence": obj.get("confidence"), "disposition_claim": disposition_claim(obj),
                       "valid_from": obj.get("valid_from"), "valid_until": obj.get("valid_until"),
                       "revoked_in_source": bool(obj.get("revoked", False)), "observables": adm.observables,
                       "matchable": bool(adm.observables), "warnings": adm.warnings, "evidence": refs,
                       "predecessor": predecessor, "older_than_latest_on_arrival": older,
                       "received_by": actor.principal_id, "received_at": now, "envelope_digest": raw_digest,
                       "history": [{"at": now, "actor": actor.principal_id, "from": "RECEIVED", "to": "ACCEPTED",
                                    "reason": "STIX_ADMISSION_PASSED"}]}
                tx.insert("cti_object", key, rec)
                results.append({"outcome": "ACCEPTED", "key": key, "stix_id": adm.stix_id, "version": adm.version,
                                "older_than_latest": older, "warnings": adm.warnings})
        self._audit(actor, "cti.receive", collection_id, "SUCCESS", correlation_id,
                    {"items": len(results), "envelope_digest": raw_digest})
        return {"envelope_issues": env.issues, "items": results}

    # --------------------------------------------------------------- lifecycle
    def activate(self, actor: Actor, key: str, *, policy_ref: str, reason: str, expected_revision: int,
                 correlation_id: str) -> dict:
        authz.require(actor, "cti.activate", resource_scoped=True)
        require_id(policy_ref, "policy_ref")
        require_text(reason, "reason", max_len=1000)
        now = iso(self.clock())
        changed = []
        with self.repo.transaction(actor.tenant_id) as tx:
            rec = tx.require("cti_object", key)
            expect_revision(rec, expected_revision)
            if rec["state"] != "ACCEPTED":
                raise StateNotReady(detail={"reason": f"INVALID_TRANSITION_{rec['state']}_TO_ACTIVE"})
            if rec["received_by"] == actor.principal_id:
                self._audit(actor, "cti.activate", key, "DENIED", correlation_id, {"reason": "SEPARATION_OF_DUTIES"})
                raise Forbidden(detail={"reason": "SEPARATION_OF_DUTIES"})
            sibs = tx.scan("cti_object", lambda r: r["collection_id"] == rec["collection_id"]
                           and r["stix_id"] == rec["stix_id"] and r["key"] != key)
            if rec["version"] != "unversioned-sco" and any(
                    s["state"] in ("ACTIVE", "STALE", "REVOKED", "SUPERSEDED") and s["version"] != "unversioned-sco"
                    and ts_key(s["version"]) > ts_key(rec["version"]) for s in sibs):
                self._audit(actor, "cti.activate", key, "REFUSED", correlation_id, {"reason": "OLDER_THAN_CURRENT"})
                raise StateNotReady(detail={"reason": "OLDER_THAN_CURRENT"})
            for s in sibs:
                if s["state"] == "ACTIVE":
                    to = "REVOKED" if rec["revoked_in_source"] else "SUPERSEDED"
                    s["history"].append({"at": now, "actor": actor.principal_id, "from": "ACTIVE", "to": to,
                                         "reason": f"{'revoked' if to == 'REVOKED' else 'superseded'} by {key}"})
                    s["state"] = to
                    changed.append(tx.update("cti_object", s["key"], s, expected_revision=s["revision"]))
            rec["history"].append({"at": now, "actor": actor.principal_id, "from": "ACCEPTED", "to": "ACTIVE",
                                   "reason": reason, "policy_ref": policy_ref})
            rec["state"], rec["activated_by"], rec["policy_ref"] = "ACTIVE", actor.principal_id, policy_ref
            if rec["revoked_in_source"]:
                rec["history"].append({"at": now, "actor": actor.principal_id, "from": "ACTIVE", "to": "REVOKED",
                                       "reason": "SOURCE_VERSION_DECLARES_REVOKED"})
                rec["state"] = "REVOKED"
            out = tx.update("cti_object", key, rec, expected_revision=expected_revision)
            if out["state"] == "ACTIVE" and out["matchable"]:
                tx.enqueue("CTI_CORRELATE", key, out["digest"])
        for r in changed + [out]:
            self._reindex(actor.tenant_id, r)
        self._audit(actor, "cti.activate", key, out["state"], correlation_id, {"policy_ref": policy_ref})
        if out["state"] == "ACTIVE" and self.on_activated is not None:
            self.on_activated(actor, out)
        return out

    def revoke(self, actor: Actor, key: str, *, reason: str, expected_revision: int, correlation_id: str) -> dict:
        authz.require(actor, "cti.revoke", resource_scoped=True)
        require_text(reason, "reason", max_len=1000)
        with self.repo.transaction(actor.tenant_id) as tx:
            rec = tx.require("cti_object", key)
            expect_revision(rec, expected_revision)
            if "REVOKED" not in TRANSITIONS[rec["state"]]:
                raise StateNotReady(detail={"reason": f"INVALID_TRANSITION_{rec['state']}_TO_REVOKED"})
            rec["history"].append({"at": iso(self.clock()), "actor": actor.principal_id, "from": rec["state"],
                                   "to": "REVOKED", "reason": reason})
            rec["state"] = "REVOKED"
            out = tx.update("cti_object", key, rec, expected_revision=expected_revision)
        self._reindex(actor.tenant_id, out)
        self._audit(actor, "cti.revoke", key, "SUCCESS", correlation_id)
        return out

    def refresh_staleness(self, actor: Actor, now: dt.datetime, *, correlation_id: str) -> list[str]:
        authz.require(actor, "cti.correlate.execute")
        n = iso(now)
        stale = []
        with self.repo.transaction(actor.tenant_id) as tx:
            for rec in tx.scan("cti_object", lambda r: r["state"] == "ACTIVE" and r["valid_until"] is not None):
                if ts_key(rec["valid_until"]) <= ts_key(n.replace("+00:00", "Z")):
                    rec["history"].append({"at": n, "actor": actor.principal_id, "from": "ACTIVE", "to": "STALE",
                                           "reason": "VALIDITY_WINDOW_EXPIRED"})
                    rec["state"] = "STALE"
                    self._reindex(actor.tenant_id, tx.update("cti_object", rec["key"], rec,
                                                             expected_revision=rec["revision"]))
                    stale.append(rec["key"])
        self._audit(actor, "cti.staleness", None, "SUCCESS", correlation_id, {"stale": len(stale)})
        return stale

    # --------------------------------------------------------------- quality (CAP-16-02)
    def assess(self, actor: Actor, key: str, *, now: dt.datetime, tenant_asset_observables: list[tuple[str, str]]
               | None = None, correlation_id: str) -> dict:
        authz.require(actor, "cti.assess", resource_scoped=True)
        rec = self.repo.read(actor.tenant_id, "cti_object", key)
        if rec is None:
            raise NotVisible()
        factors = {}
        recomputed = digest(rec["object"])
        factors["PROVENANCE_INTEGRITY"] = {"state": "ASSESSED", "digest_matches": recomputed == rec["digest"],
                                           "source_attributed": bool(rec["source_id"]),
                                           "producer_identity": rec["producer"]}
        vf, vu = rec["valid_from"], rec["valid_until"]
        n = iso(now)
        if vf is None:
            factors["FRESHNESS"] = {"state": "MISSING", "reason": "NO_VALIDITY_WINDOW"}
        else:
            nk = ts_key(n)
            status = ("NOT_YET_VALID" if nk < ts_key(vf) else
                      "EXPIRED" if vu is not None and nk >= ts_key(vu) else "WITHIN_VALIDITY")
            factors["FRESHNESS"] = {"state": "ASSESSED", "status": status, "valid_from": vf, "valid_until": vu,
                                    "evaluated_at": n}
        # corroboration: distinct independent origins sharing an observable; copies do not compound
        mine = {(o["type"], o["value"]) for o in rec["observables"]}
        own_origin = rec["producer"] or f"source:{rec['source_id']}"
        origins, copies, claims = set(), 0, {rec["disposition_claim"]}
        if mine:
            others = self.repo.scan(actor.tenant_id, "cti_object", lambda r: r["key"] != key and r["state"] in (
                "ACCEPTED", "ACTIVE") and {(o["type"], o["value"]) for o in r["observables"]} & mine)
            for o in others:
                origin = o["producer"] or f"source:{o['source_id']}"
                if o["digest"] == rec["digest"] or origin == own_origin or o["object"].get("x_veritrace_copied_from"):
                    copies += 1
                    continue
                origins.add(origin)
                claims.add(o["disposition_claim"])
            claims.discard("UNSPECIFIED")
            conflict = "MALICIOUS_CLAIMED" in claims and "BENIGN_CLAIMED" in claims or "CONFLICTING_CLAIMS" in claims
            factors["CORROBORATION"] = {"state": "CONFLICT" if conflict else "ASSESSED",
                                        "independent_origins": len(origins), "dependent_copies_excluded": copies,
                                        "origins": sorted(origins)}
        else:
            factors["CORROBORATION"] = {"state": "MISSING", "reason": "NO_MATCHABLE_OBSERVABLES"}
        if tenant_asset_observables is None:
            factors["RELEVANCE"] = {"state": "MISSING", "reason": "NO_ASSET_CONTEXT_SUPPLIED"}
        else:
            hits = sorted(mine & {(t, v) for t, v in tenant_asset_observables})
            factors["RELEVANCE"] = {"state": "ASSESSED", "asset_observable_matches": len(hits)}
        src = self.repo.read(actor.tenant_id, "cti_source", rec["source_id"])
        factors["RELIABILITY_CONFIDENCE"] = {
            "state": "ASSESSED" if src or rec["producer_confidence"] is not None else "MISSING",
            "producer_confidence": rec["producer_confidence"],
            "producer_confidence_semantics": "STIX confidence asserted by the producer; not calibrated here",
            "source_reliability": src["reliability"] if src else "UNKNOWN",
            "source_reliability_basis": src["basis"] if src else None}
        prior = self.repo.scan(actor.tenant_id, "cti_assessment", lambda a: a["key"] == key)
        aid = f"{key}#a{len(prior) + 1}"
        assessment = {"assessment_id": aid, "key": key, "version": len(prior) + 1, "object_digest": rec["digest"],
                      "factors": factors, "aggregate_score": None,
                      "note": "Factors are reported separately; no aggregate score or reliability percentage.",
                      "by": actor.principal_id, "at": n}
        with self.repo.transaction(actor.tenant_id) as tx:
            tx.insert("cti_assessment", aid, assessment)
        self._audit(actor, "cti.assess", key, "SUCCESS", correlation_id, {"assessment": aid})
        return assessment

    # --------------------------------------------------------------- reads
    def get(self, actor: Actor, key: str) -> dict:
        authz.require(actor, "cti.read", resource_scoped=True)
        rec = self.repo.read(actor.tenant_id, "cti_object", key)
        if rec is None:
            raise NotVisible()
        return rec

    def versions(self, actor: Actor, collection_id: str, stix_id: str) -> list[dict]:
        authz.require(actor, "cti.read", resource_scoped=True)
        rows = self.repo.scan(actor.tenant_id, "cti_object", lambda r: r["collection_id"] == collection_id
                              and r["stix_id"] == stix_id)
        if not rows:
            raise NotVisible()
        return sorted(rows, key=lambda r: ts_key(r["version"]) if r["version"] != "unversioned-sco" else (0,))

    def list(self, actor: Actor, *, collection_id: str | None = None, state: str | None = None, limit: int = 50,
             cursor: str | None = None) -> dict:
        authz.require(actor, "cti.read")
        if state is not None:
            require_enum(state, STATES, "state")
        rows = self.repo.scan(actor.tenant_id, "cti_object", lambda r: (collection_id is None or
                                                                       r["collection_id"] == collection_id)
                              and (state is None or r["state"] == state))
        items, nxt = page(rows, sort_key=lambda r: r["key"], limit=limit, cursor=cursor, cursor_key=lambda r: r["key"])
        return {"items": items, "next_cursor": nxt}

    def cti_ref(self, rec: dict) -> dict:
        return EvidenceRef(EvidenceKind.CTI_OBJECT, rec["stix_id"], rec["version"], rec["digest"]).to_dict()


def parse_stix_time(v: str | None) -> dt.datetime | None:
    return parse_rfc3339(v) if v else None
