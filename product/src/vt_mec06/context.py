"""Asset and organization context services (M04 on the M02 tenant boundary; IF-04; US-M04-001/002).

No competing identity or tenancy system: the tenant is the product tenant from the authenticated session,
principals are product principals, RLS is the product's. This module adds versioned assets, alias
revisions with effective intervals, as-of resolution and source-to-asset attribution.
"""

from __future__ import annotations

import datetime as dt
import uuid

from veritrace import audit
from veritrace.db import pgwire
from veritrace.errors import BadRequest, Conflict, NotVisible

from . import assets as A
from . import permissions as perm

_KEY = __import__("re").compile(r"^[A-Za-z0-9._:-]{8,128}$")


def _uuid_or_404(v) -> str:
    try:
        return str(uuid.UUID(str(v)))
    except ValueError as e:
        raise NotVisible() from e


def _aware(t: dt.datetime | None, name: str) -> dt.datetime | None:
    if t is not None and t.tzinfo is None:
        raise BadRequest(f"{name} needs a UTC offset")
    return t


def _rev(r) -> A.AliasRevision:
    return A.AliasRevision(str(r["alias_id"]), str(r["asset_id"]), r["asset_type"], r["alias_kind"], r["alias_value"],
                           r["valid_from"], r["valid_to"], r["status"], r["revision"])


class AssetService:
    def __init__(self, db):
        self.db = db

    def register_asset(self, p, *, asset_type: str, display_label: str, owner_ref: str, request_key: str,
                       correlation_id: str) -> dict:
        perm.require(p.roles, "asset.manage")
        if asset_type not in A.ASSET_TYPES or not _KEY.match(request_key or "") or \
                not (1 <= len(display_label or "") <= 200) or not (1 <= len(owner_ref or "") <= 200):
            raise BadRequest("asset registration fields are invalid")
        with self.db.tenant_tx(p.tenant_id) as t:
            prior = t.one("SELECT asset_id, version, asset_type, display_label, owner_ref, state FROM vt.asset "
                          "WHERE request_key = $1", request_key)
            if prior is not None:
                if (prior["asset_type"], prior["display_label"], prior["owner_ref"]) != (asset_type, display_label,
                                                                                        owner_ref):
                    raise Conflict("request key reused with different content")
                return dict(prior, asset_id=str(prior["asset_id"]), replayed=True)
            aid = str(uuid.uuid4())
            t.run("INSERT INTO vt.asset (tenant_id, asset_id, version, asset_type, display_label, owner_ref, state, "
                  "created_by, request_key) VALUES ($1,$2,1,$3,$4,$5,'ACTIVE',$6,$7)", p.tenant_id, aid, asset_type,
                  display_label, owner_ref, p.principal_id, request_key)
            audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="asset.register",
                         resource_type="asset", resource_id=aid, outcome="SUCCESS", correlation_id=correlation_id,
                         detail={"asset_type": asset_type, "version": 1})
        return {"asset_id": aid, "version": 1, "asset_type": asset_type, "display_label": display_label,
                "owner_ref": owner_ref, "state": "ACTIVE", "replayed": False}

    def revise_asset(self, p, *, asset_id: str, expected_version: int, request_key: str, correlation_id: str,
                     display_label: str | None = None, owner_ref: str | None = None, state: str | None = None) -> dict:
        perm.require(p.roles, "asset.manage")
        asset_id = _uuid_or_404(asset_id)
        if state is not None and state not in ("ACTIVE", "SUSPENDED", "RETIRED"):
            raise BadRequest("state is invalid")
        if not _KEY.match(request_key or ""):
            raise BadRequest("request key is invalid")
        with self.db.tenant_tx(p.tenant_id) as t:
            t.run("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", f"asset:{asset_id}")
            prior = t.one("SELECT asset_id, version FROM vt.asset WHERE request_key = $1", request_key)
            if prior is not None:
                return {"asset_id": str(prior["asset_id"]), "version": prior["version"], "replayed": True}
            cur = t.one("SELECT * FROM vt.asset WHERE asset_id=$1 ORDER BY version DESC LIMIT 1", asset_id)
            if cur is None:
                raise NotVisible()
            if cur["version"] != expected_version:
                raise Conflict("asset version changed", detail={"current_version": cur["version"]})
            v = cur["version"] + 1
            t.run("INSERT INTO vt.asset (tenant_id, asset_id, version, asset_type, display_label, owner_ref, state, "
                  "created_by, request_key) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)", p.tenant_id, asset_id, v,
                  cur["asset_type"], display_label or cur["display_label"], owner_ref or cur["owner_ref"],
                  state or cur["state"], p.principal_id, request_key)
            audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="asset.revise",
                         resource_type="asset", resource_id=asset_id, outcome="SUCCESS", correlation_id=correlation_id,
                         detail={"version": v, "previous_version": cur["version"]})
        return {"asset_id": asset_id, "version": v, "replayed": False}

    def add_alias(self, p, *, asset_id: str, kind: str, value: str, valid_from: dt.datetime,
                  valid_to: dt.datetime | None, request_key: str, correlation_id: str) -> dict:
        """Register an alias revision. Overlap with another asset is recorded DISPUTED and returned as 409."""
        perm.require(p.roles, "asset.manage")
        asset_id = _uuid_or_404(asset_id)
        _aware(valid_from, "valid_from")
        _aware(valid_to, "valid_to")
        if valid_from is None or not _KEY.match(request_key or ""):
            raise BadRequest("valid_from and request key are required")
        try:
            norm = A.normalize_alias(kind, value)
        except A.AliasError as e:
            raise BadRequest(e.reason) from e
        with self.db.tenant_tx(p.tenant_id) as t:
            t.run("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", f"alias:{p.tenant_id}:{kind}:{norm}")
            prior = t.one("SELECT alias_id, revision, status, competing FROM vt.asset_alias WHERE request_key=$1",
                          request_key)
            if prior is not None:
                return {"alias_id": str(prior["alias_id"]), "revision": prior["revision"], "status": prior["status"],
                        "competing": prior["competing"], "replayed": True}
            asset = t.one("SELECT version, asset_type, state FROM vt.asset WHERE asset_id=$1 ORDER BY version DESC "
                          "LIMIT 1", asset_id)
            if asset is None:
                raise NotVisible()
            if asset["state"] == "RETIRED":
                raise Conflict("asset is retired")
            existing = [_rev(r) for r in self._latest(t, kind=kind, value=norm)]
            try:
                status, competing = A.registration_disposition(existing, asset_id=asset_id,
                                                               asset_type=asset["asset_type"], kind=kind, value=norm,
                                                               valid_from=valid_from, valid_to=valid_to)
            except A.AliasError as e:
                raise BadRequest(e.reason) from e
            if status == "DUPLICATE":
                return {"alias_id": competing[0]["alias_id"], "revision": competing[0]["revision"],
                        "status": "ACTIVE", "competing": [], "replayed": True}
            alias_id = str(uuid.uuid4())
            t.run("INSERT INTO vt.asset_alias (tenant_id, alias_id, revision, asset_id, asset_version, asset_type, "
                  "alias_kind, alias_value, valid_from, valid_to, status, competing, created_by, request_key) "
                  "VALUES ($1,$2,1,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)", p.tenant_id, alias_id, asset_id,
                  asset["version"], asset["asset_type"], kind, norm, valid_from, valid_to, status,
                  competing or None, p.principal_id, request_key)
            audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="asset.alias.add",
                         resource_type="asset_alias", resource_id=alias_id,
                         outcome="SUCCESS" if status == "ACTIVE" else "CONFLICT", correlation_id=correlation_id,
                         detail={"asset_id": asset_id, "kind": kind, "status": status,
                                 "competing": [c["alias_id"] for c in competing]})
        out = {"alias_id": alias_id, "revision": 1, "status": status, "competing": competing, "replayed": False}
        if status == "DISPUTED":
            raise Conflict("alias overlaps another asset in the same interval; recorded as DISPUTED", detail=out)
        return out

    def retire_alias(self, p, *, alias_id: str, request_key: str, correlation_id: str) -> dict:
        perm.require(p.roles, "asset.manage")
        alias_id = _uuid_or_404(alias_id)
        with self.db.tenant_tx(p.tenant_id) as t:
            cur = t.one("SELECT * FROM vt.asset_alias WHERE alias_id=$1 ORDER BY revision DESC LIMIT 1", alias_id)
            if cur is None:
                raise NotVisible()
            prior = t.one("SELECT revision FROM vt.asset_alias WHERE request_key=$1", request_key)
            if prior is not None:
                return {"alias_id": alias_id, "revision": prior["revision"], "status": "RETIRED", "replayed": True}
            rev = cur["revision"] + 1
            t.run("INSERT INTO vt.asset_alias (tenant_id, alias_id, revision, asset_id, asset_version, asset_type, "
                  "alias_kind, alias_value, valid_from, valid_to, status, competing, created_by, request_key) "
                  "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'RETIRED',$11,$12,$13)", p.tenant_id, alias_id, rev,
                  cur["asset_id"], cur["asset_version"], cur["asset_type"], cur["alias_kind"], cur["alias_value"],
                  cur["valid_from"], cur["valid_to"], cur["competing"], p.principal_id, request_key)
            audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="asset.alias.retire",
                         resource_type="asset_alias", resource_id=alias_id, outcome="SUCCESS",
                         correlation_id=correlation_id, detail={"revision": rev})
        return {"alias_id": alias_id, "revision": rev, "status": "RETIRED", "replayed": False}

    @staticmethod
    def _latest(t, *, kind: str, value: str, known_at: dt.datetime | None = None):
        return t.q("SELECT DISTINCT ON (alias_id) * FROM vt.asset_alias WHERE alias_kind=$1 AND alias_value=$2 "
                   "AND ($3::timestamptz IS NULL OR created_at <= $3::timestamptz) "
                   "ORDER BY alias_id, revision DESC", kind, value, known_at)

    def resolve(self, p, *, kind: str, value: str, at: dt.datetime, asset_type: str | None = None,
                known_at: dt.datetime | None = None, correlation_id: str) -> dict:
        """As-of resolution (valid time ``at``), optionally as recorded at ``known_at`` for reproducibility."""
        perm.require(p.roles, "asset.resolve")
        _aware(at, "at")
        _aware(known_at, "known_at")
        try:
            norm = A.normalize_alias(kind, value)
        except A.AliasError as e:
            raise BadRequest(e.reason) from e
        with self.db.tenant_tx(p.tenant_id) as t:
            revs = [_rev(r) for r in self._latest(t, kind=kind, value=norm, known_at=known_at)]
            out = A.resolve(revs, kind=kind, value=norm, at=at, asset_type=asset_type)
            out["known_at"] = known_at.isoformat() if known_at else None
            audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="asset.resolve",
                         resource_type="asset_alias", resource_id=None, outcome="SUCCESS",
                         correlation_id=correlation_id, detail={"kind": kind, "status": out["status"]})
        return out

    def attribute_source(self, p, *, source_id: str, asset_id: str, asset_version: int, valid_from: dt.datetime,
                         valid_to: dt.datetime | None, basis: str, basis_ref: dict | None, correlation_id: str) -> dict:
        perm.require(p.roles, "asset.manage")
        asset_id = _uuid_or_404(asset_id)
        _aware(valid_from, "valid_from")
        _aware(valid_to, "valid_to")
        if basis not in ("DECLARED_BY_ADMIN", "ALIAS_RESOLUTION"):
            raise BadRequest("basis is invalid")
        aid = str(uuid.uuid4())
        try:
            with self.db.tenant_tx(p.tenant_id) as t:
                t.run("INSERT INTO vt.source_attribution (tenant_id, attribution_id, source_id, asset_id, asset_version,"
                      " valid_from, valid_to, basis, basis_ref, attributed_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
                      p.tenant_id, aid, source_id, asset_id, asset_version, valid_from, valid_to, basis, basis_ref,
                      p.principal_id)
                audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="asset.attribute_source",
                             resource_type="source_attribution", resource_id=aid, outcome="SUCCESS",
                             correlation_id=correlation_id,
                             detail={"source_id": source_id, "asset_id": asset_id, "asset_version": asset_version})
        except pgwire.DatabaseError as e:
            if e.sqlstate == "23503":           # unknown source or asset version in this tenant
                raise NotVisible() from e
            raise
        return {"attribution_id": aid, "source_id": source_id, "asset_id": asset_id, "asset_version": asset_version}

    @staticmethod
    def attribution_at(t, source_id: str, at: dt.datetime) -> dict:
        """Attributed context for a source at a time (used by provenance). Never a proof of origin."""
        rows = t.q("SELECT attribution_id, asset_id, asset_version, basis, valid_from, valid_to FROM "
                   "vt.source_attribution WHERE source_id=$1 AND valid_from <= $2 AND (valid_to IS NULL OR $2 < valid_to)"
                   " ORDER BY created_at", source_id, at)
        assets = {(str(r["asset_id"]), r["asset_version"]) for r in rows}
        refs = [{"attribution_id": str(r["attribution_id"]), "asset_id": str(r["asset_id"]),
                 "asset_version": r["asset_version"], "basis": r["basis"]} for r in rows]
        if not rows:
            return {"status": "UNATTRIBUTED", "as_of": at.isoformat()}
        if len(assets) > 1:
            return {"status": "CONFLICTING", "as_of": at.isoformat(), "candidates": refs}
        return {"status": "ATTRIBUTED", "as_of": at.isoformat(), **refs[0],
                "note": "attributed context, not proof of origin"}
