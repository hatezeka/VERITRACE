"""P28 BCBCTI: submission-intent contracts and a read-only TAXII 2.1 adapter (M17; SM-11; CAP-17-01..03).

Contract sources (verified, not assumed):
* pinned upstream compellio/bcbcti@0670c345a2ebb01cdeb5ce041bb587f8a0d63871 (docs/integrations/
  BCBCTI_API_CONTRACTS.md, CTI01-CTI08) and the P04.02.01 compatibility build;
* genuine laboratory exchanges recorded in docs/evidence/P04.02.02 (HTTP_EVIDENCE.jsonl, TAXII_READ_CONTRACT.json).

Write boundary. There is no POST code path. ``ReadOnlyTransport`` exposes ``get`` only, and
``ShareService.approve_intent`` ends in BLOCKED (GENUINE_WRITE_NOT_AUTHORIZED). ``dispatch`` always raises.
A status acknowledgment is never per-item success, an HTTP 200 is never verification, a manifest entry is never
a verified TAR binding (that needs M12 Registry and chain verification), and a timeout never triggers a resend.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import ipaddress
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Protocol

from veritrace.errors import Forbidden, NotVisible, StateNotReady
from veritrace_math import jcs

from . import authz
from .audit import AuditSink
from .common import (ValidationFailed, strict_json, bytes_digest, canonical, iso, new_id, require_id, require_text, stable_id,
                     system_clock)
from .cti import CtiService
from .model import Actor
from .stix import admit_object, ts_key
from .store import MemoryRepository, expect_revision

TAXII_MEDIA = "application/taxii+json;version=2.1"
PINNED_UPSTREAM = {"repository": "compellio/bcbcti", "commit": "0670c345a2ebb01cdeb5ce041bb587f8a0d63871",
                   "build": "pinned source + P04.02.01 Windows compatibility patch (lab only)"}
UPSTREAM_KINDS = ("GENUINE_LAB", "RECORDED_GENUINE_REPLAY", "TEST_DOUBLE")
LOOPBACK = {"127.0.0.1", "::1", "localhost"}
DUPLICATE_MESSAGE = "duplicate object"


class WriteNotAuthorized(Forbidden):
    code = "GENUINE_WRITE_NOT_AUTHORIZED"
    public_message = "External BCBCTI writes are not authorized for this component."


# ----------------------------------------------------------------------------------------- transport

@dataclass(frozen=True)
class HttpObservation:
    method: str
    url: str
    status: int | None
    headers: dict
    body: bytes
    started_at: str
    finished_at: str
    error: str | None = None
    source: str = "LIVE"                 # LIVE | RECORDED_GENUINE_REPLAY | TEST_DOUBLE
    body_withheld: bool = False          # recorded evidence kept only a sanitized summary of this body

    @property
    def response_sha256(self) -> str:
        return hashlib.sha256(self.body).hexdigest()

    def summary(self) -> dict:
        return {"method": self.method, "url": self.url, "status": self.status,
                "content_type": self.headers.get("content-type"), "response_sha256": self.response_sha256,
                "bytes": len(self.body), "error": self.error, "source": self.source,
                "body_withheld": self.body_withheld, "started_at": self.started_at, "finished_at": self.finished_at}


class ReadOnlyTransport(Protocol):
    kind: str

    def get(self, url: str, *, accept: str, timeout_s: float) -> HttpObservation: ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # noqa: D401 - refuse every redirect (no off-host following)
        return None


class LoopbackHttpTransport:
    """GET-only HTTP client for the isolated laboratory. Non-loopback hosts are refused (no scanning)."""

    kind = "GENUINE_LAB"

    def __init__(self, *, max_bytes: int = 4 * 1024 * 1024, clock=system_clock):
        self.max_bytes, self.clock = max_bytes, clock
        self._opener = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))

    def get(self, url: str, *, accept: str, timeout_s: float) -> HttpObservation:
        u = urllib.parse.urlsplit(url)
        host = u.hostname or ""
        try:
            is_loop = host in LOOPBACK or ipaddress.ip_address(host).is_loopback
        except ValueError:
            is_loop = False
        if u.scheme != "http" or not is_loop:
            raise ValidationFailed(["NON_LOOPBACK_TARGET_REFUSED"])
        started = iso(self.clock())
        req = urllib.request.Request(url, method="GET", headers={"Accept": accept})
        try:
            with self._opener.open(req, timeout=timeout_s) as r:
                body = r.read(self.max_bytes + 1)
                status, headers = r.status, {k.lower(): v for k, v in r.headers.items()}
        except urllib.error.HTTPError as e:
            body = e.read(self.max_bytes + 1)
            status, headers = e.code, {k.lower(): v for k, v in e.headers.items()}
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            return HttpObservation("GET", url, None, {}, b"", started, iso(self.clock()), type(e).__name__)
        if len(body) > self.max_bytes:
            return HttpObservation("GET", url, status, headers, b"", started, iso(self.clock()), "RESPONSE_TOO_LARGE")
        return HttpObservation("GET", url, status, headers, body, started, iso(self.clock()))


@dataclass(frozen=True)
class BcbctiProfile:
    base_url: str
    kind: str
    collection_ids: tuple[str, ...]
    timeout_s: float = 5.0
    max_polls: int = 10
    poll_interval_s: float = 0.5
    page_limit: int | None = 50          # None: send no limit (server default page size)
    max_pages: int = 20

    def __post_init__(self) -> None:
        if self.kind not in UPSTREAM_KINDS:
            raise ValidationFailed(["INVALID_UPSTREAM_KIND"])
        for c in self.collection_ids:
            require_id(c, "collection_id")
        if not 1 <= self.max_polls <= 100 or (self.page_limit is not None and not 1 <= self.page_limit <= 1000) \
                or not 1 <= self.max_pages <= 1000:
            raise ValidationFailed(["INVALID_BOUNDS"])


# ----------------------------------------------------------------------------------------- pure classifiers

def _json(obs: HttpObservation):
    try:
        return strict_json(obs.body)
    except Exception:  # noqa: BLE001
        return None


def _taxii_media(obs: HttpObservation) -> bool:
    ct = (obs.headers.get("content-type") or "").replace(" ", "").lower()
    return ct.startswith("application/taxii+json;version=2.1")


def classify_http_failure(obs: HttpObservation) -> tuple[str, str]:
    """(SM-11 disposition, reason) for a non-success read, from the genuine wire behaviour observed in P04.02.02."""
    if obs.error is not None or obs.status is None:
        return "AMBIGUOUS", f"TRANSPORT_{obs.error or 'NO_STATUS'}"
    s = obs.status
    if s == 404 and not obs.body:
        return "UNAVAILABLE", "NOT_FOUND_EMPTY_BODY"                     # malformed status id (recorded)
    if s == 404:
        return "UNAVAILABLE", "NOT_FOUND"                                # collection or object absent
    if s == 500:
        return "INDETERMINATE", "UPSTREAM_INTERNAL_ERROR"               # e.g. well-formed unknown status id
    if s == 400:
        return "BLOCKED", "REQUEST_REJECTED_AS_INVALID"
    if s in (401, 403):
        return "BLOCKED", "ACCESS_DENIED"
    if s in (406, 415):
        return "UNAVAILABLE", "MEDIA_NEGOTIATION_FAILED"
    return "AMBIGUOUS", f"UNEXPECTED_HTTP_{s}"


def _count(v) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None


def classify_status(obs: HttpObservation, expected: list[tuple[str, str]]) -> dict:
    """Classify one StatusResource read per item. Acknowledgment or HTTP 200 alone is never success."""
    base = {"observation": obs.summary(), "items": {}, "unexpected_items": [], "upstream_status": None}
    if obs.status != 200:
        disp, reason = classify_http_failure(obs)
        base.update(aggregate=disp, reason=reason, terminal=False)
        for k in expected:
            base["items"][f"{k[0]}|{k[1]}"] = {"state": disp, "reason": reason}
        return base
    doc = _json(obs) if _taxii_media(obs) else None
    problems = []
    if not isinstance(doc, dict):
        problems.append("NOT_A_TAXII_JSON_OBJECT")
        doc = {}
    st = doc.get("status")
    counts = {k: _count(doc.get(k)) for k in ("total_count", "success_count", "failure_count", "pending_count")}
    if st not in ("pending", "complete") or not isinstance(doc.get("id"), str):
        problems.append("STATUS_FIELDS")
    if None in counts.values():
        problems.append("STATUS_COUNTS")
    lists = {}
    for name, cname in (("successes", "success_count"), ("failures", "failure_count"), ("pendings", "pending_count")):
        v = doc.get(name, [])
        if not isinstance(v, list) or any(not isinstance(x, dict) or not isinstance(x.get("id"), str) for x in v):
            problems.append(f"STATUS_LIST_{name.upper()}")
            v = []
        if counts.get(cname) is not None and len(v) != counts[cname]:
            problems.append("STATUS_LIST_COUNT_MISMATCH")
        lists[name] = v
    if None not in counts.values() and counts["total_count"] != (counts["success_count"] + counts["failure_count"]
                                                                  + counts["pending_count"]):
        problems.append("STATUS_TOTAL_MISMATCH")
    if st == "complete" and counts.get("pending_count"):
        problems.append("COMPLETE_WITH_PENDING")
    base["upstream_status"] = {"id": doc.get("id"), "status": st, **counts}
    if problems:
        base.update(aggregate="AMBIGUOUS", reason="MALFORMED_STATUS:" + ",".join(sorted(set(problems))),
                    terminal=False)
        for k in expected:
            base["items"][f"{k[0]}|{k[1]}"] = {"state": "AMBIGUOUS", "reason": "MALFORMED_STATUS"}
        return base
    seen = {}
    for x in lists["successes"]:
        seen[(x["id"], x.get("version"))] = {"state": "MANIFEST_PENDING", "reason": "UPSTREAM_SUCCESS_AWAITING_MANIFEST",
                                             "receipt_id": x.get("x_bcbcti_registry_receipt_id")}
    for x in lists["pendings"]:
        seen[(x["id"], x.get("version"))] = {"state": "STATUS_PENDING", "reason": "UPSTREAM_PENDING",
                                             "receipt_id": x.get("x_bcbcti_registry_receipt_id")}
    for x in lists["failures"]:
        msg = x.get("message") if isinstance(x.get("message"), str) else None
        seen[(x["id"], x.get("version"))] = (
            {"state": "REJECTED", "reason": "DUPLICATE_OBJECT_UPSTREAM", "message": msg}
            if msg == DUPLICATE_MESSAGE else {"state": "REJECTED", "reason": "UPSTREAM_REJECTED", "message": msg})
    for k in expected:
        base["items"][f"{k[0]}|{k[1]}"] = seen.pop(k, {"state": "STATUS_PENDING" if st == "pending" else "AMBIGUOUS",
                                                       "reason": "ITEM_NOT_REPORTED"})
    base["unexpected_items"] = [{"id": i, "version": v, **s} for (i, v), s in sorted(seen.items(),
                                                                                    key=lambda kv: str(kv[0]))]
    states = {v["state"] for v in base["items"].values()}
    if states <= {"MANIFEST_PENDING"}:
        agg = "MANIFEST_PENDING"
    elif states <= {"REJECTED"}:
        agg = "REJECTED"
    elif states <= {"STATUS_PENDING"}:
        agg = "STATUS_PENDING"
    elif "AMBIGUOUS" in states:
        agg = "AMBIGUOUS"
    else:
        agg = "PARTIAL"
    base.update(aggregate=agg, reason=None, terminal=(st == "complete" and "STATUS_PENDING" not in states))
    return base


def poll_status(transport: ReadOnlyTransport, profile: BcbctiProfile, status_id: str,
                expected: list[tuple[str, str]], *, sleep: Callable[[float], None] = time.sleep) -> dict:
    """Bounded polling. Stops on a terminal complete status, an unavailable/indeterminate read or max polls."""
    require_id(status_id, "status_id")
    url = f"{profile.base_url}/api/status/{urllib.parse.quote(status_id, safe='')}"
    rounds = []
    for i in range(profile.max_polls):
        c = classify_status(transport.get(url, accept=TAXII_MEDIA, timeout_s=profile.timeout_s), expected)
        rounds.append(c)
        if c["terminal"] or c["aggregate"] in ("UNAVAILABLE", "INDETERMINATE", "BLOCKED", "AMBIGUOUS"):
            break
        if i + 1 < profile.max_polls:
            sleep(profile.poll_interval_s)
    last = rounds[-1]
    exhausted = not last["terminal"] and last["aggregate"] == "STATUS_PENDING" and len(rounds) == profile.max_polls
    return {"status_id": status_id, "polls": len(rounds), "final": last, "rounds": rounds,
            "bounded_exhaustion": exhausted, "resend_performed": False}


def read_manifest(transport: ReadOnlyTransport, profile: BcbctiProfile, collection_id: str, *,
                  added_after: str | None = None) -> dict:
    """Read the collection manifest with TAXII paging. Detects the recorded paging defect (no progress)."""
    if collection_id not in profile.collection_ids:
        return {"completeness": "BLOCKED", "reason": "COLLECTION_NOT_IN_VERIFIED_PROFILE", "entries": [],
                "pages": []}
    seen: dict[tuple[str, str], dict] = {}
    pages, cursor, nxt = [], added_after, None
    for _ in range(profile.max_pages):
        q = {"limit": str(profile.page_limit)} if profile.page_limit is not None else {}
        if nxt:
            q["next"] = nxt
        elif cursor:
            q["added_after"] = cursor
        url = f"{profile.base_url}/api/collections/{urllib.parse.quote(collection_id, safe='')}/manifest"
        if q:
            url += "?" + urllib.parse.urlencode(q)
        obs = transport.get(url, accept=TAXII_MEDIA, timeout_s=profile.timeout_s)
        pages.append(obs.summary())
        if obs.status != 200:
            disp, reason = classify_http_failure(obs)
            return {"completeness": disp, "reason": reason, "entries": list(seen.values()), "pages": pages}
        doc = _json(obs) if _taxii_media(obs) else None
        if not isinstance(doc, dict) or not isinstance(doc.get("objects", []), list):
            return {"completeness": "AMBIGUOUS", "reason": "MALFORMED_MANIFEST", "entries": list(seen.values()),
                    "pages": pages}
        new = 0
        for e in doc.get("objects", []):
            if isinstance(e, dict) and isinstance(e.get("id"), str) and isinstance(e.get("version"), str):
                k = (e["id"], e["version"])
                if k not in seen:
                    seen[k] = {kk: e.get(kk) for kk in ("id", "version", "date_added", "x_bcbcti_registry_tar_id",
                                                        "x_bcbcti_registry_receipt_id",
                                                        "x_bcbcti_registry_version_id")}
                    new += 1
        if not doc.get("more"):
            return {"completeness": "COMPLETE", "reason": None, "entries": list(seen.values()), "pages": pages}
        if new == 0:
            return {"completeness": "INDETERMINATE", "reason": "PAGINATION_DEFECT_NO_PROGRESS",
                    "entries": list(seen.values()), "pages": pages}
        nxt = doc.get("next") if isinstance(doc.get("next"), str) and doc.get("next") else None
        cursor = obs.headers.get("x-taxii-date-added-last") or cursor
        if nxt is None and cursor is None:
            return {"completeness": "INDETERMINATE", "reason": "MORE_WITHOUT_CONTINUATION",
                    "entries": list(seen.values()), "pages": pages}
    return {"completeness": "INDETERMINATE", "reason": "PAGE_BOUND_REACHED", "entries": list(seen.values()),
            "pages": pages}


def bind_items(manifest: dict, items: list[dict]) -> list[dict]:
    """Per-item manifest association. Exact (id, version) only; never the latest version as a substitute."""
    by_key = {(e["id"], e["version"]): e for e in manifest["entries"]}
    by_id: dict[str, list[str]] = {}
    for e in manifest["entries"]:
        by_id.setdefault(e["id"], []).append(e["version"])
    out = []
    for it in items:
        e = by_key.get((it["stix_id"], it["version"]))
        res = {"stix_id": it["stix_id"], "version": it["version"], "object_digest": it.get("object_digest")}
        if e is None:
            others = sorted(by_id.get(it["stix_id"], []))
            res.update(binding="MISSING" if manifest["completeness"] == "COMPLETE" else "INDETERMINATE",
                       reason="EXACT_VERSION_ABSENT" if others else "NO_MANIFEST_ENTRY", other_versions=others,
                       substituted_latest=False)
        elif not (e.get("x_bcbcti_registry_tar_id") and e.get("x_bcbcti_registry_receipt_id")
                  and e.get("x_bcbcti_registry_version_id") is not None):
            res.update(binding="MISSING", reason="MANIFEST_EXTENSIONS_ABSENT", entry=e)
        elif it.get("receipt_id") and it["receipt_id"] != e["x_bcbcti_registry_receipt_id"]:
            res.update(binding="BLOCKED", reason="RECEIPT_MISMATCH", entry=e)
        else:
            res.update(binding="INDETERMINATE", reason="OBSERVED_PENDING_M12_REGISTRY_AND_CHAIN_VERIFICATION",
                       entry=e, tar_id=e["x_bcbcti_registry_tar_id"],
                       tar_version=e["x_bcbcti_registry_version_id"], receipt_id=e["x_bcbcti_registry_receipt_id"])
        out.append(res)
    return out


def verify_artifact(transport: ReadOnlyTransport, profile: BcbctiProfile, token: str) -> dict:
    """Content-addressed artifact read (compatibility build): base64url(SHA-256(body)) must equal the token."""
    if not isinstance(token, str) or len(token) != 43 or any(
            c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in token):
        return {"result": "INVALID", "reason": "MALFORMED_TOKEN_NOT_REQUESTED"}
    obs = transport.get(f"{profile.base_url}/objects/{token}.json", accept="application/json",
                        timeout_s=profile.timeout_s)
    if obs.status != 200:
        disp, reason = classify_http_failure(obs)
        return {"result": disp, "reason": reason, "observation": obs.summary()}
    calc = base64.urlsafe_b64encode(hashlib.sha256(obs.body).digest()).rstrip(b"=").decode()
    if obs.body_withheld:
        return {"result": "INDETERMINATE", "reason": "RECORDED_BODY_WITHHELD", "observation": obs.summary()}
    stix = _json(obs)
    return {"result": "VALID" if calc == token else "INVALID",
            "reason": "CONTENT_ADDRESS_MATCH" if calc == token else "CONTENT_ADDRESS_MISMATCH",
            "computed": calc, "stix_id": stix.get("id") if isinstance(stix, dict) else None,
            "stix_version": stix.get("modified") if isinstance(stix, dict) else None,
            "observation": obs.summary()}


# ----------------------------------------------------------------------------------------- intents (SM-11)

class ShareService:
    """ENT-CTI_SHARE intents with local duplicate/conflict/older classification. No external effect exists."""

    def __init__(self, repo: MemoryRepository, audit: AuditSink, cti: CtiService, clock=system_clock):
        self.repo, self.audit, self.cti, self.clock = repo, audit, cti, clock

    def _audit(self, actor, action, rid, outcome, cid, detail=None):
        self.audit.append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action=action,
                          resource_type="cti_share", resource_id=rid, outcome=outcome, correlation_id=cid,
                          detail=detail)

    # audience (CAP-17-03)
    def request_audience(self, actor: Actor, *, collection_id: str, audience_id: str, correlation_id: str) -> dict:
        authz.require(actor, "bcbcti.audience.request")
        require_id(audience_id, "audience_id")
        gid = stable_id("grant", actor.tenant_id, collection_id, audience_id, iso(self.clock()))
        with self.repo.transaction(actor.tenant_id) as tx:
            if tx.get("cti_collection", collection_id) is None:
                raise NotVisible()
            tx.insert("cti_audience", gid, {"grant_id": gid, "collection_id": collection_id, "audience_id": audience_id,
                                            "state": "PENDING", "requested_by": actor.principal_id,
                                            "history": [{"at": iso(self.clock()), "to": "PENDING",
                                                         "actor": actor.principal_id}]})
        self._audit(actor, "bcbcti.audience.request", gid, "SUCCESS", correlation_id)
        return self.repo.read(actor.tenant_id, "cti_audience", gid)

    def decide_audience(self, actor: Actor, grant_id: str, *, to: str, reason: str, expected_revision: int,
                        correlation_id: str) -> dict:
        authz.require(actor, "bcbcti.audience.approve", resource_scoped=True)
        require_text(reason, "reason", max_len=500)
        allowed = {"PENDING": {"ACTIVE", "DECLINED"}, "ACTIVE": {"REVOKED"}}
        with self.repo.transaction(actor.tenant_id) as tx:
            g = tx.require("cti_audience", grant_id)
            expect_revision(g, expected_revision)
            if to not in allowed.get(g["state"], set()):
                raise StateNotReady(detail={"reason": f"INVALID_TRANSITION_{g['state']}_TO_{to}"})
            if to == "ACTIVE" and g["requested_by"] == actor.principal_id:
                raise Forbidden(detail={"reason": "SEPARATION_OF_DUTIES"})
            g["history"].append({"at": iso(self.clock()), "from": g["state"], "to": to, "actor": actor.principal_id,
                                 "reason": reason})
            g["state"] = to
            out = tx.update("cti_audience", grant_id, g, expected_revision=expected_revision)
        self._audit(actor, "bcbcti.audience.decide", grant_id, to, correlation_id)
        return out

    def _granted(self, tenant_id: str, collection_id: str) -> set[str]:
        return {g["audience_id"] for g in self.repo.scan(tenant_id, "cti_audience", lambda g: g["collection_id"]
                                                         == collection_id and g["state"] == "ACTIVE")}

    # intents
    def prepare_intent(self, actor: Actor, *, keys: list[str], target_collection: str, audience: list[str],
                       profile: BcbctiProfile, upstream_manifest: dict | None = None,
                       correlation_id: str) -> dict:
        authz.require(actor, "bcbcti.share.request")
        if not keys or len(keys) > 100:
            raise ValidationFailed(["INTENT_ITEM_COUNT"])
        audience = sorted({require_id(a, "audience_id") for a in audience})
        if not audience:
            raise ValidationFailed(["AUDIENCE_REQUIRED"])
        recs = []
        for k in keys:
            r = self.repo.read(actor.tenant_id, "cti_object", k)
            if r is None:
                raise NotVisible()
            recs.append(r)
        prior = self.repo.scan(actor.tenant_id, "cti_share", lambda s: s["target_collection"] == target_collection)
        known: dict[str, list[tuple[str, str]]] = {}       # stix_id -> [(version, digest|None)]
        for s in prior:
            for it in s["items"]:
                if it["local_class"] == "ADMISSIBLE":
                    known.setdefault(it["stix_id"], []).append((it["version"], it["object_digest"]))
        for e in (upstream_manifest or {}).get("entries", []):
            known.setdefault(e["id"], []).append((e["version"], None))
        items, objects = [], []
        for r in recs:
            adm = admit_object(r["object"])
            it = {"key": r["key"], "stix_id": r["stix_id"], "version": r["version"], "object_digest": r["digest"]}
            versions = known.get(r["stix_id"], [])
            same = [d for v, d in versions if v == r["version"]]
            newer = [v for v, _ in versions if v != "unversioned-sco" and r["version"] != "unversioned-sco"
                     and ts_key(v) > ts_key(r["version"])]
            if r["state"] != "ACTIVE":
                cls, reason = "BLOCKED", f"LOCAL_STATE_{r['state']}"
            elif not adm.ok or adm.digest != r["digest"]:
                cls, reason = "BLOCKED", "STIX_ADMISSION_FAILED"
            elif r["collection_id"] and audience and not set(audience) <= self._granted(actor.tenant_id,
                                                                                         r["collection_id"]):
                cls, reason = "BLOCKED", "AUDIENCE_NOT_GRANTED"
            elif same and any(d is not None and d != r["digest"] for d in same):
                cls, reason = "CONFLICT", "SAME_VERSION_DIFFERENT_DIGEST"
            elif same and any(d is not None for d in same):
                cls, reason = "DUPLICATE", "SAME_VERSION_SAME_DIGEST_ALREADY_INTENDED"
            elif same:
                cls, reason = "BLOCKED", "SAME_VERSION_OBSERVED_UPSTREAM_DIGEST_UNVERIFIED"
            elif newer:
                cls, reason = "OLDER_VERSION", "NEWER_VERSION_ALREADY_INTENDED_OR_OBSERVED"
            else:
                cls, reason = "ADMISSIBLE", None
            it.update(local_class=cls, reason=reason, state="PREPARED" if cls == "ADMISSIBLE" else "BLOCKED")
            items.append(it)
            if cls == "ADMISSIBLE":
                objects.append(r["object"])
        if target_collection not in profile.collection_ids:
            for it in items:
                if it["state"] == "PREPARED":
                    it.update(state="BLOCKED", local_class="BLOCKED", reason="COLLECTION_NOT_IN_VERIFIED_PROFILE")
            objects = []
        envelope = canonical({"objects": objects}) if objects else None
        intent_id = new_id()
        rec = {"intent_id": intent_id, "target_collection": target_collection, "upstream_kind": profile.kind,
               "upstream": PINNED_UPSTREAM, "audience": audience, "items": items,
               "envelope_digest": bytes_digest(envelope) if envelope else None,
               "envelope_media_type": TAXII_MEDIA if envelope else None,
               "state": "PREPARED" if objects else "BLOCKED",
               "reason": None if objects else "NO_ADMISSIBLE_ITEMS", "requested_by": actor.principal_id,
               "approved_by": None, "dispatch": "NOT_PERFORMED", "external_writes": 0,
               "created_at": iso(self.clock()),
               "history": [{"at": iso(self.clock()), "actor": actor.principal_id, "to": "PREPARED" if objects else
                            "BLOCKED", "reason": "INTENT_RECORDED"}]}
        with self.repo.transaction(actor.tenant_id) as tx:
            tx.insert("cti_share", intent_id, rec)
            if envelope:
                tx.insert("cti_share_payload", intent_id, {"intent_id": intent_id,
                                                           "envelope": envelope.decode("utf-8")})
        self._audit(actor, "bcbcti.share.prepare", intent_id, rec["state"], correlation_id,
                    {"items": len(items), "admissible": len(objects)})
        return self.repo.read(actor.tenant_id, "cti_share", intent_id)

    def approve_intent(self, actor: Actor, intent_id: str, *, reason: str, expected_revision: int,
                       correlation_id: str) -> dict:
        """Separate approver verifies the frozen payload. Write admission is not authorized -> BLOCKED."""
        authz.require(actor, "bcbcti.share.approve", resource_scoped=True)
        require_text(reason, "reason", max_len=1000)
        with self.repo.transaction(actor.tenant_id) as tx:
            s = tx.require("cti_share", intent_id)
            expect_revision(s, expected_revision)
            if s["state"] != "PREPARED":
                raise StateNotReady(detail={"reason": f"INVALID_TRANSITION_{s['state']}_TO_QUEUED"})
            if s["requested_by"] == actor.principal_id:
                self._audit(actor, "bcbcti.share.approve", intent_id, "DENIED", correlation_id,
                            {"reason": "SEPARATION_OF_DUTIES"})
                raise Forbidden(detail={"reason": "SEPARATION_OF_DUTIES"})
            payload = tx.require("cti_share_payload", intent_id)
            if bytes_digest(payload["envelope"].encode("utf-8")) != s["envelope_digest"]:
                raise StateNotReady(detail={"reason": "FROZEN_PAYLOAD_CHANGED"})
            for it in s["items"]:
                if it["state"] == "PREPARED":
                    cur = tx.get("cti_object", it["key"])
                    if cur is None or cur["state"] != "ACTIVE" or cur["digest"] != it["object_digest"]:
                        raise StateNotReady(detail={"reason": "ITEM_NO_LONGER_ACTIVE"})
                    it["state"] = "BLOCKED"
            s["approved_by"] = actor.principal_id
            s["history"].append({"at": iso(self.clock()), "actor": actor.principal_id, "from": "PREPARED",
                                 "to": "BLOCKED", "reason": reason,
                                 "hold": "GENUINE_WRITE_NOT_AUTHORIZED: approval recorded; no submission performed"})
            s["state"], s["reason"] = "BLOCKED", "GENUINE_WRITE_NOT_AUTHORIZED"
            out = tx.update("cti_share", intent_id, s, expected_revision=expected_revision)
        self._audit(actor, "bcbcti.share.approve", intent_id, "BLOCKED_WRITE_NOT_AUTHORIZED", correlation_id)
        return out

    def dispatch(self, actor: Actor, intent_id: str) -> None:
        """No external write path exists in SOC-CTI.01. Always refused and audited."""
        self._audit(actor, "bcbcti.share.dispatch", intent_id, "DENIED", "-",
                    {"reason": "GENUINE_WRITE_NOT_AUTHORIZED"})
        raise WriteNotAuthorized()

    # read-only tracking of submissions performed elsewhere (e.g. recorded genuine P04 submissions)
    def track_status(self, actor: Actor, transport: ReadOnlyTransport, profile: BcbctiProfile, *, status_id: str,
                     expected: list[tuple[str, str]], sleep=time.sleep, correlation_id: str) -> dict:
        authz.require(actor, "bcbcti.status.execute")
        if transport.kind != profile.kind:
            raise ValidationFailed(["TRANSPORT_PROFILE_KIND_MISMATCH"])
        res = poll_status(transport, profile, status_id, expected, sleep=sleep)
        tid = stable_id("tracking", actor.tenant_id, status_id)
        rec = {"tracking_id": tid, "status_id": status_id, "upstream_kind": profile.kind, "expected": [list(e) for e in
                                                                                                    expected],
               "observations": [r["observation"] for r in res["rounds"]], "items": res["final"]["items"],
               "aggregate": res["final"]["aggregate"], "reason": res["final"]["reason"],
               "unexpected_items": res["final"]["unexpected_items"], "terminal": res["final"]["terminal"],
               "bounded_exhaustion": res["bounded_exhaustion"], "resend_performed": False,
               "observed_at": iso(self.clock())}
        with self.repo.transaction(actor.tenant_id) as tx:
            cur = tx.get("bcbcti_tracking", tid)
            if cur is None:
                tx.insert("bcbcti_tracking", tid, {**rec, "rounds": [rec["observations"]]})
            else:
                cur.update({k: v for k, v in rec.items() if k != "observations"})
                cur["rounds"].append(rec["observations"])
                tx.update("bcbcti_tracking", tid, cur, expected_revision=cur["revision"])
        self._audit(actor, "bcbcti.status.observe", tid, rec["aggregate"], correlation_id,
                    {"polls": res["polls"], "kind": profile.kind})
        return self.repo.read(actor.tenant_id, "bcbcti_tracking", tid)

    def get(self, actor: Actor, intent_id: str) -> dict:
        authz.require(actor, "bcbcti.read", resource_scoped=True)
        s = self.repo.read(actor.tenant_id, "cti_share", intent_id)
        if s is None:
            raise NotVisible()
        return s


def envelope_items(envelope: bytes) -> list[tuple[str, str]]:
    doc = json.loads(envelope)
    return [(o["id"], o["modified"]) for o in doc["objects"]]
