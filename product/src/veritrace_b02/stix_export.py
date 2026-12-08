"""Prototype STIX 2.1-shaped export of an NLP result (NOT the canonical production contract).

Policy (decision B02-PD-05):
* Cyber-observable objects (SCOs) get deterministic identifiers computed as specified by STIX 2.1 §2.9
  (UUIDv5 over the JCS-canonical ID-contributing properties, namespace 00abedb4-aa42-466c-9c01-fed23315a9b7).
* Named entities become SDOs only when resolved to exactly one knowledge-base identifier; their ids are
  UUIDv5 over (KB id, document digest) so that no identity is claimed beyond this document's assertion.
  ``created``/``modified`` must be supplied by the caller (extraction time); nothing is fabricated.
* No ``indicator`` SDO is emitted (that would assert detection intent/maliciousness).
* Relationship SROs are emitted only for relations whose assertion status is ASSERTED or REPORTED, basis
  EXPLICIT_PREDICATE, and both endpoints exported. Everything else is listed in ``x_veritrace_excluded``.
* Every object carries ``x_veritrace_prototype: true`` and its evidence span.
"""
from __future__ import annotations

import json
import re
import uuid

SCO_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
VT_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "urn:veritrace:b02:prototype")
SDO_TYPES = {"THREAT_ACTOR": "intrusion-set", "MALWARE": "malware", "TOOL": "tool", "CAMPAIGN": "campaign",
             "ATTACK_TECHNIQUE": "attack-pattern"}
HASH_KEYS = {"MD5": "MD5", "SHA1": "SHA-1", "SHA256": "SHA-256", "SHA512": "SHA-512"}
# STIX 2.1 relationship vocabulary allowed for (source type, predicate, target type) in this prototype
ALLOWED = {("intrusion-set", "uses", "malware"), ("intrusion-set", "uses", "tool"), ("campaign", "uses", "malware"),
           ("campaign", "uses", "tool"), ("malware", "uses", "malware"), ("malware", "uses", "tool"),
           ("tool", "uses", "malware"), ("intrusion-set", "uses", "attack-pattern"),
           ("campaign", "uses", "attack-pattern"), ("malware", "uses", "attack-pattern"),
           ("malware", "communicates-with", "ipv4-addr"), ("malware", "communicates-with", "ipv6-addr"),
           ("malware", "communicates-with", "domain-name"), ("malware", "communicates-with", "url"),
           ("malware", "drops", "malware"), ("malware", "drops", "tool"), ("malware", "downloads", "malware"),
           ("malware", "variant-of", "malware"), ("campaign", "attributed-to", "intrusion-set"),
           ("malware", "exploits", "vulnerability"), ("intrusion-set", "targets", "vulnerability"),
           ("campaign", "targets", "vulnerability"), ("malware", "targets", "vulnerability")}


def jcs(obj) -> str:
    """RFC 8785 for the value shapes used here (strings and string-keyed objects)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sco_id(typ: str, contributing: dict) -> str:
    return f"{typ}--{uuid.uuid5(SCO_NAMESPACE, jcs(contributing))}"


def _sco(m: dict) -> dict | None:
    t, v = m["type"], m["normalizedValue"]
    if not v or m["validation"]["state"] != "VALID":
        return None
    if t in ("IPV4", "IPV6", "DOMAIN", "URL"):
        st = {"IPV4": "ipv4-addr", "IPV6": "ipv6-addr", "DOMAIN": "domain-name", "URL": "url"}[t]
        return {"type": st, "spec_version": "2.1", "id": sco_id(st, {"value": v}), "value": v}
    if t == "EMAIL":
        return {"type": "email-addr", "spec_version": "2.1", "id": sco_id("email-addr", {"value": v}), "value": v}
    if t in HASH_KEYS:
        h = {HASH_KEYS[t]: v}
        return {"type": "file", "spec_version": "2.1", "id": sco_id("file", {"hashes": h}), "hashes": h}
    return None


def export_bundle(result: dict, created: str) -> dict:
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z", created or ""):
        raise ValueError("created must be a caller-supplied RFC 3339 UTC timestamp")
    if result.get("status") not in ("RESULT_READY", "PARTIAL"):
        raise ValueError("no exportable result")
    doc_sha = result["document"]["sha256"]
    mentions = {m["mentionId"]: m for m in result["mentions"]}
    objects: dict[str, dict] = {}
    ent_obj: dict[str, str] = {}
    excluded = []
    for e in result["entities"]:
        m = mentions[e["mentionIds"][0]]
        ev = [{"doc_sha256": doc_sha, "char_start": mentions[i]["start"], "char_end": mentions[i]["end"]}
              for i in e["mentionIds"]]
        obj = None
        if e["type"] in SDO_TYPES and e["resolution"] == "RESOLVED_KB_IDENTIFIER":
            st = SDO_TYPES[e["type"]]
            kb = e["knowledgeBaseRef"]
            obj = {"type": st, "spec_version": "2.1",
                   "id": f"{st}--{uuid.uuid5(VT_NAMESPACE, kb['id'] + '|' + doc_sha)}",
                   "created": created, "modified": created, "name": kb.get("name") or m["surface"],
                   "external_references": [{"source_name": "mitre-attack", "external_id": kb["id"]}]}
            if st == "malware":
                obj["is_family"] = True
        elif e["type"] == "CVE":
            obj = {"type": "vulnerability", "spec_version": "2.1",
                   "id": f"vulnerability--{uuid.uuid5(VT_NAMESPACE, e['normalizedValue'] + '|' + doc_sha)}",
                   "created": created, "modified": created, "name": e["normalizedValue"],
                   "external_references": [{"source_name": "cve", "external_id": e["normalizedValue"]}]}
        elif e["type"] in ("IPV4", "IPV6", "DOMAIN", "URL", "EMAIL", *HASH_KEYS):
            obj = _sco(m)
        if obj is None:
            excluded.append({"entityId": e["entityId"], "reason": "NOT_EXPORTABLE_" + (
                e["resolution"] if e["type"] in SDO_TYPES else "TYPE_OR_VALIDATION_STATE")})
            continue
        obj["x_veritrace_prototype"] = True
        obj["x_veritrace_evidence"] = ev
        if obj["type"] in ("vulnerability",):
            obj["x_veritrace_record_verification"] = "TEXTUAL_REFERENCE_ONLY"
        objects.setdefault(obj["id"], obj)
        ent_obj[e["entityId"]] = obj["id"]
    for r in result["relations"]:
        s, o = ent_obj.get(r["subjectEntityId"]), ent_obj.get(r["objectEntityId"])
        st = r["assertion"]["status"]
        reason = None
        if r["basis"] != "EXPLICIT_PREDICATE":
            reason = "NON_EXPLICIT_BASIS"
        elif st not in ("ASSERTED", "REPORTED"):
            reason = f"ASSERTION_STATUS_{st}"
        elif not s or not o:
            reason = "ENDPOINT_NOT_EXPORTED"
        elif (s.split("--")[0], r["predicate"], o.split("--")[0]) not in ALLOWED:
            reason = "TYPE_SIGNATURE_NOT_IN_PROTOTYPE_VOCABULARY"
        if reason:
            excluded.append({"relationId": r["relationId"], "reason": reason})
            continue
        rid = f"relationship--{uuid.uuid5(VT_NAMESPACE, r['relationId'])}"
        objects[rid] = {"type": "relationship", "spec_version": "2.1", "id": rid, "created": created,
                        "modified": created, "relationship_type": r["predicate"], "source_ref": s,
                        "target_ref": o, "x_veritrace_prototype": True,
                        "x_veritrace_assertion_status": st,
                        "x_veritrace_lifecycle": r["lifecycle"],
                        "x_veritrace_evidence": [{"doc_sha256": doc_sha, **r["evidenceSpan"]}]}
    return {"type": "bundle", "id": f"bundle--{uuid.uuid5(VT_NAMESPACE, doc_sha + created)}",
            "objects": sorted(objects.values(), key=lambda x: x["id"]),
            "x_veritrace_prototype_notice": "Prototype STIX-shaped representation; not the canonical VERITRACE "
                                            "or BCBCTI contract. Not submitted anywhere.",
            "x_veritrace_excluded": excluded}


def structural_check(bundle: dict) -> list[str]:
    """Minimal internal structural check (independent library validation is done in tests with stix2)."""
    errs = []
    ids = set()
    for o in bundle["objects"]:
        if not re.fullmatch(r"[a-z0-9-]+--[0-9a-f-]{36}", o.get("id", "")):
            errs.append(f"bad id {o.get('id')}")
        if o["id"].split("--")[0] != o["type"]:
            errs.append(f"id/type mismatch {o['id']}")
        ids.add(o["id"])
    for o in bundle["objects"]:
        if o["type"] == "relationship" and (o["source_ref"] not in ids or o["target_ref"] not in ids):
            errs.append(f"dangling ref {o['id']}")
    return errs
