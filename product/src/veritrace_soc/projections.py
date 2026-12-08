"""Frontend projections for F03 DASH-05 (Incidents), DASH-06 (SOC) and DASH-07 (Threat Intelligence).

Contract ``veritrace.soc-cti.view/v1`` (BR-F03-06). Rules the projections enforce:

* severity, uncertainty and source attribution are separate top-level fields; none is folded into another;
* event, detection, alert, intelligence match and incident carry an explicit ``entity`` discriminator;
* indicator and observable values are returned as data (``{"value": ..., "render": "TEXT_ONLY"}``) and no
  projection contains a URL-typed field built from an indicator, so the UI has nothing to make clickable;
* BCBCTI views declare ``upstream_kind`` and ``genuine_submission_performed: false``;
* an unavailable dependency is ``unavailable`` with the dependency named, never ``empty``.
"""

from __future__ import annotations

VIEW = "veritrace.soc-cti.view/v1"


def result(status: str, data=None, *, missing_parts: list[str] | None = None, dependency: str | None = None,
           next_cursor: str | None = None) -> dict:
    assert status in ("ok", "partial", "empty", "unavailable", "denied")
    out = {"contract": VIEW, "status": status, "data": data}
    if missing_parts:
        out["missing_parts"] = missing_parts
    if dependency:
        out["dependency"] = dependency
    if next_cursor is not None:
        out["next_cursor"] = next_cursor
    return out


def _text(v):
    return None if v is None else {"value": v, "render": "TEXT_ONLY"}


def event_view(e: dict) -> dict:
    return {"entity": "EVENT", "event_id": e["event_id"], "revision": e["event_revision"], "state": e["state"],
            "parse_state": e["status"], "parse_issues": e["parse_issues"],
            "fields": {k: _text(v) for k, v in e["fields"].items()},
            "times": e["times"], "source_attribution": e["attribution"], "uncertainty": e["uncertainty"],
            "raw_evidence": {"digest": e["raw"]["digest"], "evidence_ref": e["raw"]["evidence_ref"]},
            "sequence_observation": (e.get("sequence_observation") or {}).get("classification"),
            "digest": e["digest"]}


def event_query_view(q: dict) -> dict:
    status = "ok" if q["coverage"]["overall"] == "COMPLETE" else "partial"
    if not q["items"] and status == "ok":
        status = "empty"
    return result(status, {"items": [event_view(e) for e in q["items"]], "searched": q["searched"],
                           "coverage": q["coverage"], "empty_result_meaning": q["empty_result_meaning"]},
                  missing_parts=None if status != "partial" else ["COVERAGE_INCOMPLETE"], next_cursor=q["next_cursor"])


def detection_view(d: dict) -> dict:
    return {"entity": "DETECTION", "detection_id": d["detection_id"], "rule_id": d["rule_id"],
            "rule_version": d["rule_version"], "rule_digest": d["rule_digest"], "builtin": d.get("builtin", False),
            "family": d["family"], "result": d["outcome"], "missing_fields": d["missing_fields"],
            "inputs": d["inputs"], "window": d["window"], "severity": d["severity"],
            "severity_basis": d["severity_basis"], "uncertainty": d["uncertainty"], "coverage": d.get("coverage"),
            "explanation": d["explanation"], "not_an_alert": True}


def alert_view(a: dict) -> dict:
    return {"entity": "ALERT", "alert_id": a["alert_id"], "state": a["state"], "revision": a["revision"],
            "rule": a["rule"], "severity": a["severity"], "severity_basis": a["severity_basis"],
            "uncertainty": a["uncertainty"], "occurrences": a["occurrences"], "detections": a["detections"],
            "events": a["events"], "first_seen": a["first_seen"], "last_seen": a["last_seen"],
            "triage": a["triage"], "disposition": a["disposition"], "incident_id": a["incident_id"],
            "reopen_candidates": a["reopen_candidates"], "history": a["history"],
            "allowed_transitions": sorted({"OPEN": ["TRIAGED"], "TRIAGED": ["ESCALATED", "CLOSED"],
                                           "ESCALATED": ["CLOSED"], "CLOSED": ["REOPENED"],
                                           "REOPENED": ["TRIAGED"]}[a["state"]]),
            "not_a_confirmed_incident": True}


def gap_view(g: dict) -> dict:
    return {"entity": "GAP", **g,
            "meaning": {"MISSING_CONFIRMED_OBSERVABLE": "Expected record not received after grace under "
                                                        "authenticated, healthy, clock-qualified observation.",
                        "AWAITING_WITHIN_OR_BEFORE_GRACE": "Expected record not yet received; not missing.",
                        "DELAYED_RESOLVED": "Arrived late; resolved.",
                        "UNAVAILABLE_UNKNOWN": "Observation basis insufficient; not evidence loss.",
                        "REOPENED_PREMATURE_CONFIRMATION": "A confirmed gap was filled later; confirmation was "
                                                           "premature.",
                        "CLOSED_SCOPE_UNOBSERVABLE": "Closed by an authorized actor as unobservable."}[g["classification"]]}


def incident_view(i: dict) -> dict:
    return {"entity": "INCIDENT", "incident_id": i["incident_id"], "title": i["title"], "state": i["state"],
            "revision": i["revision"], "case_revision": i["case_revision"], "owner": i["owner"],
            "assignees": i["assignees"], "alert_ids": i["alert_ids"], "evidence": i["evidence"],
            "findings": [{**f, "is_human_assertion": f["basis"] in ("HUMAN_CONCLUSION", "INFERRED")}
                         for f in i["findings"]],
            "decisions": i["decisions"], "hold": i["hold"],
            "handoffs": [{**h, "release_performed": False} for h in i["handoffs"]], "history": i["history"]}


def cti_view(c: dict) -> dict:
    return {"entity": "CTI_OBJECT", "key": c["key"], "stix_id": c["stix_id"], "stix_type": c["stix_type"],
            "version": c["version"], "digest": c["digest"], "state": c["state"], "collection_id": c["collection_id"],
            "assertion_kind": c["assertion_kind"], "disposition_claim": c["disposition_claim"],
            "source_attribution": {"source_id": c["source_id"], "producer": c["producer"]},
            "producer_confidence": c["producer_confidence"],
            "validity": {"valid_from": c["valid_from"], "valid_until": c["valid_until"]},
            "revoked": c["state"] == "REVOKED", "revoked_in_source": c["revoked_in_source"],
            "observables": [{"type": o["type"], "value": _text(o["value"]), "sco_id": o["sco_id"],
                             "validation": o["validation"], "conjunctive": o["conjunctive"]} for o in c["observables"]],
            "pattern": _text(c["object"].get("pattern")), "matchable": c["matchable"], "warnings": c["warnings"],
            "evidence": c["evidence"], "predecessor": c["predecessor"], "history": c["history"]}


def match_view(m: dict) -> dict:
    return {"entity": "INTELLIGENCE_MATCH", "match_id": m["match_id"], "classification": m["classification"],
            "event": m["event"], "event_field": m["event_field"], "event_time": m["event_time"],
            "event_time_basis": m["event_time_basis"], "cti": m["cti"],
            "observable": {"type": m["observable"]["type"], "value": _text(m["observable"]["value"]),
                           "sco_id": m["observable"]["sco_id"]},
            "assertion_kind": m["assertion_kind"], "disposition_claim": m["disposition_claim"],
            "producer_confidence": m["producer_confidence"], "source_id": m["source_id"], "validity": m["validity"],
            "uncertainty": m["uncertainty"], "explanation": m["explanation"], "not_proof_of_compromise": True}


def share_view(s: dict) -> dict:
    return {"entity": "CTI_SHARE", "intent_id": s["intent_id"], "state": s["state"], "reason": s["reason"],
            "upstream_kind": s["upstream_kind"], "upstream": s["upstream"], "items": s["items"],
            "audience": s["audience"], "envelope_digest": s["envelope_digest"], "requested_by": s["requested_by"],
            "approved_by": s["approved_by"], "genuine_submission_performed": False,
            "external_writes": s["external_writes"], "history": s["history"]}


def tracking_view(t: dict) -> dict:
    return {"entity": "BCBCTI_STATUS_TRACKING", "tracking_id": t["tracking_id"], "status_id": t["status_id"],
            "upstream_kind": t["upstream_kind"], "aggregate": t["aggregate"], "reason": t["reason"],
            "items": t["items"], "unexpected_items": t["unexpected_items"], "terminal": t["terminal"],
            "observations": t["observations"], "genuine_submission_performed": False,
            "verification": "NOT_VERIFIED: per-item status is not a TAR/chain binding (M12 required)"}


def incidents_unavailable() -> dict:
    return result("unavailable", dependency="Master Engineering persistence/API wiring of SOC-CTI.01 (P25)")
