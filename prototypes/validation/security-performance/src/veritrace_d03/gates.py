"""Release-gate evidence assessment for the seven canonical gates GATE-01..GATE-07.

Gate identities, names, phases and evidence statements come from the pinned
MASTER_ARCHITECTURE_V3.0.json. The per-gate mandatory ITEM list is a D03
DERIVATION of those canonical statements (labelled `derivation`), not an approved
gate definition. Prerequisite gates are derived from roadmap phase dependencies.

A gate is PASS only if every mandatory item is present, valid, PASS, of an
eligible evidence class, identifies its artefact (commit + SHA-256, digest
verified when content is supplied) and has an independent reviewer approval,
AND all prerequisite gates PASS. Missing evidence can never yield PASS.
"""
from __future__ import annotations

import hashlib
import re

from . import catalog
from .vocab import FORMAL_ELIGIBLE_CLASSES

DOC_CLASS = "DEVELOPER_APPROVED_DOCUMENT"
ELIGIBLE = {c.value for c in FORMAL_ELIGIBLE_CLASSES}
SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _phase_items(phases, cls):
    return [{"item": f"PHASE:{p}", "allowedClasses": cls, "source": f"roadmap phase {p}"} for p in phases]


def gate_requirements() -> list[dict]:
    gates = {g["id"]: g for g in catalog.release_gates()}
    integ = catalog.required_genuine_integrations()
    gen = sorted(ELIGIBLE)
    req = {
        "GATE-01": _phase_items(gates["GATE-01"]["phases"], [DOC_CLASS, *gen]) + [
            {"item": "RECONCILIATION:scope-contracts-test-criteria", "allowedClasses": [DOC_CLASS], "source": "evidence statement"}],
        "GATE-02": _phase_items(gates["GATE-02"]["phases"], gen) + [
            {"item": "INTEGRATION:Compellio Registry:sandbox", "allowedClasses": gen, "source": "evidence statement"},
            {"item": "INTEGRATION:BCBCTI:sandbox", "allowedClasses": gen, "source": "evidence statement"},
            {"item": "CONTRACTS:external-verified", "allowedClasses": gen, "source": "evidence statement"}],
        "GATE-03": _phase_items(gates["GATE-03"]["phases"], gen) + [
            {"item": "ENGINES:demonstrated-per-requirement", "allowedClasses": gen, "source": "evidence statement"}],
        "GATE-04": _phase_items(gates["GATE-04"]["phases"], gen) + [
            {"item": f"INTEGRATION:{i}:end-to-end", "allowedClasses": gen, "source": "evidence statement / requiredGenuineIntegrations"} for i in integ],
        "GATE-05": _phase_items(gates["GATE-05"]["phases"], gen)
        + [{"item": f"CONTROL:{c['id']}", "allowedClasses": gen, "source": "SECURITY_CONTROL_CATALOG"} for c in catalog.security_controls()]
        + [{"item": f"EXPERIMENT:{e}", "allowedClasses": gen, "source": "SCIENTIFIC_EXPERIMENT_CATALOG"} for e in catalog.experiment_ids()]
        + [{"item": "RECOVERY:evidence", "allowedClasses": gen, "source": "evidence statement"},
           {"item": "PERFORMANCE:evidence", "allowedClasses": gen, "source": "evidence statement"}],
        "GATE-06": _phase_items(gates["GATE-06"]["phases"], ["INDEPENDENT_EVALUATOR"])
        + [{"item": f"SCENARIO:{s}", "allowedClasses": ["INDEPENDENT_EVALUATOR"], "source": "BLACK_BOX_SCENARIO_CATALOG"} for s in catalog.scenario_ids()],
        "GATE-07": _phase_items(gates["GATE-07"]["phases"], [DOC_CLASS, *gen]) + [
            {"item": f"SUBMISSION:{x}", "allowedClasses": [DOC_CLASS, *gen], "source": "evidence statement"}
            for x in ("official-report", "repository", "working-demo", "formal-submission-checks")],
    }
    out = []
    for gid, g in gates.items():
        out.append({"id": gid, "name": g["name"], "phases": g["phases"], "canonicalEvidence": g["evidence"],
                    "canonicalStatus": g["status"], "prerequisiteGates": prerequisite_gates()[gid],
                    "derivation": "D03 derivation of the canonical evidence statement; not an approved gate definition",
                    "items": req[gid]})
    return out


def prerequisite_gates() -> dict[str, list[str]]:
    phases = catalog.roadmap_phases()
    closure: dict[str, set[str]] = {}

    def deps(p):
        if p not in closure:
            closure[p] = set()
            for d in phases[p]["dependencies"]:
                closure[p] |= {d} | deps(d)
        return closure[p]

    gates = catalog.release_gates()
    out = {}
    for g in gates:
        need = set().union(*(deps(p) for p in g["phases"]))
        out[g["id"]] = [h["id"] for h in gates if h["id"] != g["id"] and need & set(h["phases"])
                        and not set(h["phases"]) & set(g["phases"])]
    return out


def validate_item(req: dict, ev: dict | None, content: dict[str, bytes] | None = None) -> tuple[str, str]:
    """Return (state, reason). state in SATISFIED | MISSING | INCOMPLETE | INVALID | NOT_ELIGIBLE | FAILED."""
    if ev is None:
        return "MISSING", "no evidence record"
    for k in ("item", "status", "evidenceClass", "artifact", "producer", "reviewers"):
        if k not in ev:
            return "INVALID", f"missing field {k}"
    art = ev["artifact"]
    if not isinstance(art, dict) or not SHA1_RE.match(str(art.get("commit", ""))) or not SHA256_RE.match(str(art.get("sha256", ""))):
        return "INVALID", "artifact identity (commit/sha256) malformed"
    if content is not None and art.get("path") in content:
        if hashlib.sha256(content[art["path"]]).hexdigest() != art["sha256"]:
            return "INVALID", "artifact digest mismatch"
    if ev["evidenceClass"] not in req["allowedClasses"]:
        return "NOT_ELIGIBLE", f"evidence class {ev['evidenceClass']} not eligible"
    if ev["status"] == "FAIL":
        return "FAILED", "status FAIL"
    if ev["status"] != "PASS":
        return "INCOMPLETE", f"status {ev['status']}"
    revs = [r for r in ev["reviewers"] if isinstance(r, dict) and r.get("approved") is True
            and r.get("independent") is True and r.get("id") and r.get("id") != ev["producer"]]
    if not revs:
        return "INVALID", "no independent reviewer approval distinct from producer"
    return "SATISFIED", ""


def assess(inventory: list[dict], content: dict[str, bytes] | None = None) -> dict:
    by_item: dict[str, list[dict]] = {}
    for ev in inventory:
        by_item.setdefault(ev.get("item"), []).append(ev)
    results = {}
    for g in gate_requirements():
        states = []
        for req in g["items"]:
            evs = by_item.get(req["item"], [])
            distinct = {repr(sorted(e.items())) for e in evs}
            if len(distinct) > 1:
                st, why = "INVALID", "conflicting duplicate evidence records"
            else:
                st, why = validate_item(req, evs[0] if evs else None, content)
            states.append({"item": req["item"], "state": st, "reason": why})
        counts: dict[str, int] = {}
        for s in states:
            counts[s["state"]] = counts.get(s["state"], 0) + 1
        results[g["id"]] = {"name": g["name"], "itemStates": states, "counts": counts,
                            "prerequisiteGates": g["prerequisiteGates"]}
    for gid in [g["id"] for g in catalog.release_gates()]:
        r = results[gid]
        c = r["counts"]
        prereq_ok = all(results[p]["status"] == "PASS" for p in r["prerequisiteGates"])
        if c.get("FAILED") or c.get("INVALID"):
            st = "FAIL"
        elif c.get("MISSING") or c.get("INCOMPLETE"):
            st = "BLOCKED"
        elif c.get("NOT_ELIGIBLE"):
            st = "NOT_VERIFIED"
        elif not prereq_ok:
            st = "BLOCKED"
        else:
            st = "PASS"
        r["status"] = st
        r["prerequisitesPass"] = prereq_ok
    return results


def synthetic_complete_inventory(reviewer="rev-independent-1", producer="prod-1") -> tuple[list[dict], dict]:
    """A complete SYNTHETIC inventory (checker validation only; not real evidence)."""
    inv, content = [], {}
    allowed: dict[str, set] = {}
    for g in gate_requirements():
        for req in g["items"]:
            allowed[req["item"]] = allowed.get(req["item"], set(req["allowedClasses"])) & set(req["allowedClasses"])
    done = set()
    for g in gate_requirements():
        for req in g["items"]:
            if req["item"] in done:
                continue
            done.add(req["item"])
            path = f"synthetic/{req['item']}.json"
            data = f"SYNTHETIC-CHECKER-FIXTURE {req['item']}".encode()
            content[path] = data
            inv.append({"item": req["item"], "status": "PASS", "evidenceClass": sorted(allowed[req["item"]])[-1],
                        "artifact": {"commit": "f" * 40, "sha256": hashlib.sha256(data).hexdigest(), "path": path},
                        "producer": producer, "label": "SYNTHETIC_FOR_CHECKER_VALIDATION_ONLY",
                        "reviewers": [{"id": reviewer, "approved": True, "independent": True}]})
    return inv, content


ROADMAP_TO_STATE = {"DOCUMENTATION_GATE_PASSED": "PARTIAL", "PARTIAL": "PARTIAL", "BLOCKED": "BLOCKED",
                    "DESIGN_RECONCILED": "PARTIAL", "PLANNED": "NOT_STARTED"}


def actual_inventory(d03_controls: dict | None = None, progress_sha256: str | None = None) -> list[dict]:
    """Evidence actually available in the repository, classified honestly. None of it is
    formal-eligible except where stated; nothing is marked PASS without basis."""
    inv = []
    base = catalog.pins()["baselineCommit"]
    for pid, p in catalog.roadmap_phases().items():
        inv.append({"item": f"PHASE:{pid}", "status": ROADMAP_TO_STATE.get(p["status"], p["status"]),
                    "evidenceClass": DOC_CLASS if p["status"] != "PLANNED" else "BLOCKED_OR_UNEXECUTED",
                    "artifact": {"commit": base, "sha256": catalog.pins()["pins"]["docs/architecture/ENGINEERING_ROADMAP.json"]},
                    "producer": "repository", "reviewers": [], "note": f"roadmap status {p['status']}"})
    for i in catalog.required_genuine_integrations():
        inv.append({"item": f"INTEGRATION:{i}:sandbox" if i != "Compellio Asset Explorer" else f"INTEGRATION:{i}:end-to-end",
                    "status": "PARTIAL", "evidenceClass": "GENUINE_INTEGRATED_PRODUCT",
                    "artifact": {"commit": base, "sha256": progress_sha256 or ""}, "producer": "repository", "reviewers": [],
                    "note": "native laboratory evidence (P03/P04) exists; P02-P04 NOT_PASSED (docs/progress/PROGRESS.md)"})
    for cid, r in (d03_controls or {}).items():
        inv.append({"item": f"CONTROL:{cid}", "status": r["status"], "evidenceClass": "CONTROLLED_SYNTHETIC_TARGET",
                    "artifact": {"commit": base, "sha256": r["sha256"]}, "producer": "d03", "reviewers": [],
                    "note": "D03 harness outcome only"})
    return inv
