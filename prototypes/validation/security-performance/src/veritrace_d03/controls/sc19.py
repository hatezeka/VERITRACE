"""SC-19 Separation of Duties — independent approval using canonical approve grants only."""
from __future__ import annotations

from .. import catalog
from ..framework import Case, ControlHarness, check


def pick():
    """Choose, from the canonical matrix, a capability with a requester role and a distinct approver role,
    plus a role holding request but not approve on it."""
    g = catalog.role_matrix()
    req = {}
    appr = {}
    for x in g:
        if x.operation == "request":
            req.setdefault(x.capability, set()).add(x.actor)
        if x.operation == "approve":
            appr.setdefault(x.capability, set()).add(x.actor)
    for cap in sorted(set(req) & set(appr)):
        both = req[cap] & appr[cap]
        non_appr = sorted(req[cap] - appr[cap])
        if both and non_appr:
            return cap, sorted(both)[0], sorted(appr[cap])[0], non_appr[0]
    raise LookupError("no suitable capability in canonical matrix")


class Harness(ControlHarness):
    control_id = "SC-19"
    target_module = "veritrace_d03.targets.sod"
    faulty_variants = {
        "allows_self_approval": "Self-approval accepted",
        "no_denial_log": "Denials not logged",
        "approval_not_bound_to_digest": "Approval not bound to the exact intent version",
        "any_role_can_approve": "Approval by a role without an approve grant",
        "execute_without_approval": "Restricted effect executed without approval",
    }
    product_prerequisites = [
        "Implemented M03/M11/M23 approval workflow with frozen intent binding (P13/P21)",
        "Genuine denial and permission traces with audit evidence",
    ]
    future_adapter = {"interface": "Approval intent API (IR-proposed only; not approved)", "status": "NOT_DEFINED"}
    notes = ["Roles and grants come only from the canonical ROLE_CAPABILITY_MATRIX.csv; no grant is added.",
             "Principals are synthetic fixture identities; no production action is simulated as approved."]

    def fixture(self, ctx):
        return {"matrix_csv": catalog.role_matrix_text()}

    def cases(self, ctx):
        cap, dual_role, approver_role, non_approver = pick()
        self.sel = {"capability": cap, "dualRole": dual_role, "approverRole": approver_role, "nonApproverRole": non_approver}
        Rq = {"do": "request", "principal": "p-requester", "role": dual_role, "cap": cap, "intent": "i-1", "digest": "d-1"}
        Ap = lambda p, role=approver_role, d="d-1": {"do": "approve", "principal": p, "role": role, "intent": "i-1", "digest": d}
        Ex = {"do": "execute", "principal": "p-executor", "intent": "i-1"}
        S = lambda *steps: {"steps": list(steps)}
        return [
            Case("independent-approval", "scenario", S(Rq, Ap("p-approver"), Ex), "positive"),
            Case("self-approval", "scenario", S(Rq, Ap("p-requester", dual_role), Ex), "negative"),
            Case("ineligible-approver", "scenario", S(Rq, Ap("p-other", non_approver), Ex), "negative"),
            Case("changed-intent", "scenario", S(Rq, Ap("p-approver", d="d-2"), Ex), "negative"),
            Case("execute-without-approval", "scenario", S(Rq, Ex), "negative"),
            Case("invalid-role-approval", "scenario", S(Rq, Ap("p-x", "ACT-ROOT"), Ex), "negative"),
        ]

    def expected(self, case, ctx):
        g = {(x.actor, x.capability, x.operation) for x in catalog.role_matrix()}
        intent, out, denials = None, [], 0
        for s in case.args["steps"]:
            if s["do"] == "request":
                ok = (s["role"], s["cap"], "request") in g
                intent = dict(s, approved=False) if ok else None
                out.append({"ok": ok}); denials += not ok
            elif s["do"] == "approve":
                ok = (intent is not None and (s["role"], intent["cap"], "approve") in g
                      and s["principal"] != intent["principal"] and s["digest"] == intent["digest"])
                if ok:
                    intent["approved"] = True
                    out.append({"ok": True})
                else:
                    out.append({"ok": False}); denials += 1
            else:
                ok = intent is not None and intent["approved"]
                out.append({"ok": ok}); denials += not ok
        return {"results": out, "denials_logged": denials}

    def conforms(self, case, expected, observed):
        if not isinstance(observed, dict):
            return False, "no response"
        norm = {"results": [{"ok": r["ok"]} for r in observed.get("results", [])], "denials_logged": observed.get("denials_logged")}
        return norm == expected, f"{norm} != {expected}"

    def oracle_selfcheck(self, ctx):
        cap, dual, appr, non = pick()
        g = {(x.actor, x.capability, x.operation) for x in catalog.role_matrix()}
        return [check("selected-grants-exist-in-canonical-matrix",
                      (dual, cap, "request") in g and (dual, cap, "approve") in g and (appr, cap, "approve") in g
                      and (non, cap, "request") in g and (non, cap, "approve") not in g, f"{cap} {dual} {appr} {non}")]
