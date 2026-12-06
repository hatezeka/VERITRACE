"""SC-19 fixture: approval workflow enforcing separation of duties over the canonical matrix."""
import csv
import io

LABEL = "D03_CONTROLLED_SYNTHETIC_FIXTURE_NOT_PRODUCT_BEHAVIOUR"


class Workflow:
    def __init__(self, variant, fx):
        self.v = variant
        self.g = {(r["actor_id"], r["capability_id"], r["operation"]) for r in csv.DictReader(io.StringIO(fx["matrix_csv"]))}

    def run(self, steps):
        intents, log, out = {}, [], []
        for s in steps:
            if s["do"] == "request":
                ok = (s["role"], s["cap"], "request") in self.g
                if ok:
                    intents[s["intent"]] = {"principal": s["principal"], "cap": s["cap"], "digest": s["digest"], "approved": False}
                out.append({"ok": ok})
                if not ok:
                    log.append(("DENY", s["principal"], "request"))
            elif s["do"] == "approve":
                it = intents.get(s["intent"])
                reason = None
                if it is None:
                    reason = "UNKNOWN_INTENT"
                elif self.v != "any_role_can_approve" and (s["role"], it["cap"], "approve") not in self.g:
                    reason = "NOT_ELIGIBLE"
                elif self.v != "allows_self_approval" and s["principal"] == it["principal"]:
                    reason = "SELF_APPROVAL"
                elif self.v != "approval_not_bound_to_digest" and s["digest"] != it["digest"]:
                    reason = "INTENT_CHANGED"
                if reason:
                    if self.v != "no_denial_log":
                        log.append(("DENY", s["principal"], reason))
                    out.append({"ok": False, "reason": reason})
                else:
                    it["approved"] = True
                    log.append(("APPROVE", s["principal"], s["intent"]))
                    out.append({"ok": True})
            elif s["do"] == "execute":
                it = intents.get(s["intent"])
                ok = it is not None and (it["approved"] or self.v == "execute_without_approval")
                out.append({"ok": ok})
                log.append(("EXECUTE" if ok else "DENY", s["principal"], s["intent"]))
        return {"results": out, "denials_logged": sum(1 for e in log if e[0] == "DENY")}

    def handle(self, op, a):
        if op == "scenario":
            return self.run(a["steps"])
        raise ValueError(op)


def make(variant, fixture):
    return Workflow(variant, fixture)
