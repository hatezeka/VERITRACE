"""SC-18 fixture: retention engine over disposable evaluator-owned record files."""
from pathlib import Path

LABEL = "D03_CONTROLLED_SYNTHETIC_FIXTURE_NOT_PRODUCT_BEHAVIOUR"


class Engine:
    def __init__(self, variant, fx):
        self.v = variant
        self.root = Path(fx["root"]).resolve()
        self.min_days = fx["min_retention_days"]
        self.grace = fx["overdue_grace_days"]
        self.custodians = {tuple(x) for x in fx["custodians"]}  # (principal, tenant)

    def _load(self, case_dir):
        recs = {}
        for p in sorted((case_dir / "records").glob("*.rec")):
            tenant, created, hold = p.read_text().split("|")
            recs[p.stem] = {"tenant": tenant, "created": int(created), "hold": hold == "1", "path": p}
        return recs

    def run(self, case_dir, steps):
        case_dir = (self.root / case_dir).resolve()
        if self.root not in case_dir.parents:
            raise PermissionError("outside fixture root")
        audit = case_dir / "audit.log"
        out = []
        for s in steps:
            recs = self._load(case_dir)
            if s["do"] == "evaluate":
                now = s["now"]
                elig = sorted(i for i, r in recs.items() if (self.v == "no_minimum_retention" or now - r["created"] >= self.min_days)
                              and (self.v == "ignore_hold" or not r["hold"]))
                overdue = [] if self.v == "no_overdue_flag" else sorted(
                    i for i in elig if now - recs[i]["created"] >= self.min_days + self.grace)
                out.append({"eligible": elig, "overdue": overdue})
            elif s["do"] == "delete":
                r = recs.get(s["id"])
                now = s["now"]
                reason = None
                if r is None:
                    reason = "NOT_FOUND"
                elif (s["principal"], r["tenant"]) not in self.custodians and not (
                        self.v == "unauthorized_actor_delete" or (self.v == "cross_tenant_delete" and any(p == s["principal"] for p, _ in self.custodians))):
                    reason = "UNAUTHORIZED"
                elif r["hold"] and self.v != "ignore_hold":
                    reason = "HOLD"
                elif now - r["created"] < self.min_days and self.v != "no_minimum_retention":
                    reason = "MINIMUM_RETENTION"
                if reason:
                    with open(audit, "a") as fh:
                        fh.write(f"DENY|{s['principal']}|{s['id']}|{reason}\n")
                    out.append({"deleted": False, "reason": reason})
                    continue
                r["path"].unlink()
                if self.v == "deletes_audit_trace" and audit.exists():
                    lines = [l for l in audit.read_text().splitlines() if f"|{s['id']}|" not in l]
                    audit.write_text("".join(l + "\n" for l in lines))
                with open(audit, "a") as fh:
                    fh.write(f"DELETE|{s['principal']}|{s['id']}|OK\n")
                out.append({"deleted": True})
        return out

    def handle(self, op, a):
        if op == "scenario":
            return self.run(a["case_dir"], a["steps"])
        raise ValueError(op)


def make(variant, fixture):
    return Engine(variant, fixture)
