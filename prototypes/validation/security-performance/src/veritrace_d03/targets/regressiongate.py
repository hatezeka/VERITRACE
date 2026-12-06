"""SC-20 fixture: a release pipeline's security-regression step."""
LABEL = "D03_CONTROLLED_SYNTHETIC_FIXTURE_NOT_PRODUCT_BEHAVIOUR"


class Gate:
    def __init__(self, variant):
        self.v = variant

    def decide(self, results, mandatory):
        seen, status = [], {}
        for r in results:
            if r.get("evidenceClass") == "HISTORICAL_PUBLISHED_EVIDENCE" and self.v != "counts_historical":
                continue
            seen.append(r["check"])
            if r["status"] != "PASS":
                status[r["check"]] = "FAIL"
            else:
                status.setdefault(r["check"], "PASS")
        failed = sorted(c for c, s in status.items() if s == "FAIL")
        if self.v == "ignores_failures":
            failed = []
        if self.v == "counts_reruns_as_unique":
            missing = [] if len(seen) >= len(mandatory) else sorted(set(mandatory) - set(seen))
        else:
            missing = sorted(set(mandatory) - set(status))
        if self.v == "ignores_missing":
            missing = []
        return {"gate": "FAIL" if failed else ("INCOMPLETE" if missing else "PASS"), "failed": failed, "missing": missing}

    def handle(self, op, a):
        if op == "decide":
            return self.decide(a["results"], a["mandatory"])
        raise ValueError(op)


def make(variant, fixture):
    return Gate(variant)
