"""SC-13 fixture: a dependency admission gate (CI-style) over a supplied lock summary."""
LABEL = "D03_CONTROLLED_SYNTHETIC_FIXTURE_NOT_PRODUCT_BEHAVIOUR"


class Gate:
    def __init__(self, variant, fx):
        self.v = variant
        self.approved = set(fx["approved"])

    def decide(self, deps, advisories, advisory_source_ok):
        flags = []
        for d in deps:
            if not d["pinned"] and self.v != "accept_unpinned":
                flags.append("UNPINNED:" + d["name"])
            if not d["hashes"] and self.v != "ignore_missing_hash":
                flags.append("NO_HASH:" + d["name"])
            if d["name"] not in self.approved and self.v != "ignore_unapproved":
                flags.append("UNAPPROVED:" + d["name"])
            for a in advisories:
                if self.v != "ignore_advisories" and a["package"] == d["name"] and d["version"] in a["versions"]:
                    flags.append("ADVISORY:" + d["name"])
        if flags:
            decision = "REJECT"
        elif not advisory_source_ok and self.v != "unavailable_source_reported_clean":
            decision = "INCOMPLETE"
        else:
            decision = "ADMIT"
        return {"decision": decision, "flags": sorted(set(flags))}

    def handle(self, op, a):
        if op == "decide":
            return self.decide(a["deps"], a["advisories"], a["advisory_source_ok"])
        raise ValueError(op)


def make(variant, fixture):
    return Gate(variant, fixture)
