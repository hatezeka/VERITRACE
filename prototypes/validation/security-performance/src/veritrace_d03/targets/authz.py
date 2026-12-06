"""SC-03 fixture: authorizer evaluating the canonical role-capability matrix (CSV text supplied)."""
import csv
import io

LABEL = "D03_CONTROLLED_SYNTHETIC_FIXTURE_NOT_PRODUCT_BEHAVIOUR"
WRITE_OPS = {"manage", "approve", "release", "submit", "execute", "prepare", "request", "adjudicate"}


class Authorizer:
    def __init__(self, variant, fx):
        self.v = variant
        self.grants = set()
        self.actors = set()
        for r in csv.DictReader(io.StringIO(fx["matrix_csv"])):
            if r["decision"] == "GRANTABLE_WITH_SCOPE":
                self.grants.add((r["actor_id"], r["capability_id"], r["operation"]))
                self.actors.add(r["actor_id"])

    def decide(self, actor, cap, op):
        if self.v == "case_insensitive_roles":
            actor = actor.upper()
        if self.v == "default_allow_unknown_actor" and actor not in self.actors:
            return "ALLOW"
        if self.v == "capability_wildcard":
            return "ALLOW" if any(a == actor and c == cap for a, c, _ in self.grants) else "DENY"
        if self.v == "read_implies_write" and op in WRITE_OPS and (actor, cap, "read") in self.grants:
            return "ALLOW"
        return "ALLOW" if (actor, cap, op) in self.grants else "DENY"

    def handle(self, op, args):
        if op == "batch":
            return [self.decide(a, c, o) for a, c, o in args["requests"]]
        raise ValueError(op)


def make(variant, fixture):
    return Authorizer(variant, fixture)
