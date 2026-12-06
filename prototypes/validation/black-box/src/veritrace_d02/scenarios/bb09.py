"""BB-09 Identity, Provenance and Custody Conflicts."""
from __future__ import annotations

from ..oracles import provenance as PV
from ..protocol import Step
from .base import FaultDef, Scenario, expect_eq, resp


class _S:
    """Builds steps and expected per-step outcomes from the independent oracle model."""

    def __init__(self, gen):
        self.gen, self.m = gen, PV.Model()
        self.steps, self.expect = [], []

    def _add(self, op, payload, expected):
        self.expect.append({"step": len(self.steps), "op": op, "expected": expected})
        self.steps.append(Step("request", op, payload))

    def node(self, t, nid, ntype="EVIDENCE", ident=None):
        self._add("add_node", {"actor": {"tenant": t}, "nodeId": nid, "nodeType": ntype, "evidenceIdentity": ident},
                  {"result": self.m.add_node(t, nid, ntype, ident)})

    def edge(self, t, a, b, etype="derived_from", support="DECLARED"):
        self._add("add_edge", {"actor": {"tenant": t}, "fromNode": a, "toNode": b, "edgeType": etype, "support": support,
                               "assertedBy": self.gen.ident("actor")}, {"result": self.m.add_edge(t, a, b, etype, support)})

    def custody(self, t, node, eid, action, custodian, pred, *, tamper=False):
        att = PV.attestation(eid, action, custodian, pred)
        if tamper:
            att = ("0" if att[0] != "0" else "1") + att[1:]
        ev = {"eventId": eid, "action": action, "custodian": custodian, "predecessorEventId": pred, "attestationSha256": att}
        self._add("custody_event", {"actor": {"tenant": t}, "evidenceNode": node, **ev}, {"result": self.m.custody_event(t, node, ev)})

    def view(self, t, nid):
        self._add("view", {"actor": {"tenant": t}, "nodeId": nid}, self.m.view(t, nid))


class BB09(Scenario):
    ID = "BB-09"
    TARGET_MODULE = "veritrace_d02.targets.bb09"
    FAULTS = [
        FaultDef("SilentIdentityResolution", "identity-conflict-silently-resolved", "Later identity claim overwrites the earlier one."),
        FaultDef("AcceptsCycles", "forbidden-cycle-accepted", "derived_from / custody_successor cycles accepted."),
        FaultDef("ErrorDisclosure", "existence-disclosed-by-error", "Foreign records DENIED vs unknown NOT_FOUND."),
        FaultDef("SupportUpgrade", "declared-upgraded-to-verified", "Declared relationships stored as verified."),
        FaultDef("DuplicateCustodyCounted", "duplicate-custody-counted", "Exact duplicate custody record counted again."),
        FaultDef("AttestationNotChecked", "invalid-attestation-accepted", "Custody attestation never verified."),
    ]
    CONTRACT = {
        "fixtureContract": "D02 PROTOTYPE graph/custody contract (Package C engine G conventions; OD-G-1/OD-G-6 and SM-07 details open).",
        "operations": {
            "add_node": {"in": ["actor.tenant", "nodeId", "nodeType (EVIDENCE|DERIVED|SOURCE)", "evidenceIdentity?"],
                         "out": ["result (CREATED|DUPLICATE|IDENTITY_CONFLICT|NOT_FOUND)"]},
            "add_edge": {"in": ["actor.tenant", "fromNode", "toNode", "edgeType", "support (DECLARED|SUPPORTED|VERIFIED)", "assertedBy"],
                         "out": ["result (CREATED|REJECTED_CYCLE|NOT_FOUND)"]},
            "custody_event": {"in": ["actor.tenant", "evidenceNode", "eventId", "action", "custodian", "predecessorEventId", "attestationSha256"],
                              "out": ["result (RECORDED|RECORDED_WITH_GAP|DUPLICATE|DISPUTED|INVALID_ATTESTATION|NOT_FOUND)"]},
            "view": {"in": ["actor.tenant", "nodeId"], "out": ["identityConflicts", "edges", "provenanceGap", "custody"]},
        },
        "observable": "Both claims remain traceable; conflicts and gaps explicit; no ambiguity silently resolved; "
                      "unauthorized existence not disclosed through error differences.",
    }
    FORMAL_PREREQUISITES = [
        "Integrated custody and provenance view (M01/M06/M10/M11/M22, P20) with persistence and tenant-scoped storage",
        "Approved graph endpoint types and support precedence (OD-G-1, OD-G-6) and custody attestation scheme (SC-11, SC-19)",
    ]

    def generate(self, gen, ctx):
        cases = []
        for _ in range(ctx.variants):
            t = gen.tenant()
            s = _S(gen)
            ev = gen.ident("ev")
            a, b = gen.ident("n"), gen.ident("n")
            s.node(t, a, ident={"evidenceId": ev, "sha256": gen.blob(32).hex()})
            s.node(t, b, ident={"evidenceId": ev, "sha256": gen.blob(32).hex()})
            s.view(t, a)
            s.view(t, b)
            cases.append(self.make_case(gen, s.steps, {"category": "conflicting-evidence-identities", "expect": s.expect}))

            s = _S(gen)
            ns = [gen.ident("n") for _ in range(4)]
            for x in ns:
                s.node(t, x)
            s.edge(t, ns[0], ns[1])
            s.edge(t, ns[1], ns[2])
            s.edge(t, ns[2], ns[3])
            s.edge(t, ns[3], ns[0])
            s.edge(t, ns[2], ns[2], etype="custody_successor")
            s.edge(t, ns[3], ns[0], etype="related_to")
            s.view(t, ns[0])
            cases.append(self.make_case(gen, s.steps, {"category": "forbidden-cycles", "expect": s.expect}))

            s = _S(gen)
            t2 = gen.tenant()
            fa, fb, own = gen.ident("n"), gen.ident("n"), gen.ident("n")
            s.node(t, fa)
            s.node(t, fb)
            s.node(t2, own)
            s.edge(t2, own, fa, etype="related_to")
            s.edge(t2, own, gen.ident("n"), etype="related_to")
            s.view(t2, fa)
            s.view(t2, gen.ident("n"))
            s.custody(t2, fa, gen.ident("ce"), "TRANSFER", gen.ident("cust"), None)
            cases.append(self.make_case(gen, s.steps, {"category": "cross-scope-references", "expect": s.expect,
                                                       "nonDisclosurePairs": [[3, 4], [5, 6]]}))

            s = _S(gen)
            src, d = gen.ident("n"), gen.ident("n")
            p1, p2 = gen.ident("n"), gen.ident("n")
            s.node(t, src, "SOURCE")
            s.node(t, p1)
            s.node(t, p2)
            s.node(t, d, "DERIVED")
            s.view(t, d)
            s.edge(t, d, p1, support="DECLARED")
            s.edge(t, d, p2, support="SUPPORTED")
            s.edge(t, p1, src, etype="related_to", support="VERIFIED")
            s.view(t, d)
            s.view(t, p1)
            cases.append(self.make_case(gen, s.steps, {"category": "derivation-paths-support-and-missing-provenance", "expect": s.expect}))

            s = _S(gen)
            n = gen.ident("n")
            s.node(t, n)
            e1, e2, e3, e4 = (gen.ident("ce") for _ in range(4))
            c1, c2 = gen.ident("cust"), gen.ident("cust")
            s.custody(t, n, e1, "COLLECT", c1, None)
            s.custody(t, n, e1, "COLLECT", c1, None)
            s.custody(t, n, e1, "TRANSFER", c2, None)
            s.custody(t, n, e3, "TRANSFER", c2, e2)
            s.custody(t, n, e4, "ANALYZE", c2, e3, tamper=True)
            s.view(t, n)
            cases.append(self.make_case(gen, s.steps, {"category": "custody-duplicate-dispute-gap-attestation", "expect": s.expect}))
        return cases

    def oracle_selfcheck(self):
        return PV.selfcheck()

    def check(self, case, ref, obs, extra):
        reasons = []
        for e in ref["expect"]:
            r = resp(obs, e["step"])
            if e["op"] == "view":
                expect_eq(reasons, f"view[{e['step']}]", {k: r.get(k) for k in e["expected"]}, e["expected"])
            else:
                expect_eq(reasons, f"{e['op']}[{e['step']}].result", r.get("result"), e["expected"]["result"])
        for i, j in ref.get("nonDisclosurePairs", []):
            if resp(obs, ref["expect"][i]["step"]) != resp(obs, ref["expect"][j]["step"]):
                reasons.append(f"foreign vs unknown responses differ (steps {i},{j}): existence disclosure")
        return reasons

    def metamorphic(self, cases, correct_obs):
        # MR: adding the foreign-scope nodes does not alter the authorized tenant's view of its own node.
        rel = [c for c in cases if c.reference["category"] == "cross-scope-references"]
        ok = True
        for c in rel:
            o = correct_obs[c.case.token]
            ok &= (o[3].get("response") or {}) == (o[4].get("response") or {}) == {"result": "NOT_FOUND"}
        return [{"name": "foreign-and-unknown-indistinguishable", "ok": ok, "n": len(rel)}]
