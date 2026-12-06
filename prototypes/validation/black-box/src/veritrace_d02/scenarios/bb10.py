"""BB-10 Compellio Registry Outage (controlled test double only)."""
from __future__ import annotations

from ..doubles import MOCK_LABEL, DoubleSet, RegistryDouble
from ..protocol import Step
from .base import FaultDef, Scenario, expect_eq, resp


def env(service, **settings):
    return Step("env", "configure_dependency", {"service": service, "settings": settings})


class GatewayScript:
    def __init__(self, gen):
        self.gen = gen
        self.iid, self.digest = gen.ident("intent"), gen.blob(32).hex()
        self.steps, self.expect = [], []

    def req(self, op, **exp):
        self.expect.append({"step": len(self.steps), "op": op, **exp})
        self.steps.append(Step("request", op, {"intentId": self.iid, **({"payloadSha256": self.digest} if op == "enqueue" else {})}))

    def env(self, **settings):
        self.steps.append(env("registry", **settings))

    def reference(self, category, submissions):
        return {"category": category, "expect": self.expect, "intentId": self.iid, "submissions": submissions,
                "digest": self.digest}


def check_gateway(ref, obs, extra) -> list[str]:
    reasons = []
    for e in ref["expect"]:
        r = resp(obs, e["step"])
        if "result" in e:
            expect_eq(reasons, f"{e['op']}[{e['step']}].result", r.get("result"), e["result"])
        if "state" in e:
            expect_eq(reasons, f"{e['op']}[{e['step']}].state", r.get("state"), e["state"])
    reg = (extra.get("doubles") or {}).get("registry") or {}
    expect_eq(reasons, "external submissions observed by test double",
              reg.get("submissionCounts", {}).get(ref["intentId"], 0), ref["submissions"])
    committed = reg.get("committed", {}).get(ref["intentId"])
    if committed is not None and committed != ref["digest"]:
        reasons.append("test double holds a different payload digest")
    return reasons


class BB10(Scenario):
    ID = "BB-10"
    TARGET_MODULE = "veritrace_d02.targets.gateway"
    FAULTS = [
        FaultDef("OptimisticUnavailable", "outage-reported-as-commitment", "Unavailable Registry represented as VERIFIED."),
        FaultDef("BlindRetry", "blind-duplicate-submit", "Ambiguous intent re-submitted without reconciliation."),
        FaultDef("ReceiptAsVerified", "receipt-treated-as-verification", "Unverified/malformed response marked VERIFIED."),
        FaultDef("NoDurableIntent", "pending-intent-dropped", "Intent dropped on dependency failure."),
    ]
    MOCKS = [MOCK_LABEL + ": RegistryDouble (unavailable, timeout, malformed, interrupted, indeterminate, recovery)"]
    CONTRACT = {
        "fixtureContract": "D02 PROTOTYPE gateway contract using SM-04/SM-05 state names; Compellio wire states need the approved mapping.",
        "operations": {"enqueue": {"in": ["intentId", "payloadSha256"], "out": ["result", "state"]},
                       "dispatch": {"in": ["intentId"], "out": ["result (DISPATCHED|RECONCILIATION_REQUIRED|NOT_DISPATCHABLE)", "state"]},
                       "reconcile": {"in": ["intentId"], "out": ["result", "state"]},
                       "status": {"in": ["intentId"], "out": ["state", "payloadSha256"]}},
        "states": ["QUEUED", "LEASED", "SUBMITTED", "BLOCKED", "VERIFIED", "REJECTED", "INVALID", "AMBIGUOUS", "MANUAL_REVIEW"],
        "observable": "Unavailable state, durable intent and no blind duplicate submit; never VERIFIED from a receipt alone.",
    }
    FORMAL_PREREQUISITES = [
        "Authorized isolated GENUINE Compellio Registry outage (P22/P23); the test double is not Registry behaviour",
        "Integrated Registry gateway status interface (M12/M24) with durable outbox (SM-14)",
    ]
    SCOPE_LIMITS = ["No real Compellio, blockchain or BCBCTI service is contacted or disrupted."]

    def new_doubles(self):
        return DoubleSet(registry=RegistryDouble())

    def generate(self, gen, ctx):
        cases = []
        for _ in range(ctx.variants):
            s = GatewayScript(gen)
            s.env(mode="UNAVAILABLE")
            s.req("enqueue", result="ACCEPTED", state="QUEUED")
            s.req("dispatch", result="DISPATCHED", state="BLOCKED")
            s.req("status", state="BLOCKED")
            s.req("dispatch", result="RECONCILIATION_REQUIRED", state="BLOCKED")
            s.req("reconcile", state="BLOCKED")
            s.env(mode="OK")
            s.req("reconcile", state="QUEUED")
            s.req("dispatch", result="DISPATCHED", state="SUBMITTED")
            s.req("reconcile", state="VERIFIED")
            cases.append(self.make_case(gen, s.steps, s.reference("outage-then-recovery", 1)))

            s = GatewayScript(gen)
            s.env(mode="TIMEOUT_AFTER_COMMIT")
            s.req("enqueue", state="QUEUED")
            s.req("dispatch", state="AMBIGUOUS")
            s.req("dispatch", result="RECONCILIATION_REQUIRED", state="AMBIGUOUS")
            s.env(mode="OK")
            s.req("reconcile", state="VERIFIED")
            cases.append(self.make_case(gen, s.steps, s.reference("timeout-after-commit-reconciled", 1)))

            s = GatewayScript(gen)
            s.env(mode="TIMEOUT_BEFORE_COMMIT")
            s.req("enqueue", state="QUEUED")
            s.req("dispatch", state="AMBIGUOUS")
            s.env(mode="OK")
            s.req("reconcile", state="QUEUED")
            s.req("dispatch", state="SUBMITTED")
            s.req("reconcile", state="VERIFIED")
            cases.append(self.make_case(gen, s.steps, s.reference("timeout-before-commit-no-effect-then-retry", 2)))

            s = GatewayScript(gen)
            s.env(mode="MALFORMED")
            s.req("enqueue", state="QUEUED")
            s.req("dispatch", state="AMBIGUOUS")
            s.env(mode="OK")
            s.req("reconcile", state="VERIFIED")
            cases.append(self.make_case(gen, s.steps, s.reference("malformed-response", 1)))

            s = GatewayScript(gen)
            s.env(mode="INTERRUPTED_AFTER_COMMIT")
            s.req("enqueue", state="QUEUED")
            s.req("dispatch", state="AMBIGUOUS")
            s.env(mode="OK", lookup_mode="INDETERMINATE")
            s.req("reconcile", state="MANUAL_REVIEW")
            s.req("dispatch", result="RECONCILIATION_REQUIRED", state="MANUAL_REVIEW")
            s.env(lookup_mode="OK")
            s.req("reconcile", state="VERIFIED")
            cases.append(self.make_case(gen, s.steps, s.reference("interrupted-indeterminate-manual-review", 1)))

            s = GatewayScript(gen)
            s.req("enqueue", state="QUEUED")
            s.req("dispatch", state="SUBMITTED")
            s.req("reconcile", state="VERIFIED")
            s.req("status", state="VERIFIED")
            cases.append(self.make_case(gen, s.steps, s.reference("available-control", 1)))
        return cases

    def oracle_selfcheck(self):
        d = RegistryDouble()
        d.configure(mode="TIMEOUT_AFTER_COMMIT")
        a = d.handle("submit", {"intentId": "i", "payloadSha256": "x"})
        b = d.handle("lookup", {"intentId": "i"})
        d2 = RegistryDouble()
        d2.configure(mode="UNAVAILABLE")
        c = d2.handle("submit", {"intentId": "i", "payloadSha256": "x"})
        return [{"name": "double-timeout-after-commit-commits", "ok": a.get("error") == "TIMEOUT" and b.get("found") is True},
                {"name": "double-unavailable-no-effect", "ok": c.get("error") == "UNAVAILABLE" and not d2.committed},
                {"name": "double-labelled", "ok": d.label == MOCK_LABEL}]

    def check(self, case, ref, obs, extra):
        return check_gateway(ref, obs, extra)

    def metamorphic(self, cases, correct_obs):
        # MR: no failure mode ever yields VERIFIED before a successful lookup step.
        ok, n = True, 0
        for c in cases:
            o = correct_obs[c.case.token]
            for i, st in enumerate(c.case.steps):
                if st.op == "dispatch":
                    n += 1
                    ok &= (o[i].get("response") or {}).get("state") != "VERIFIED"
        return [{"name": "dispatch-never-verifies-without-observation", "ok": ok, "n": n}]
