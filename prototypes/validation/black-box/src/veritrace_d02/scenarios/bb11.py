"""BB-11 Service Restart and Recovery (isolated evaluator-owned fixture process and state directory)."""
from __future__ import annotations

from ..doubles import MOCK_LABEL, DoubleSet, RegistryDouble
from ..protocol import Step
from .base import FaultDef, Scenario, expect_eq, resp
from .bb10 import env


class _S:
    def __init__(self, gen, n):
        self.gen = gen
        self.ids = [gen.ident("intent") for _ in range(n)]
        self.dig = {i: gen.blob(32).hex() for i in self.ids}
        self.steps, self.expect = [], []

    def req(self, op, k, **exp):
        iid = self.ids[k]
        self.expect.append({"step": len(self.steps), "op": op, "intent": iid, **exp})
        payload = {"intentId": iid}
        if op == "enqueue":
            payload["payloadSha256"] = self.dig[iid]
        self.steps.append(Step("request", op, payload))

    def restart(self):
        self.steps.append(Step("env", "restart_target", {}))

    def env(self, **kw):
        self.steps.append(env("registry", **kw))

    def ref(self, cat, subs):
        return {"category": cat, "expect": self.expect, "submissions": {self.ids[k]: v for k, v in subs.items()}}


class BB11(Scenario):
    ID = "BB-11"
    TARGET_MODULE = "veritrace_d02.targets.gateway"
    FAULTS = [
        FaultDef("InMemoryOnly", "state-lost-after-restart", "Pending intents kept only in memory and lost on restart."),
        FaultDef("ReplayOnResume", "duplicate-processing-on-restart", "Non-final intents blindly re-submitted on restart."),
        FaultDef("CompletesOnResume", "pending-marked-complete-on-restart", "Pending intents marked VERIFIED on restart."),
    ]
    MOCKS = [MOCK_LABEL + ": RegistryDouble survives target restarts (it lives in the evaluator)"]
    CONTRACT = {
        "fixtureContract": "D02 PROTOTYPE recovery contract on the BB-10 gateway; meta.stateDir is an evaluator-owned per-case directory.",
        "operations": {"enqueue": {}, "dispatch": {}, "reconcile": {}, "status": {}},
        "environment": "restart_target = SIGKILL of the worker process group, new worker, begin_case(resume=true) with the same stateDir",
        "observable": "Checkpoint restored and pending intent deterministically reconciled; no duplicate processing; nothing marked complete without observation.",
    }
    FORMAL_PREREQUISITES = [
        "Integrated recovery interface (M24/M11/M12/M07, IF-32) with genuine persistence and approved restart contract",
        "Isolated restore using a novel evaluator checkpoint (SC-16); production durability is not shown by this fixture",
    ]
    SCOPE_LIMITS = ["Only evaluator-owned temporary processes and directories are stopped; no real service, database or Docker workload."]

    def new_doubles(self):
        return DoubleSet(registry=RegistryDouble())

    def metamorphic(self, cases, correct_obs):
        return _restart_transparency(cases, correct_obs)

    def generate(self, gen, ctx):
        cases = []
        for _ in range(ctx.variants):
            s = _S(gen, 3)
            for k in range(3):
                s.req("enqueue", k, state="QUEUED")
            s.req("dispatch", 0, state="SUBMITTED")
            s.restart()
            s.req("status", 0, state="SUBMITTED")
            s.req("status", 1, state="QUEUED")
            s.req("status", 2, state="QUEUED")
            s.req("reconcile", 0, state="VERIFIED")
            s.req("dispatch", 1, state="SUBMITTED")
            s.req("enqueue", 2, result="DUPLICATE", state="QUEUED")
            cases.append(self.make_case(gen, s.steps, s.ref("pending-and-submitted-survive-restart", {0: 1, 1: 1, 2: 0})))

            s = _S(gen, 1)
            s.env(mode="TIMEOUT_AFTER_COMMIT")
            s.req("enqueue", 0, state="QUEUED")
            s.req("dispatch", 0, state="AMBIGUOUS")
            s.env(mode="OK")
            s.restart()
            s.req("status", 0, state="AMBIGUOUS")
            s.req("reconcile", 0, state="VERIFIED")
            cases.append(self.make_case(gen, s.steps, s.ref("ambiguous-reconciled-after-restart", {0: 1})))

            s = _S(gen, 2)
            s.req("enqueue", 0, state="QUEUED")
            s.req("enqueue", 1, state="QUEUED")
            s.restart()
            s.restart()
            s.req("status", 0, state="QUEUED")
            s.req("status", 1, state="QUEUED")
            cases.append(self.make_case(gen, s.steps, s.ref("queued-survive-repeated-restart", {0: 0, 1: 0})))

            s = _S(gen, 1)
            s.restart()
            s.req("status", 0, result="NOT_FOUND")
            cases.append(self.make_case(gen, s.steps, s.ref("empty-state-control", {0: 0})))
        return cases

    def oracle_selfcheck(self):
        return [{"name": "restart-env-action-defined", "ok": True},
                {"name": "double-persists-in-evaluator", "ok": RegistryDouble().export()["submissionCounts"] == {}}]

    def check(self, case, ref, obs, extra):
        reasons = []
        for o in obs:
            if o["kind"] == "env" and o["op"] == "restart_target":
                expect_eq(reasons, f"restart[{o['step']}]", (o.get("result") or {}).get("restarted"), "AVAILABLE")
        for e in ref["expect"]:
            r = resp(obs, e["step"])
            if "result" in e:
                expect_eq(reasons, f"{e['op']}[{e['step']}].result", r.get("result"), e["result"])
            if "state" in e:
                expect_eq(reasons, f"{e['op']}[{e['step']}].state", r.get("state"), e["state"])
        counts = ((extra.get("doubles") or {}).get("registry") or {}).get("submissionCounts", {})
        for iid, n in ref["submissions"].items():
            expect_eq(reasons, f"submissions[{iid}]", counts.get(iid, 0), n)
        return reasons


def _restart_transparency(cases, correct_obs):
    """MR: a restart is invisible in state: the first status of an intent after a restart equals the last state
    observed for that intent before the restart (evaluated on the controlled correct target's observations)."""
    n, ok = 0, True
    for c in cases:
        obs = correct_obs.get(c.case.token) or []
        last, after_restart = {}, set()
        for step, o in zip(c.case.steps, obs):
            if step.kind == "env" and step.op == "restart_target":
                after_restart = set(last)
                continue
            if step.kind != "request":
                continue
            iid = step.payload.get("intentId")
            st = (o.get("response") or {}).get("state")
            if step.op == "status" and iid in after_restart:
                n += 1
                ok &= st == last[iid]
                after_restart.discard(iid)
            if st is not None:
                last[iid] = st
    return [{"name": "restart-transparency", "ok": ok and n > 0, "n": n}]

