"""BB-06 Missing Evidence and Sequence Gaps."""
from __future__ import annotations

from ..oracles import streams as SO
from .base import FaultDef, Scenario
from .streamcommon import STREAM_CONTRACT_OPS, Script, check_stream


class BB06(Scenario):
    ID = "BB-06"
    TARGET_MODULE = "veritrace_d02.targets.streams"
    FAULTS = [
        FaultDef("ImmediateConfirm", "gap-confirmed-without-grace", "Gap confirmed at detection; grace ignored."),
        FaultDef("TrustsUnauthenticated", "unauthenticated-checkpoint-creates-gap", "Unauthenticated (rate/heartbeat) basis confirms absence."),
        FaultDef("NoReopen", "premature-confirmation-hidden", "Late arrival after confirmation does not reopen the gap."),
        FaultDef("HealthIgnored", "unknown-health-confirmed", "Gap confirmed although source health was unavailable."),
        FaultDef("EpochBlind", "cross-epoch-resolution", "Observation from another epoch resolves a gap."),
    ]
    CONTRACT = {
        "fixtureContract": "D02 PROTOTYPE stream contract implementing SM-06 states; grace values are evaluator inputs (PD-08).",
        "operations": STREAM_CONTRACT_OPS,
        "states": list(SO.STATES),
        "observable": "Pending then confirmed within policy; unknown preserved; no confirmation from unauthenticated basis; "
                      "no claim about events never independently observable; a gap is never reported as deletion.",
    }
    FORMAL_PREREQUISITES = [
        "Integrated ingestion and gap-status interface (M05/M06/M14, P26) with approved grace policy (PD-08)",
        "Authenticated source stream and checkpoints under evaluator control",
    ]

    def generate(self, gen, ctx):
        cases = []
        for _ in range(ctx.variants):
            g = gen.randint(30, 120)
            n = gen.randint(8, 20)
            a, b = gen.randint(2, n - 4), None
            b = a + gen.randint(0, 2)

            def base(s, skip):
                s.register(1, g)
                t = 1000
                for q in range(1, n + 1):
                    if q not in skip:
                        s.obs(1, q, t)
                    t += 1
                return t

            s = Script(gen)
            t = base(s, set(range(a, b + 1)))
            s.evaluate(t + g // 2)
            cases.append(self.make_case(gen, s.steps, s.reference("gap-pending")))

            s = Script(gen)
            t = base(s, set(range(a, b + 1)))
            s.evaluate(t + g // 2)
            s.evaluate(t + 2 * g)
            cases.append(self.make_case(gen, s.steps, s.reference("gap-pending-then-confirmed")))

            s = Script(gen)
            t = base(s, {a})
            s.obs(1, a, t + 1)
            s.evaluate(t + 3 * g)
            s.get(1, a)
            cases.append(self.make_case(gen, s.steps, s.reference("delayed-resolved-within-grace")))

            s = Script(gen)
            t = base(s, {a})
            s.evaluate(t + 2 * g)
            s.obs(1, a, t + 2 * g + 5)
            s.evaluate(t + 2 * g + 10)
            cases.append(self.make_case(gen, s.steps, s.reference("confirmed-then-reopened")))

            s = Script(gen)
            t = base(s, {a})
            s.health("UNAVAILABLE", t + 1)
            s.evaluate(t + 3 * g)
            s.close(1, t + 3 * g + 1)
            s.evaluate(t + 3 * g + 2)
            cases.append(self.make_case(gen, s.steps, s.reference("unknown-health-then-closed-scope")))

            s = Script(gen)
            t = base(s, set())
            s.checkpoint(1, n + gen.randint(2, 5), False, t + 1)
            s.evaluate(t + 5 * g)
            s.checkpoint(1, n + 2, True, t + 5 * g + 1)
            s.evaluate(t + 5 * g + 2)
            s.evaluate(t + 7 * g)
            cases.append(self.make_case(gen, s.steps, s.reference("checkpoint-authenticated-vs-unauthenticated")))

            s = Script(gen)
            t = base(s, {a})
            s.obs(1, a - 1, t + 1, expect="DUPLICATE")
            s.obs(1, a + 1, t + 2, evidence_id=gen.ident("ev"), expect="CONFLICT")
            s.evaluate(t + 3 * g)
            cases.append(self.make_case(gen, s.steps, s.reference("duplicate-and-conflict-not-recovery")))

            s = Script(gen)
            t = base(s, {a})
            s.register(2, g)
            s.obs(2, 1, t + 1)
            s.obs(2, a, t + 2)
            s.evaluate(t + 3 * g)
            cases.append(self.make_case(gen, s.steps, s.reference("cross-epoch-no-resolution")))

            s = Script(gen)
            t = base(s, set())
            s.evaluate(t + 3 * g)
            cases.append(self.make_case(gen, s.steps, s.reference("complete-sequence-control")))

            s = Script(gen)
            c = min(n - 1, b + 2)
            t = base(s, {a, c})
            s.obs(1, c, t + 1)
            s.health("UNAVAILABLE", t + g + 10)
            s.evaluate(t + 4 * g)
            cases.append(self.make_case(gen, s.steps, s.reference("multiple-gaps-mixed-states")))
        return cases

    def oracle_selfcheck(self):
        return SO.selfcheck()

    def check(self, case, ref, obs, extra):
        return check_stream(ref, obs)

    def metamorphic(self, cases, correct_obs):
        # MR: an unauthenticated checkpoint never creates a gap (oracle and correct target agree).
        rel = [c for c in cases if c.reference["category"] == "checkpoint-authenticated-vs-unauthenticated"]
        ok = all(c.reference["evaluations"][0]["gaps"] == [] and
                 (correct_obs[c.case.token][c.reference["evaluations"][0]["step"]].get("response") or {}).get("gaps") == []
                 for c in rel)
        return [{"name": "unauthenticated-basis-never-confirms-absence", "ok": ok, "n": len(rel)}]
