"""BB-07 Out-of-Order Events."""
from __future__ import annotations

from ..oracles import streams as SO
from .base import FaultDef, Scenario
from .streamcommon import STREAM_CONTRACT_OPS, Script, check_stream

UNRESOLVED = ("PENDING", "CONFIRMED_OBSERVABLE", "UNKNOWN")


class BB07(Scenario):
    ID = "BB-07"
    TARGET_MODULE = "veritrace_d02.targets.streams"
    FAULTS = [
        FaultDef("ArrivalAsEventTime", "arrival-time-replaces-event-time", "Original event timestamp replaced by arrival time."),
        FaultDef("DropsLate", "late-evidence-discarded", "Evidence below the highest seen sequence acknowledged but discarded."),
        FaultDef("ImmediateConfirm", "false-permanent-gap-on-reorder", "Reordered arrival confirmed as a permanent gap."),
    ]
    CONTRACT = {
        "fixtureContract": "D02 PROTOTYPE stream contract (shared with BB-06); event time and arrival time are distinct fields.",
        "operations": STREAM_CONTRACT_OPS,
        "states": list(SO.STATES),
        "observable": "Pending sequence gap resolved without false permanent loss; original timestamps and identities preserved; "
                      "no invented chronological policy beyond the declared grace.",
    }
    FORMAL_PREREQUISITES = [
        "Integrated ingestion and gap-status interface (M05/M06/M14, P26) with approved grace policy (PD-08)",
        "Evaluator-controlled delayed delivery inside the configured grace period",
    ]

    def generate(self, gen, ctx):
        cases = []
        for _ in range(ctx.variants):
            g = gen.randint(60, 200)
            n = gen.randint(6, 12)
            base_ids = {q: gen.ident("ev") for q in range(1, n + 1)}
            times = {q: 1_700_000_000 + q * 11 for q in range(1, n + 1)}
            perms = [list(range(1, n + 1)), gen.shuffle(range(1, n + 1)), list(range(n, 0, -1)), gen.shuffle(range(1, n + 1))]
            group = gen.ident("grp")
            for k, order in enumerate(perms):
                s = Script(gen)
                s.register(1, g)
                t = 5000
                for q in order:
                    s.obs(1, q, t, event_time=times[q], evidence_id=base_ids[q])
                    t += gen.randint(1, max(1, g // (2 * n)))
                s.evaluate(t + 1)
                s.evaluate(t + 3 * g)
                for q in range(1, n + 1):
                    s.get(1, q)
                ref = s.reference("in-order" if k == 0 else "permutation-within-grace")
                ref["permutationGroup"] = group
                ref["expectedFinalEvents"] = {str(q): [base_ids[q], times[q]] for q in range(1, n + 1)}
                cases.append(self.make_case(gen, s.steps, ref))
            # late evidence beyond grace: reopened, never lost
            s = Script(gen)
            s.register(1, g)
            late = gen.randint(2, n - 1)
            t = 9000
            for q in range(1, n + 1):
                if q != late:
                    s.obs(1, q, t)
                    t += 1
            s.evaluate(t + 2 * g)
            s.obs(1, late, t + 2 * g + 3)
            s.evaluate(t + 2 * g + 4)
            s.get(1, late)
            cases.append(self.make_case(gen, s.steps, s.reference("late-beyond-grace-reopened")))
        return cases

    def oracle_selfcheck(self):
        return SO.selfcheck()

    def check(self, case, ref, obs, extra):
        reasons = check_stream(ref, obs)
        if ref["category"] != "late-beyond-grace-reopened":
            final = ref["evaluations"][-1]["gaps"]
            if any(gp["state"] in UNRESOLVED for gp in final):
                reasons.append("oracle inconsistency: permutation within grace produced unresolved gap")
        return reasons

    def metamorphic(self, cases, correct_obs):
        groups: dict[str, list] = {}
        for c in cases:
            if "permutationGroup" in c.reference:
                groups.setdefault(c.reference["permutationGroup"], []).append(c)
        ok, n = True, 0
        for members in groups.values():
            finals = set()
            for c in members:
                o = correct_obs[c.case.token]
                gets = {str(i + 1): [(o[g["step"]].get("response") or {}).get("evidenceId"),
                                     (o[g["step"]].get("response") or {}).get("eventTime")]
                        for i, g in enumerate(c.reference["gets"])}
                unresolved = [gp for gp in ((o[c.reference["evaluations"][-1]["step"]].get("response") or {}).get("gaps") or [])
                              if gp["state"] in UNRESOLVED]
                finals.add((repr(sorted(gets.items())), repr(unresolved)))
                ok &= gets == c.reference["expectedFinalEvents"]
                n += 1
            ok &= len(finals) == 1
        return [{"name": "reordering-preserves-final-evidence-state", "ok": ok, "n": n,
                 "detail": "same event identities, event times and no unresolved gaps across arrival permutations"}]
