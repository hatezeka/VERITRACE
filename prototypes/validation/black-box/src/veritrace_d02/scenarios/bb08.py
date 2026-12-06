"""BB-08 Duplicate Evidence and Replay."""
from __future__ import annotations

from ..digests import b64
from ..doubles import MOCK_LABEL, DoubleSet, RegistryDouble
from ..oracles import digest as dg
from ..protocol import Step
from .base import FaultDef, Scenario, expect_eq, resp


class BB08(Scenario):
    ID = "BB-08"
    TARGET_MODULE = "veritrace_d02.targets.bb08"
    FAULTS = [
        FaultDef("CountsTwice", "duplicate-counted-twice", "Duplicate delivery produces a second external commitment."),
        FaultDef("ConflictDiscarded", "conflict-silently-discarded", "Conflicting content reported as duplicate; conflict invisible."),
        FaultDef("LastWriteWins", "conflict-overwrites-original", "Conflicting content replaces the accepted original."),
        FaultDef("NewReceiptOnRetry", "non-idempotent-receipt", "Retries of the same request return new receipt identities."),
    ]
    MOCKS = [MOCK_LABEL + ": RegistryDouble records submissions to observe commitment side effects"]
    CONTRACT = {
        "fixtureContract": "D02 PROTOTYPE idempotency contract: identity = (tenant, evidenceId); no final persistence/idempotency contract is adopted.",
        "operations": {
            "submit": {"in": ["tenant", "streamId", "seq", "evidenceId", "contentB64", "idempotencyKey"],
                       "out": ["result (ACCEPTED|DUPLICATE|CONFLICT)", "receiptId"]},
            "get": {"in": ["tenant", "evidenceId"], "out": ["contentSha256", "receiptId"]},
            "stats": {"in": ["tenant"], "out": ["acceptedCount", "conflicts[]"]},
        },
        "dependency": "registry.submit (labelled test double) — commitment side effects observed by the evaluator",
        "observable": "Duplicate has no new commitment; conflicting content stays visible and the original is preserved.",
    }
    FORMAL_PREREQUISITES = [
        "Integrated ingestion/registration status (M05/M06/M12/M14/M24) with approved idempotency contract (SC-12)",
        "Genuine persistence and genuine Registry commitment observation (P22); test double is not evidence",
    ]

    def new_doubles(self):
        return DoubleSet(registry=RegistryDouble())

    def generate(self, gen, ctx):
        cases = []
        for _ in range(ctx.variants):
            def sub(tenant, ev, data, key=None):
                return Step("request", "submit", {"tenant": tenant, "streamId": "stm-1", "seq": gen.randint(1, 999),
                                                  "evidenceId": ev, "contentB64": b64(data),
                                                  "idempotencyKey": key or gen.ident("idem")})

            t, ev, data = gen.tenant(), gen.ident("ev"), gen.blob(gen.randint(8, 600))
            k = gen.ident("idem")
            steps = [sub(t, ev, data, k), sub(t, ev, data, k), Step("request", "get", {"tenant": t, "evidenceId": ev}),
                     Step("request", "stats", {"tenant": t})]
            cases.append(self.make_case(gen, steps, {"category": "exact-duplicate-same-key", "results": ["ACCEPTED", "DUPLICATE"],
                                                     "original": dg.sha256_hex(data), "accepted": 1, "conflicts": 0, "commitments": {0: 1}}))
            t, ev, data = gen.tenant(), gen.ident("ev"), gen.blob(gen.randint(8, 600))
            steps = [sub(t, ev, data), sub(t, ev, data), Step("request", "get", {"tenant": t, "evidenceId": ev}),
                     Step("request", "stats", {"tenant": t})]
            cases.append(self.make_case(gen, steps, {"category": "equivalent-request-new-key", "results": ["ACCEPTED", "DUPLICATE"],
                                                     "original": dg.sha256_hex(data), "accepted": 1, "conflicts": 0, "commitments": {0: 1}}))
            t, ev, data = gen.tenant(), gen.ident("ev"), gen.blob(gen.randint(8, 600))
            other = gen.blob(len(data))
            steps = [sub(t, ev, data), sub(t, ev, other), Step("request", "get", {"tenant": t, "evidenceId": ev}),
                     Step("request", "stats", {"tenant": t})]
            cases.append(self.make_case(gen, steps, {"category": "conflicting-content-same-identity", "results": ["ACCEPTED", "CONFLICT"],
                                                     "original": dg.sha256_hex(data), "accepted": 1, "conflicts": 1,
                                                     "conflictSha256": dg.sha256_hex(other), "commitments": {0: 1}}))
            t, ev, data = gen.tenant(), gen.ident("ev"), gen.blob(gen.randint(8, 600))
            reps = gen.randint(3, 6)
            steps = [sub(t, ev, data) for _ in range(reps)] + [Step("request", "get", {"tenant": t, "evidenceId": ev}),
                                                               Step("request", "stats", {"tenant": t})]
            cases.append(self.make_case(gen, steps, {"category": "repeated-processing-attempts",
                                                     "results": ["ACCEPTED"] + ["DUPLICATE"] * (reps - 1),
                                                     "original": dg.sha256_hex(data), "accepted": 1, "conflicts": 0, "commitments": {0: 1}}))
            t, data = gen.tenant(), gen.blob(64)
            ev1, ev2 = gen.ident("ev"), gen.ident("ev")
            steps = [sub(t, ev1, data), sub(t, ev2, data), Step("request", "get", {"tenant": t, "evidenceId": ev1}),
                     Step("request", "stats", {"tenant": t})]
            cases.append(self.make_case(gen, steps, {"category": "same-content-distinct-identity-control", "results": ["ACCEPTED", "ACCEPTED"],
                                                     "original": dg.sha256_hex(data), "accepted": 2, "conflicts": 0,
                                                     "commitments": {0: 1, 1: 1}}))
        return cases

    def oracle_selfcheck(self):
        return dg.selfcheck()

    def check(self, case, ref, obs, extra):
        reasons = []
        n = len(ref["results"])
        for i, exp in enumerate(ref["results"]):
            expect_eq(reasons, f"submit[{i}].result", resp(obs, i).get("result"), exp)
        first = resp(obs, 0).get("receiptId")
        for i, exp in enumerate(ref["results"]):
            if exp in ("DUPLICATE", "CONFLICT"):
                expect_eq(reasons, f"submit[{i}].receiptId (idempotent)", resp(obs, i).get("receiptId"), first)
        g, st = resp(obs, n), resp(obs, n + 1)
        expect_eq(reasons, "original preserved (get.contentSha256)", g.get("contentSha256"), ref["original"])
        expect_eq(reasons, "stats.acceptedCount", st.get("acceptedCount"), ref["accepted"])
        conf = st.get("conflicts") or []
        expect_eq(reasons, "visible conflicts", len(conf), ref["conflicts"])
        if ref.get("conflictSha256") and conf:
            expect_eq(reasons, "conflict digest", conf[0].get("conflictingSha256"), ref["conflictSha256"])
        sub_counts = ((extra.get("doubles") or {}).get("registry") or {}).get("submissionCounts", {})
        receipts = {resp(obs, int(i)).get("receiptId"): c for i, c in ref["commitments"].items()}
        expect_eq(reasons, "external commitments per accepted identity", sub_counts, receipts)
        return reasons

    def metamorphic(self, cases, correct_obs):
        # MR: replaying any already-accepted submission k extra times does not change stats or commitments.
        rel = [c for c in cases if c.reference["category"] in ("exact-duplicate-same-key", "repeated-processing-attempts")]
        ok = all((correct_obs[c.case.token][len(c.reference["results"]) + 1].get("response") or {}).get("acceptedCount") == 1
                 for c in rel)
        return [{"name": "replay-invariant-accepted-count", "ok": ok, "n": len(rel)}]
