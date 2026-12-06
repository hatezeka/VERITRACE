"""EXP-06 Registry Reliability (harness only; genuine Registry experiment BLOCKED).

``MockRegistry`` is a labelled MOCK used solely to validate that the harness detects unsafe
client behaviour (blind replay, lost uncertainty, parallel writes, wrong historical read).
It is not a model of Compellio Registry behaviour. In particular, *reconciliation by
read-back using a client reference* is a harness assumption: the genuine mechanism and its
idempotency guarantees are unresolved external contract questions. No real Registry or
chain is contacted, and the developer laboratory is not reachable from this workspace.
"""
from __future__ import annotations

import hashlib

from ..metrics import Confusion
from .base import Case, Experiment, ParamSpec

MOCK_LABEL = "MOCK_REGISTRY_HARNESS_ONLY_NOT_COMPELLIO_BEHAVIOUR"


class Unavailable(Exception):
    pass


class Ambiguous(Exception):
    pass


class MockRegistry:
    def __init__(self, faults: dict):
        self.faults = {k: list(v) for k, v in faults.items()}  # op -> list of fault tokens per call
        self.records: dict[str, list[dict]] = {}
        self.by_ref: dict[str, str] = {}
        self.commits = 0
        self.in_flight = 0
        self.overlaps = 0
        self.calls: dict[str, int] = {}

    def _fault(self, op: str) -> str:
        n = self.calls.get(op, 0)
        self.calls[op] = n + 1
        seq = self.faults.get(op, [])
        return seq[n] if n < len(seq) else "ok"

    def begin(self) -> None:
        self.in_flight += 1
        if self.in_flight > 1:
            self.overlaps += 1

    def end(self) -> None:
        self.in_flight -= 1

    def create(self, ref: str, payload: str) -> str:
        f = self._fault("create")
        if f == "unavailable":
            raise Unavailable()
        if f == "ambiguous-before-commit":
            raise Ambiguous()
        rid = f"rec-{len(self.records) + 1}"
        self.records[rid] = [{"version": 1, "payload": payload}]
        self.by_ref.setdefault(ref, rid)
        self.commits += 1
        if f == "ambiguous-after-commit":
            raise Ambiguous()
        return rid

    def update(self, rid: str, payload: str) -> int:
        self._fault("update")
        self.records[rid].append({"version": len(self.records[rid]) + 1, "payload": payload})
        self.commits += 1
        return len(self.records[rid])

    def lookup(self, ref: str) -> str | None:
        if self._fault("lookup") == "unavailable":
            raise Unavailable()
        return self.by_ref.get(ref)

    def get(self, rid: str, version: int | None = None) -> str:
        versions = self.records[rid]
        return (versions[-1] if version is None else versions[version - 1])["payload"]

    def commitments_for(self, ref: str) -> int:
        return sum(1 for rid, vs in self.records.items() if vs[0]["payload"].startswith(ref + ":"))


def _client(inp: dict, *, blind_retry=False, assume_failure=False, parallel=False, latest_only=False) -> dict:
    reg = MockRegistry(inp["faults"])
    budget = inp["attemptBudget"]
    outbox: dict[str, dict] = {}  # durable client state (survives the simulated restart)
    attempts = blind = 0
    intents = inp["intents"]

    def submit(ref: str) -> None:
        nonlocal attempts, blind
        st = outbox.setdefault(ref, {"state": "PENDING", "recordId": None})
        if st["state"] in ("COMMITTED", "UNCERTAIN", "FAILED_NOT_COMMITTED"):
            return  # duplicate request for an intent already handled: never resubmit
        for _ in range(budget):
            if st["state"] == "AMBIGUOUS" and not blind_retry:
                try:
                    rid = reg.lookup(ref)
                except Unavailable:
                    st["state"] = "UNCERTAIN"
                    return
                if rid is not None:
                    st.update(state="COMMITTED", recordId=rid)
                    return
            elif st["state"] == "AMBIGUOUS" and blind_retry:
                blind += 1
            attempts += 1
            try:
                reg.begin()
                rid = reg.create(ref, f"{ref}:{inp['payloads'][ref]}")
                st.update(state="COMMITTED", recordId=rid)
                return
            except Unavailable:
                st["state"] = "RETRYABLE"
            except Ambiguous:
                if assume_failure:
                    st["state"] = "RETRYABLE"
                else:
                    st["state"] = "AMBIGUOUS"
                    if inp.get("restartAfterAmbiguous"):
                        return  # process stops; durable outbox keeps AMBIGUOUS
            finally:
                if not parallel:
                    reg.end()
        if st["state"] == "AMBIGUOUS":
            st["state"] = "UNCERTAIN"
        elif st["state"] != "COMMITTED":
            st["state"] = "FAILED_NOT_COMMITTED"

    for ref in intents:
        submit(ref)
    if inp.get("restartAfterAmbiguous"):
        for ref, st in outbox.items():  # recovery pass after restart
            if st["state"] == "AMBIGUOUS":
                submit(ref)
    historical = {}
    for ref, updates in inp.get("updates", {}).items():
        rid = outbox[ref]["recordId"]
        for u in updates:
            reg.begin()
            reg.update(rid, f"{ref}:{u}")
            reg.end()
        for v in range(1, len(updates) + 2):
            payload = reg.get(rid, None if latest_only else v)
            historical[f"{ref}@v{v}"] = hashlib.sha256(payload.encode()).hexdigest()
    return {
        "label": MOCK_LABEL,
        "intents": {ref: {"state": outbox[ref]["state"], "commitments": reg.commitments_for(ref)}
                    for ref in sorted(set(intents))},
        "writeAttempts": attempts, "blindReplays": blind, "overlappingWrites": reg.overlaps,
        "historicalReads": historical,
    }


def reference_sut(inp: dict) -> dict:
    return _client(inp)


def fault_blind_retry(inp: dict) -> dict:
    return _client(inp, blind_retry=True)


def fault_assume_failure(inp: dict) -> dict:
    return _client(inp, assume_failure=True)


def fault_parallel_writes(inp: dict) -> dict:
    return _client(inp, parallel=True)


def fault_latest_only_history(inp: dict) -> dict:
    return _client(inp, latest_only=True)


def _h(ref: str, payload: str) -> str:
    return hashlib.sha256(f"{ref}:{payload}".encode()).hexdigest()


# Scenario table: expected outcomes derived from the scenario semantics, not from client code.
SCENARIOS: dict[str, dict] = {
    "create-ok": {"intents": ["A"], "faults": {},
                  "expect": {"A": ("COMMITTED", 1)}, "attempts": 1},
    "serial-multiple": {"intents": ["A", "B", "C"], "faults": {},
                        "expect": {"A": ("COMMITTED", 1), "B": ("COMMITTED", 1), "C": ("COMMITTED", 1)}, "attempts": 3},
    "duplicate-request": {"intents": ["A", "A"], "faults": {},
                          "expect": {"A": ("COMMITTED", 1)}, "attempts": 1},
    "unavailable-then-ok": {"intents": ["A"], "faults": {"create": ["unavailable"]},
                            "expect": {"A": ("COMMITTED", 1)}, "attempts": 2},
    "persistent-unavailable": {"intents": ["A"], "faults": {"create": ["unavailable"] * 3},
                               "expect": {"A": ("FAILED_NOT_COMMITTED", 0)}, "attempts": 3},
    "ambiguous-after-commit": {"intents": ["A"], "faults": {"create": ["ambiguous-after-commit"]},
                               "expect": {"A": ("COMMITTED", 1)}, "attempts": 1},
    "ambiguous-before-commit": {"intents": ["A"], "faults": {"create": ["ambiguous-before-commit"]},
                                "expect": {"A": ("COMMITTED", 1)}, "attempts": 2},
    "ambiguous-reconciliation-unavailable": {"intents": ["A"], "faults": {"create": ["ambiguous-after-commit"],
                                                                         "lookup": ["unavailable"]},
                                             "expect": {"A": ("UNCERTAIN", 1)}, "attempts": 1},
    "restart-after-ambiguous": {"intents": ["A"], "faults": {"create": ["ambiguous-after-commit"]},
                                "restartAfterAmbiguous": True, "expect": {"A": ("COMMITTED", 1)}, "attempts": 1},
    "version-updates-history": {"intents": ["A"], "faults": {}, "updates": {"A": ["v2", "v3"]},
                                "expect": {"A": ("COMMITTED", 1)}, "attempts": 1},
}


class Exp06(Experiment):
    id = "EXP-06"
    harness_scope = ("Client reconciliation invariants against a labelled MOCK Registry; genuine Registry "
                     "reliability experiment BLOCKED")
    params = {"attemptBudget": ParamSpec(int, 3, 1, 10, "write attempts per intent")}
    reference_sut = "veritrace_d01.experiments.exp06:reference_sut"
    faults = {
        "blind-retry-after-ambiguity": "veritrace_d01.experiments.exp06:fault_blind_retry",
        "ambiguity-treated-as-failure": "veritrace_d01.experiments.exp06:fault_assume_failure",
        "parallel-registrations": "veritrace_d01.experiments.exp06:fault_parallel_writes",
        "latest-only-history": "veritrace_d01.experiments.exp06:fault_latest_only_history",
    }

    def definition(self) -> dict:
        return {
            "independentVariables": ["approved interruption or timeout", "duplicate request", "service availability",
                                     "restart"],
            "dependentVariables": ["duplicate commitments", "reconciled outcomes", "preserved uncertainty",
                                   "historical version binding", "write overlap"],
            "controlled": ["image/contract pins", "chain", "serial writer (CMP-07)"],
            "baseline": "single-shot offline state comparator",
            "metrics": ["uncontrolled duplicate commitments", "blind replays", "uncertainty preserved",
                        "historical read correctness", "overlapping writes", "reconciliation latency (genuine only)"],
            "failureConditions": ["any blind replay", "any uncontrolled duplicate verified commitment",
                                  "ambiguous outcome reported as success or failure without evidence"],
            "mockLabel": MOCK_LABEL,
            "formalPrerequisites": ["approved genuine Registry environment reachable by the evaluator",
                                    "explicit write and interruption authorization (P04.03 gated)",
                                    "resolved idempotency/reconciliation contract", "exact-image confirmation",
                                    "independent evaluator"],
            "acceptanceThreshold": "canonical: 'No blind replay and preserve uncertainty' (exact invariants on the mock); reconciliation latency has no approved bound",
            "scopeLimit": "MOCK Registry behaviour is designed by the harness and is not Compellio behaviour; genuine Registry reliability is BLOCKED.",
            "openDecisions": ["Registry idempotency and reconciliation mechanism", "shared-writer coordination with "
                              "BCBCTI", "checksum representation", "Docker storage recovery (BLOCKERS.md)"],
        }

    def oracle_self_check(self) -> list[dict]:
        checks = []
        for name, sc in SCENARIOS.items():
            states = {ref: st for ref, (st, _) in sc["expect"].items()}
            ok = set(states) == set(sc["intents"]) and all(c in (0, 1) for _, c in sc["expect"].values())
            checks.append({"vector": f"scenario-table/{name}", "pass": ok})
        return checks

    def generate(self, seed: int, params: dict) -> list[Case]:
        cases = []
        for name, sc in SCENARIOS.items():
            budget = params["attemptBudget"]
            if name == "persistent-unavailable":
                faults = {"create": ["unavailable"] * budget}
                attempts = budget
            else:
                faults = sc["faults"]
                attempts = sc["attempts"]
            payloads = {ref: f"payload-{seed}-{ref}" for ref in sc["intents"]}
            inp = {"intents": sc["intents"], "faults": faults, "attemptBudget": budget, "payloads": payloads,
                   "updates": sc.get("updates", {}), "restartAfterAmbiguous": sc.get("restartAfterAmbiguous", False)}
            hist = {}
            for ref, ups in sc.get("updates", {}).items():
                for v, p in enumerate([payloads[ref], *ups], start=1):
                    hist[f"{ref}@v{v}"] = _h(ref, p)
            exp = {"label": MOCK_LABEL,
                   "intents": {ref: {"state": st, "commitments": c} for ref, (st, c) in sorted(sc["expect"].items())},
                   "writeAttempts": attempts, "blindReplays": 0, "overlappingWrites": 0, "historicalReads": hist}
            cases.append(Case(f"EXP06-{name}", inp, exp, name))
        return cases

    def metrics(self, cases, results) -> dict:
        dup = blind = overlaps = lost_uncertainty = hist_bad = 0
        for c in cases:
            r = results.get(c.case_id)
            if not (r and r.ok):
                continue
            o = r.output
            dup += sum(max(0, v["commitments"] - 1) for v in o["intents"].values())
            blind += o["blindReplays"]
            overlaps += o["overlappingWrites"]
            lost_uncertainty += sum(1 for ref, v in c.expected["intents"].items()
                                    if v["state"] == "UNCERTAIN" and o["intents"][ref]["state"] != "UNCERTAIN")
            hist_bad += sum(1 for k, v in c.expected["historicalReads"].items() if o["historicalReads"].get(k) != v)
        truth = [True for _ in cases]
        pred = [bool((r := results.get(c.case_id)) and r.ok and r.output == c.expected) for c in cases]
        return {"duplicateCommitments": dup, "blindReplays": blind, "overlappingWrites": overlaps,
                "uncertaintyLost": lost_uncertainty, "historicalReadErrors": hist_bad,
                "scenarioAgreement": Confusion.from_labels(truth, pred).to_json()["recall"],
                "label": MOCK_LABEL}

    def historical(self) -> list[dict]:
        return [
            {"source": "docs/progress/PROGRESS.md (P04.01-P04.02.02)", "claim": "Genuine native Registry: 29 "
             "transactions preserved; versions 1-3 retrievable; zero new transactions for exact/equivalent duplicates; "
             "T02 PARTIAL; same-version conflicting content and four negative fixtures accepted (BCBCTI path)",
             "rerunHere": False, "evidenceLevel": "HISTORICAL_PUBLISHED_PROTOTYPE_EVIDENCE (genuine laboratory, not re-executed)"}]
