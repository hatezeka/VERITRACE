"""Security-control harness framework.

Each control harness defines:
  * canonical identity (resolved from the pinned SECURITY_CONTROL_CATALOG.json),
  * a fixture (data handed to the target) and deterministic cases,
  * an independent oracle computing the expected outcome of every case
    (never by calling target code),
  * a conformance predicate comparing expected and observed,
  * oracle self-checks against known answers,
  * deliberately faulty target variants (negative controls) that MUST be detected,
  * the genuine-product prerequisites that keep the formal control BLOCKED.

Execution: the reference variant and each faulty variant run in separate bounded
worker processes. Verdicts are computed in the evaluator only.
"""
from __future__ import annotations

import random
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from . import catalog
from .bounded import ExecResult, Limits, run_bounded
from .digests import digest_obj
from .vocab import (EvidenceClass, ExecStatus, HARNESS_DISCLAIMER, NegativeOutcome,
                    Status)


@dataclass
class Case:
    id: str
    op: str
    args: dict
    category: str = "positive"  # positive | negative | boundary | invalid
    note: str = ""


@dataclass
class CaseVerdict:
    id: str
    category: str
    conforms: bool
    expected: Any
    observed: Any
    detail: str = ""


@dataclass
class RunContext:
    seed: int
    workdir: Path
    limits: Limits
    extra: dict = field(default_factory=dict)

    def rng(self, salt: str) -> random.Random:
        return random.Random(f"{self.seed}:{salt}")


class ControlHarness:
    control_id: str = ""
    target_module: str = ""
    reference_variant: str = "reference"
    faulty_variants: dict[str, str] = {}
    allow_loopback: bool = False
    # Genuine prerequisites keeping the formal control execution BLOCKED.
    product_prerequisites: list[str] = []
    formal_status: Status = Status.BLOCKED
    evidence_class: EvidenceClass = EvidenceClass.CONTROLLED_SYNTHETIC_TARGET
    future_adapter: dict = {}
    notes: list[str] = []

    # ---- hooks -------------------------------------------------------
    def setup(self, ctx: RunContext) -> None:  # pragma: no cover - default no-op
        return None

    def teardown(self, ctx: RunContext) -> None:  # pragma: no cover - default no-op
        return None

    def fixture(self, ctx: RunContext) -> dict:
        return {}

    def cases(self, ctx: RunContext) -> list[Case]:
        raise NotImplementedError

    def expected(self, case: Case, ctx: RunContext) -> Any:
        raise NotImplementedError

    def conforms(self, case: Case, expected: Any, observed: Any) -> tuple[bool, str]:
        ok = expected == observed
        return ok, "" if ok else "observed differs from independent expectation"

    def oracle_selfcheck(self, ctx: RunContext) -> list[dict]:
        return []

    def extra_checks(self, ctx: RunContext) -> list[dict]:
        """Additional evaluator-side checks (e.g. evidence-classification cases)."""
        return []

    def digest_view(self, observed: Any) -> Any:
        """Projection of an observation used in the outcome digest. Controls whose correct
        behaviour is randomised (e.g. AES-GCM nonces) override this to keep the digest
        reproducible; conformity is always judged on the full observation."""
        return observed

    def variant_fixture(self, variant: str, ctx: RunContext) -> dict:
        return self.fixture(ctx)

    # ---- execution -------------------------------------------------------
    def definition(self) -> dict:
        c = catalog.control(self.control_id)
        return {
            "id": c["id"], "title": c["title"], "objective": c["objective"],
            "requiredBehavior": c["requiredBehavior"], "pass": c["pass"],
            "failure": c["failure"], "positiveTest": c["positiveTest"],
            "negativeTest": c["negativeTest"], "evidence": c["evidence"],
            "requirements": c["requirements"], "modules": c["modules"],
            "sources": c["sources"], "finalValidationPhases": c["finalValidationPhases"],
            "implementationPhases": c["implementationPhases"],
            "catalogImplementationStatus": c["implementationStatus"],
            "catalogVerificationStatus": c["verificationStatus"],
        }

    def _execute_variant(self, variant: str, cases: list[Case], ctx: RunContext) -> ExecResult:
        req = {
            "kind": "target", "module": self.target_module, "variant": variant,
            "fixture": self.variant_fixture(variant, ctx),
            "cases": [{"id": c.id, "op": c.op, "args": c.args} for c in cases],
            "allow_loopback": self.allow_loopback,
        }
        return run_bounded(req, ctx.limits, workdir=ctx.extra.get("worker_cwd"))

    def _judge(self, cases: list[Case], expected: dict[str, Any], res: ExecResult) -> list[CaseVerdict]:
        if res.status is not ExecStatus.COMPLETED:
            return [CaseVerdict(c.id, c.category, False, expected[c.id], None,
                                f"execution {res.status.value}") for c in cases]
        observed = {r["id"]: r["observed"] for r in res.payload["results"]}
        out = []
        for c in cases:
            obs = observed.get(c.id)
            ok, detail = self.conforms(c, expected[c.id], obs)
            out.append(CaseVerdict(c.id, c.category, ok, expected[c.id], obs, detail))
        return out

    def run(self, ctx: RunContext) -> dict:
        t0 = time.time()
        self.setup(ctx)
        try:
            selfcheck = self.oracle_selfcheck(ctx)
            cases = self.cases(ctx)
            ids = [c.id for c in cases]
            if len(ids) != len(set(ids)):
                raise ValueError(f"{self.control_id}: duplicate case ids")
            expected = {c.id: self.expected(c, ctx) for c in cases}
            ref = self._execute_variant(self.reference_variant, cases, ctx)
            ref_verdicts = self._judge(cases, expected, ref)
            negatives = []
            for variant, description in self.faulty_variants.items():
                res = self._execute_variant(variant, cases, ctx)
                verdicts = self._judge(cases, expected, res)
                failing = [v.id for v in verdicts if not v.conforms]
                if res.status is not ExecStatus.COMPLETED:
                    # Execution failure is not counted as detection; it is reported as ERROR.
                    outcome = NegativeOutcome.ERROR
                elif failing:
                    outcome = NegativeOutcome.DETECTED
                else:
                    outcome = NegativeOutcome.SURVIVED
                negatives.append({
                    "variant": variant, "description": description,
                    "execution": res.status.value, "outcome": outcome.value,
                    "detectingCases": failing[:12], "detectingCaseCount": len(failing),
                })
            extra = self.extra_checks(ctx)
        finally:
            self.teardown(ctx)
        ref_ok = ref.status is ExecStatus.COMPLETED and all(v.conforms for v in ref_verdicts)
        selfcheck_ok = all(s["ok"] for s in selfcheck)
        extra_ok = all(e["ok"] for e in extra)
        neg_ok = bool(negatives) and all(n["outcome"] == "DETECTED" for n in negatives)
        harness = Status.PASS if (ref_ok and selfcheck_ok and extra_ok and neg_ok) else Status.FAIL
        deterministic = {
            "control": self.control_id,
            "cases": [{"id": v.id, "category": v.category, "conforms": v.conforms,
                       "expected": v.expected, "observed": self.digest_view(v.observed)} for v in ref_verdicts],
            "negatives": [{k: n[k] for k in ("variant", "outcome", "detectingCaseCount")}
                          for n in negatives],
            "selfcheck": [{k: s[k] for k in ("name", "ok")} for s in selfcheck],
            "extra": [{k: e[k] for k in ("name", "ok")} for e in extra],
        }
        cats: dict[str, int] = {}
        for c in cases:
            cats[c.category] = cats.get(c.category, 0) + 1
        return {
            "control": self.definition(),
            "evidenceClass": self.evidence_class.value,
            "fixtureLabel": "D03_CONTROLLED_SYNTHETIC_FIXTURE_NOT_PRODUCT_BEHAVIOUR",
            "harnessOutcome": harness.value,
            "referenceTarget": {
                "module": self.target_module, "variant": self.reference_variant,
                "execution": ref.status.value, "caseCount": len(cases),
                "conformingCases": sum(v.conforms for v in ref_verdicts),
                "nonConforming": [v.__dict__ for v in ref_verdicts if not v.conforms][:10],
                "categories": cats, "wallSeconds": round(ref.wall_seconds, 4),
            },
            "oracleSelfCheck": {"status": "PASS" if selfcheck_ok else "FAIL", "checks": selfcheck},
            "negativeControls": negatives,
            "negativeControlStatus": "PASS" if neg_ok else "FAIL",
            "additionalChecks": extra,
            "resourceLimits": ctx.limits.as_dict(),
            "formalStatus": self.formal_status.value,
            "formalPrerequisites": self.product_prerequisites,
            "futureAdapter": self.future_adapter,
            "notes": [HARNESS_DISCLAIMER, *self.notes],
            "outcomeDigest": digest_obj(deterministic),
            "measurement": {"startedEpoch": round(t0, 3), "elapsedSeconds": round(time.time() - t0, 4)},
        }


def check(name: str, ok: bool, detail: str = "") -> dict:
    return {"name": name, "ok": bool(ok), "detail": detail}


Registry = dict[str, Callable[[], ControlHarness]]
