"""Scenario definition base class.

A scenario supplies (1) a public contract, (2) a generator producing public cases and separate
reference records, (3) an independent oracle self-check, (4) a case checker that compares
externally observable target outputs with the revealed references, (5) metamorphic relations,
(6) one controlled correct target and deliberately incorrect targets, and (7) the formal
prerequisites that block product evaluation.

A scenario never imports target code; targets never import scenario or oracle code (enforced by
tests/test_separation.py).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..doubles import DoubleSet
from ..protocol import Case, Step
from ..vocab import CaseVerdict, TargetKind


@dataclass
class CaseDef:
    case: Case
    reference: dict
    scored: bool = True  # False => diagnostic (unresolved contract), excluded from scored denominator


@dataclass
class FaultDef:
    cls: str
    name: str
    description: str


@dataclass
class ScenarioContext:
    seed: str
    variants: int = 2  # variants per case category
    config: dict = field(default_factory=dict)


class Scenario:
    ID = ""
    TARGET_MODULE = ""
    CORRECT = "Correct"
    FAULTS: list[FaultDef] = []
    CONTRACT: dict = {}
    FORMAL_PREREQUISITES: list[str] = []
    MOCKS: list[str] = []  # labelled test doubles the harness uses for this scenario
    HISTORICAL: list[dict] = []  # preserved published findings (not rerun)
    SCOPE_LIMITS: list[str] = []
    CUSTOM_EXECUTION = False

    # ---- generation -----------------------------------------------------------------------------
    def generate(self, gen, ctx: ScenarioContext) -> list[CaseDef]:  # pragma: no cover - abstract
        raise NotImplementedError

    @staticmethod
    def make_case(gen, steps: list[Step], reference: dict, *, scored: bool = True,
                  sentinels: list[str] | None = None) -> CaseDef:
        return CaseDef(Case(gen.token(), steps, list(sentinels or [])), reference, scored)

    # ---- dependencies / environment -------------------------------------------------------------
    def new_doubles(self) -> DoubleSet | None:
        return None

    def apply_env(self, step: Step, runtime) -> dict:
        if step.op == "configure_dependency":
            runtime.doubles.configure(step.payload["service"], **step.payload.get("settings", {}))
            return {"configured": step.payload["service"]}
        if step.op == "restart_target":
            avail = runtime.restart()
            return {"restarted": avail}
        raise ValueError(f"unknown env op {step.op}")

    # ---- oracles and scoring --------------------------------------------------------------------
    def oracle_selfcheck(self) -> list[dict]:
        return []

    def check(self, case: Case, ref: dict, obs: list[dict], extra: dict) -> list[str]:  # pragma: no cover
        raise NotImplementedError

    def metamorphic(self, cases: list[CaseDef], correct_obs: dict[str, list[dict]]) -> list[dict]:
        return []

    def evaluate(self, cdef: CaseDef, ref: dict, obs: list[dict], extra: dict) -> tuple[CaseVerdict, list[str]]:
        for o in obs:
            if o.get("kind") != "request":
                continue
            st = o.get("status")
            if st == "NOT_EXECUTED":
                continue
            if st == "LEAK_BLOCKED":
                return CaseVerdict.CASE_EVALUATOR_ERROR, ["evaluator attempted to send private data; request blocked"]
            if st == "UNAVAILABLE":
                return CaseVerdict.CASE_NOT_EXECUTED, [f"target unavailable: {o.get('error')}"]
            if st == "TIMEOUT":
                return CaseVerdict.CASE_TIMEOUT, [f"step {o['step']} {o['op']}: timeout"]
            if st == "RESOURCE_LIMIT":
                return CaseVerdict.CASE_RESOURCE_LIMIT, [f"step {o['step']} {o['op']}: {o.get('error')}"]
            if st != "OK":
                return CaseVerdict.CASE_TARGET_ERROR, [f"step {o['step']} {o['op']}: {st} {o.get('error')}"]
            resp = o.get("response") or {}
            if resp.get("result") == "UNSUPPORTED_OPERATION" and o["op"] in self.CONTRACT.get("operations", {}):
                return CaseVerdict.CASE_UNSUPPORTED, [f"required operation {o['op']} unsupported by target"]
        try:
            reasons = self.check(cdef.case, ref, obs, extra)
        except Exception as exc:  # noqa: BLE001 - evaluator defect must be visible, not a product defect
            return CaseVerdict.CASE_EVALUATOR_ERROR, [f"evaluator exception {type(exc).__name__}: {exc}"]
        if not cdef.scored:
            return CaseVerdict.CASE_DIAGNOSTIC, reasons or ["diagnostic case recorded"]
        return (CaseVerdict.CASE_PASS, []) if not reasons else (CaseVerdict.CASE_FAIL, reasons)

    # ---- targets --------------------------------------------------------------------------------
    def targets(self):
        from ..adapters import TargetSpec  # noqa: PLC0415

        specs = [TargetSpec(f"{self.ID}/correct", TargetKind.CONTROLLED_CORRECT, self.TARGET_MODULE, self.CORRECT,
                            description="Controlled synthetic target intended to satisfy the D02 fixture contract.")]
        for f in self.FAULTS:
            specs.append(TargetSpec(f"{self.ID}/fault/{f.name}", TargetKind.CONTROLLED_FAULT, self.TARGET_MODULE, f.cls,
                                    description=f.description, fault=f.name))
        return specs

    def reference_engine_targets(self, config: dict):  # noqa: ARG002
        """Optional published reference engines (read-only, pinned commit)."""
        return []

    def check_reference(self, case: Case, ref: dict, obs: list[dict]) -> tuple[str, list[str]]:  # noqa: ARG002
        return "NOT_APPLICABLE", []


# ---- small helpers used by scenario checkers ---------------------------------------------------
def resp(obs: list[dict], step: int) -> dict:
    o = obs[step]
    return o.get("response") or {}


def req_obs(obs: list[dict]) -> list[dict]:
    return [o for o in obs if o.get("kind") == "request"]


def expect_eq(reasons: list[str], what: str, actual: Any, expected: Any) -> None:
    if actual != expected:
        reasons.append(f"{what}: observed {actual!r}, contract requires {expected!r}")


def expect_in(reasons: list[str], what: str, actual: Any, allowed) -> None:
    if actual not in allowed:
        reasons.append(f"{what}: observed {actual!r}, contract allows {sorted(allowed)!r}")


def package_c_spec(config: dict):
    """Spec for the read-only Package C engines; unavailable (BLOCKED) if the pinned commit is absent."""
    from pathlib import Path  # noqa: PLC0415

    from ..adapters import TargetSpec  # noqa: PLC0415
    from ..qualification import PUBLISHED, extract_package_c  # noqa: PLC0415

    commit = PUBLISHED["Package C"]["commit"]
    scratch = Path(config.get("scratchDir") or Path(__file__).resolve().parents[3] / "runs" / "scratch")
    src = extract_package_c(scratch)
    return TargetSpec("package-c-reference-engines", TargetKind.REFERENCE_ENGINE, "veritrace_d02.targets.pkgc",
                      "PackageCEngines", description="Published Package C reference engines (read-only git archive).",
                      extra_path=str(src) if src else None, commit=commit,
                      unavailable_reason=None if src else "Package C commit not present in local object store")
