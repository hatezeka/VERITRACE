"""Experiment definition interface shared by EXP-01..EXP-12."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from ..adapters import CaseResult, TargetAdapter


@dataclass
class Case:
    case_id: str
    input: Any
    expected: Any
    stratum: str
    meta: dict = field(default_factory=dict)

    def public(self) -> dict:
        return {"caseId": self.case_id, "input": self.input}


@dataclass
class Score:
    metrics: dict
    mismatches: list[dict]
    per_stratum: dict = field(default_factory=dict)

    @property
    def mismatch_count(self) -> int:
        return len(self.mismatches)


@dataclass(frozen=True)
class ParamSpec:
    type: type
    default: Any
    minimum: Any = None
    maximum: Any = None
    doc: str = ""


@dataclass
class EngineCheck:
    """A targeted check against a published reference engine on a subset of cases."""

    adapter: TargetAdapter
    case_filter: Callable[[Case], bool]
    note: str
    compare: Callable[[Case, Any], tuple[bool, str]] | None = None


class Experiment:
    id: str = ""
    harness_scope: str = ""
    params: dict[str, ParamSpec] = {}
    reference_sut: str = ""          # "module:function" for the harness reference implementation
    faults: dict[str, str] = {}      # name -> "module:function" deliberately incorrect implementations
    datasets: tuple[str, ...] = ("DS09",)

    # ------------------------------------------------------------------ definition
    def definition(self) -> dict:
        """Experiment-specific additions to the canonical record (variables, metrics, prerequisites)."""
        raise NotImplementedError

    # ------------------------------------------------------------------ oracle and fixtures
    def oracle_self_check(self) -> list[dict]:
        """Known-answer checks of the oracle itself. Each record has a boolean ``pass``."""
        raise NotImplementedError

    def generate(self, seed: int, params: dict) -> list[Case]:
        raise NotImplementedError

    def compare(self, case: Case, output: Any) -> tuple[bool, str]:
        return (output == case.expected, "exact")

    def score(self, cases: list[Case], results: dict[str, CaseResult], compare=None) -> Score:
        compare = compare or self.compare
        mismatches = []
        for c in cases:
            r = results.get(c.case_id)
            if r is None or not r.ok:
                mismatches.append({"caseId": c.case_id, "stratum": c.stratum,
                                   "problem": "timeout" if r and r.timed_out else "error",
                                   "detail": (r.error or {}).get("type") if r else "missing result"})
                continue
            ok, how = compare(c, r.output)
            if not ok:
                mismatches.append({"caseId": c.case_id, "stratum": c.stratum, "problem": "wrong result",
                                   "detail": how})
        return Score(metrics=self.metrics(cases, results), mismatches=mismatches)

    def metrics(self, cases: list[Case], results: dict[str, CaseResult]) -> dict:
        return {}

    # ------------------------------------------------------------------ optional parts
    def engine_checks(self, cases: list[Case]) -> list[EngineCheck]:
        return []

    def extra_checks(self) -> list[dict]:
        """Additional newly executed checks (diagnostics, historical re-derivations)."""
        return []

    def historical(self) -> list[dict]:
        return []
