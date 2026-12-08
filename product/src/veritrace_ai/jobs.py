"""SM-12 ML, NLP or LLM analysis job (docs/product/STATE_MACHINE_SPECIFICATION.md, SM-12).

In-memory reference of the canonical transition table. Persistence (ENT-AN_JOB) and the leased worker
belong to Master Engineering/M24; the guard semantics here are what that persistence must enforce.
Invalid transitions raise ``InvalidTransition``; history is append-only.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field

from .contracts import JOB_STATES, SM12_TRANSITIONS, TERMINAL_STATES


class InvalidTransition(RuntimeError):
    pass


def new_job_id(discipline: str) -> str:
    return f"ajob-{discipline.lower()}-{secrets.token_hex(8)}"


@dataclass
class AnalysisJob:
    tenant_id: str
    discipline: str
    operation: str
    requested_by: str
    input_digest: str
    policy_version: str
    job_id: str = ""
    history: list[str] = field(default_factory=lambda: ["REQUESTED"])
    reasons: list[tuple[str, str]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.job_id:
            self.job_id = new_job_id(self.discipline)

    @property
    def state(self) -> str:
        return self.history[-1]

    def to(self, new_state: str, reason: str = "") -> "AnalysisJob":
        if new_state not in JOB_STATES:
            raise InvalidTransition(f"unknown state {new_state}")
        if self.state in TERMINAL_STATES:
            raise InvalidTransition(f"{self.state} is terminal")
        if new_state not in SM12_TRANSITIONS.get(self.state, frozenset()):
            raise InvalidTransition(f"{self.state} -> {new_state} is not an SM-12 transition")
        self.history.append(new_state)
        if reason:
            self.reasons.append((new_state, reason))
        return self

    def start(self) -> "AnalysisJob":
        return self.to("QUEUED").to("RUNNING")
