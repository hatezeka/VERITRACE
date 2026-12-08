"""F02.01 NLP resource limits (F02_NLP_RESOURCE_BOUNDARY_REQUIREMENT.md R1-R9).

Every value in ``LAB_PROVISIONAL`` is a **laboratory, provisional** setting derived from the F02.01 measurements in
``docs/cloud/package-f/f02/f02.01/F02.01_NLP_RESOURCE_RESULTS.json``. None is an approved production budget:
approval belongs to F04 (limiter design and thresholds) and the developer. The values are configurable; the
``approval`` field travels with every result so that a provisional limit is never mistaken for an approved one.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass

# Explicit refusal reasons (added to the SM-12 FAILED reason set and the frontend banner set).
NLP_INPUT_TOO_LARGE = "NLP_INPUT_TOO_LARGE"                  # R1: admitted bytes, checked before decoding
NLP_DECODED_TEXT_LIMIT = "NLP_DECODED_TEXT_LIMIT"            # decoded characters
NLP_UNBROKEN_TEXT_LIMIT = "NLP_UNBROKEN_TEXT_LIMIT"          # R2 when the policy is REFUSE
NLP_PROCESSING_TIME_LIMIT = "NLP_PROCESSING_TIME_LIMIT"      # R3: wall clock, enforced outside the worker
NLP_MEMORY_LIMIT = "NLP_MEMORY_LIMIT"                        # R4: address-space limit of the worker
NLP_ENTITY_LIMIT = "NLP_ENTITY_LIMIT"                        # R5: mentions, relations or cues per assertion
NLP_OUTPUT_LIMIT = "NLP_OUTPUT_LIMIT"                        # bounded output size
NLP_QUEUE_FULL = "NLP_QUEUE_FULL"                            # R6: bounded queue
NLP_TENANT_QUOTA = "NLP_TENANT_QUOTA"                        # R7 (per-process stand-in; see NLPLimits.limiter_scope)
NLP_WORKER_FAILED = "NLP_WORKER_FAILED"                      # the worker died for another reason
NLP_RESOURCE_ENFORCEMENT_UNAVAILABLE = "NLP_RESOURCE_ENFORCEMENT_UNAVAILABLE"  # fail closed: no OS limits
REFUSAL_REASONS = frozenset({
    NLP_INPUT_TOO_LARGE, NLP_DECODED_TEXT_LIMIT, NLP_UNBROKEN_TEXT_LIMIT, NLP_PROCESSING_TIME_LIMIT, NLP_MEMORY_LIMIT,
    NLP_ENTITY_LIMIT, NLP_OUTPUT_LIMIT, NLP_QUEUE_FULL, NLP_TENANT_QUOTA, NLP_WORKER_FAILED,
    NLP_RESOURCE_ENFORCEMENT_UNAVAILABLE})
# Refusals returned to the caller before a job is admitted (HTTP 429 at the API).
ADMISSION_REASONS = frozenset({NLP_QUEUE_FULL, NLP_TENANT_QUOTA})

UNBROKEN_POLICIES = ("SEGMENT", "REFUSE")


class NLPLimitError(RuntimeError):
    """Raised inside the extraction to abandon a job that crossed a limit; never carries document text."""

    def __init__(self, reason: str, **counts: int):
        super().__init__(reason)
        self.reason, self.counts = reason, counts


@dataclass(frozen=True)
class NLPLimits:
    max_input_bytes: int                # R1
    max_decoded_chars: int
    max_unbroken_run_chars: int         # R2 (segment length or refusal threshold)
    unbroken_policy: str                # R2: SEGMENT (current F02 behaviour) or REFUSE; policy choice, not approved
    max_job_seconds: float              # R3 (wall clock, enforced by the gateway)
    max_worker_bytes: int               # R4 (RLIMIT_AS of the worker)
    max_worker_cpu_seconds: int         # R3 backstop (RLIMIT_CPU)
    max_mentions: int                   # R5
    max_relations: int                  # R5
    max_cues_per_assertion: int         # R5
    max_output_bytes: int               # result file bound (RLIMIT_FSIZE of the worker)
    max_concurrent_workers: int         # R6
    max_queue_depth: int                # R6 (waiting jobs beyond the running ones)
    max_queue_wait_seconds: float       # R6
    max_tenant_concurrent_jobs: int     # R7 (in-process stand-in)
    limiter_scope: str = "PER_PROCESS"  # R7/RL-08: a shared limiter is required before more than one API process
    approval: str = "LABORATORY_PROVISIONAL_NOT_APPROVED"

    def __post_init__(self) -> None:
        if self.unbroken_policy not in UNBROKEN_POLICIES:
            raise ValueError("unbroken_policy must be SEGMENT or REFUSE")
        for f in dataclasses.fields(self):
            v = getattr(self, f.name)
            if isinstance(v, (int, float)) and not isinstance(v, bool) and v <= 0:
                raise ValueError(f"{f.name} must be positive")
        if self.max_decoded_chars > self.max_input_bytes:
            # Every UTF-8 character takes at least one byte, so a larger character bound would be unreachable.
            raise ValueError("max_decoded_chars cannot exceed max_input_bytes")

    def as_dict(self) -> dict:
        return dataclasses.asdict(self)

    def replace(self, **kw) -> "NLPLimits":
        return dataclasses.replace(self, **kw)


# Laboratory provisional values (see the module docstring). Derivation, from the F02.01 measurements:
#  * 256 KiB input: the published F02 requirement's suggested order; the bounded worker processes the worst
#    measured shape (unbroken text) at this size well within the time and memory limits below.
#  * 768 MiB address space and 60 s wall clock: above the measured worst admitted case with margin, and far below
#    the 3.9 GB / 126 s observed for 1.9 MB of unbroken text.
#  * 20,000 mentions / 20,000 relations: above every measured admitted case; a document beyond them is refused,
#    never silently truncated (R5 default).
#  * 256 cues per assertion: B02 attaches every cue in a clause to every mention, about 2.1 cues per 100 unbroken
#    characters (measured 43 at the 2,000-character segment length, 106 for the published 5,000-character
#    unsegmented test case, 425 at 20,000). 256 keeps the published behaviour and refuses longer unsegmented clauses.
#  * 32 MiB output: measured output is about 78 bytes per input byte for prose and about 540 for unbroken text, so
#    256 KiB of prose fits and dense unbroken text above roughly 60 KB is refused with NLP_OUTPUT_LIMIT before its
#    intermediate results accumulate.
LAB_PROVISIONAL = NLPLimits(
    max_input_bytes=256 * 1024,
    max_decoded_chars=256 * 1024,
    max_unbroken_run_chars=2_000,
    unbroken_policy="SEGMENT",
    max_job_seconds=60.0,
    max_worker_bytes=768 * 1024 * 1024,
    max_worker_cpu_seconds=90,
    max_mentions=20_000,
    max_relations=20_000,
    max_cues_per_assertion=256,
    max_output_bytes=32 * 1024 * 1024,
    max_concurrent_workers=2,
    max_queue_depth=4,
    max_queue_wait_seconds=30.0,
    max_tenant_concurrent_jobs=1,
)
