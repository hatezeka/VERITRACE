"""Engine J preparation for adaptive batching WITHOUT enabling any additional genuine write (F01).

`DryRunBatcher` wraps `veritrace_c03.batching.BatchScheduler` and enforces, by construction:

  * `simulated=True` always. Constructing it with a genuine mode raises `GenuineWriteForbidden`.
  * There is no dispatch transport. `write_plan()` returns labelled DRY_RUN intents that name the batch
    root and size; nothing in this module can submit them.
  * A MATCHED anchor observation is refused (Engine J already refuses it for simulated batches; this
    wrapper refuses before the engine is reached, so the refusal does not depend on the engine).
  * Every sealed batch is checked against the deadline bound t_B + s_B - a_i <= D_i (for members not
    flagged infeasible at admission) and against Engine E: every member proof verifies under the root.

Genuine anchoring stays gated by the existing product rule VERITRACE_BATCH_ANCHORING=false for genuine
runs (MEC04.02) and by PD-08 (policy and parameter selection). This module selects no policy.
"""

from __future__ import annotations

from dataclasses import dataclass

from veritrace_c03 import batching as bt
from veritrace_math import merkle

ADAPTER_VERSION = "veritrace-f01-j-dryrun/1"


class GenuineWriteForbidden(RuntimeError):
    pass


@dataclass(frozen=True)
class WriteIntent:
    label: str
    batch_id: str
    tenant: str
    tree_size: int
    root_hex: str
    planned_dispatch: int


class DryRunBatcher:
    def __init__(self, *, policy: bt.Policy, limits: bt.Limits, service_bound: int, simulated: bool = True,
                 writer_estimate=None) -> None:
        if simulated is not True:
            raise GenuineWriteForbidden("F01 Engine J preparation is dry-run only; genuine anchoring is not enabled")
        self.scheduler = bt.BatchScheduler(policy=policy, limits=limits, service_bound=service_bound,
                                           writer_estimate=writer_estimate, simulated=True)

    def admit(self, item: bt.BatchItem, now: int) -> bt.AdmissionResult:
        return self.scheduler.admit(item, now)

    def step(self, now: int) -> list[bt.SealedBatch]:
        return self.scheduler.step(now)

    def close(self, now: int, *, final: str) -> list[bt.SealedBatch]:
        return self.scheduler.close(now, final=final)

    def record_anchor_observation(self, obs: bt.AnchorObservation) -> bt.BatchState:
        if obs.kind == "MATCHED":
            raise GenuineWriteForbidden("dry-run batches can never be reported as anchored")
        return self.scheduler.record_anchor_observation(obs)

    def write_plan(self) -> list[WriteIntent]:
        return [WriteIntent("DRY_RUN_NOT_SUBMITTED", b.batch_id, b.tenant, b.tree_size, b.root.hex(),
                            b.planned_dispatch) for b in sorted(self.scheduler.batches.values(),
                                                                key=lambda b: (b.sealed_at, b.batch_id))]

    def invariant_violations(self) -> list[str]:
        out: list[str] = []
        for b in self.scheduler.batches.values():
            if not b.simulated:
                out.append(f"{b.batch_id}: not simulated")
            if b.state is bt.BatchState.ANCHORED:
                out.append(f"{b.batch_id}: anchored in dry run")
            for i, m in enumerate(b.members):
                lh = merkle.veritrace_leaf_hash(m.manifest_digest)
                r = merkle.verify_inclusion(leaf_hash_value=lh, leaf_index=i, tree_size=b.tree_size,
                                            proof=list(b.proofs[i]), root=b.root)
                if not r.is_valid:
                    out.append(f"{b.batch_id}: member {i} proof does not verify")
            for m in b.members:
                if m.evidence_ref in b.infeasible_members or m.absolute_deadline == float("inf"):
                    continue
                # t_B + s_B - a_i <= D_i  <=>  t_B + s_B <= a_i + D_i (absolute deadline)
                if b.planned_dispatch + b.service_bound > m.absolute_deadline:
                    out.append(f"{b.batch_id}: deadline bound violated for {m.evidence_ref}")
        return out
