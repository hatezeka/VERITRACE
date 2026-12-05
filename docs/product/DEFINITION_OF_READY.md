# Definition of Ready

Use this checklist before implementing a story. P08 specifies the stories and preliminary scenarios. The formal P09 phase remains gated by P04 and needs explicit authorization and dependency review.

## Story specification

- Stable story, epic, P07 capability and existing requirement IDs resolve to the approved owner. The story describes one coherent observable outcome and explains why splitting or combining operations is appropriate.
- Name the primary human actor or service identity and operation, supporting actors/functions, purpose, tenant or named-recipient scope, grant and current separation rules. Applicable unauthorized and cross-scope paths are explicit.
- Define exact input and output scope, version and retention assumptions, applicable state-machine transitions and interface boundaries, alternate behavior, failure, audit and retry. Identify the logical commit point and permissible reconciliation when the operation can fail partway.
- Give separately testable success and applicable adverse fixtures, expected disposition and observable data/audit effects, trace to requirements and specify future evidence. Keep fixture intent, expected behavior, observed result and evaluation outcome distinct.
- Check that the canonical phase/version, upstream prerequisites, security controls and scientific or independent evaluation obligations are identified. Story and phase prerequisites must form an acyclic blocking graph. Behavioral iterations and follow-up validation are tracked separately.

## Eligibility for implementation

1. Identify current owning-phase authorization and confirm all canonical phase-entry requirements, including applicable P04 and P09 prerequisites. Check *direct and inherited* story prerequisites, authorized environment and access scope. Framework and design choices remain within original P07 decision IDs. A design prerequisite includes just the closure evidence relevant to this story.
2. Where the effect requires genuine Registry, BCBCTI, chain or Asset Explorer evidence, confirm exact authorized runtime, source/build, applicable wire/bytes/profile, version and fault boundary with evidence under the unchanged upstream contract. Resolve shared signer/instance admission and ambiguous outcome handling. Test doubles support local development in an authorized phase and cannot close genuine integration requirements.
3. Confirm that open security, privacy, maintenance and backup conditions are addressed in the applicable environment. Keep approval scope exact. A blocked current shared-host operation can be specified independently without assuming a maintenance window or backup readiness.
4. Record owner, reviewer, required evidence, eligibility date and status with a verified reference to each applicable gate closure. A ready story is eligible only in its approved phase.

| Status | Interpretation |
| --- | --- |
| SPECIFIED | Functional and preliminary behavioral scope is documented, independent of implementation readiness. |
| READY_FOR_IMPLEMENTATION | The story and applicable phase, security, design, runtime and evidence prerequisites are satisfied and work is authorized. |
| PENDING_PREREQUISITE | A canonical phase, supporting story or other prerequisite is currently unresolved. |
| PENDING_DESIGN_DECISION | One or more applicable P07 design decisions still require scoped resolution. |
| PENDING_EXTERNAL_CONTRACT | Genuine upstream contract, artifact or runtime evidence is still missing for the required effect. |
| BLOCKED | A specific additional blocker prevents the current operation, such as deferred shared-host maintenance. |

Readiness is the most specific active dependency in the order BLOCKED, PENDING_EXTERNAL_CONTRACT, PENDING_DESIGN_DECISION and PENDING_PREREQUISITE. Keep all other applicable dependencies in the same record. Inherited dependencies remain visible even when the leading status indicates another unresolved condition. Readiness classification does not promote a canonical phase. [Blocked inventory](BLOCKED_STORIES_REGISTER.json) · [Graph](STORY_DEPENDENCY_GRAPH.json) · [Phase allocation](STORY_PHASE_ALLOCATION.csv)
