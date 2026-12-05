# Definition of Done

Implementation completion is an evidence decision under the approved owning phase. P08 artifacts record preliminary stories and scenarios, with execution status PLANNED_NOT_EXECUTED.

| Check | Required future evidence |
| --- | --- |
| Functional conformance | Implement the approved story scope through its normal entry point; preserve compatible historic data and callers. Review observed behavior against exact requirement, capability, scenario and corresponding P09 contracts. |
| Unit and integration behavior | Pass relevant unit and integration tests for normal and adverse paths, state transitions, previous supported versions and accurate outcomes. Preserve test version, input fixture, expected/observed output, runtime identity and result. |
| Authorization, isolation and security | Exercise scope and distinct approval, same-scope success and applicable unauthorized and cross-tenant negatives. Verify applicable SC controls, access boundaries, storage, encryption/secret handling, audit, fail-closed behavior and absence of protected field disclosure. |
| Failure and recovery | Test evidence preservation, replay and conflicts, authority on retry, transactional outbox, fenced work and safe handling of partial external effects. Maintain explicit pending, unavailable, invalid, missing and indeterminate states as applicable, and demonstrate recovery ownership. |
| Genuine external effect | Observe required approved Registry, BCBCTI, independent chain/version and authorized genuine Asset Explorer outcomes under actual runtime and known contract with protected observations. Note safe test-double use and preserve separate legitimate evidence for every genuine requirement. |
| Scientific, performance and independent evidence | Where the story has scientific or performance criteria, record protocol, workload, comparator, observed measures and uncertainty under P36/P37. When an independent black-box test applies, retain a separately witnessed P38 result with exact fixture, test scope and build. |
| Trace and documentation | Update story, requirements and relevant phase state and documentation. Link observable evidence and outstanding limitations by stable IDs and protect sensitive logs, evidence and keys. Independent reviewer confirms required acceptance obligations and absence of unresolved mandatory failures for the claimed scope. |

## Levels of completion

- **Story completion** applies to its own exact documented behavior, data scopes, observable outcomes and applicable acceptance obligations. A code change, successful mock or an unexecuted test contract cannot establish behavioral acceptance.
- **Module completion** requires all owned mandatory story effects and interactions to be accepted. Validate their boundaries with the owner, security reviewer and dependent modules.
- **Phase completion** requires the canonical phase's acceptance evidence and closure of scoped prerequisites. A later phase may own essential final scientific, recovery or independent evidence, and any outstanding required evidence remains visible under the correct gate.
- **Release readiness** requires the canonical seven release gate dispositions and real Registry, BCBCTI and Asset Explorer evidence where specified, with P36 scientific, P37 operational, P38 independent and P39/P40 commercial and official artifact evidence. Approvable product-scope and competition claims reflect what was observed and reviewed. [State and interface contracts](STATE_MACHINE_SPECIFICATION.md) · [Scenarios](STORY_BEHAVIORAL_SCENARIOS.json) · [Canonical gates](../architecture/MASTER_ARCHITECTURE_V3.0.md)
