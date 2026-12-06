# VERITRACE D02 black-box harness run report

Generated from actual harness execution. **Harness PASS is not a formal scenario PASS.** Every formal BB scenario remains BLOCKED (P38 prerequisites absent; product, Registry and BCBCTI targets unavailable).

- Evaluator: veritrace-d02 0.1.0 (generator d02-gen-1), Python 3.13.18 (cpython)
- Git HEAD: `28968c9e35f5a7b7231825e94e3bf8bea0950558`; baseline `28968c9e35f5a7b7231825e94e3bf8bea0950558`; framework working tree uncommitted: True
- Source tree SHA-256: `ee70a6fde8a02ca7be13c918d31903e6e8ded3d624702ef4d0bb7a306de23c82`
- Run arguments: `{"scenarios": ["BB-01", "BB-02", "BB-03", "BB-04", "BB-05", "BB-06", "BB-07", "BB-08", "BB-09", "BB-10", "BB-11", "BB-12", "BB-13", "BB-14", "BB-15", "BB-16", "BB-17", "BB-18"], "seed": "d02-public-development-seed-1", "variants": 2}`

| Scenario | Harness | Formal | Cases (scored/diag) | Correct target | Faults detected | Reference engine | Metamorphic | Product targets |
|---|---|---|---|---|---|---|---|---|
| BB-01 | PASS | BLOCKED | 23/0 | PASS | 4/4 | n/a | ok (25) | 4× TARGET_UNAVAILABLE |
| BB-02 | PASS | BLOCKED | 37/0 | PASS | 4/4 | 36/36 agree | ok (36) | 4× TARGET_UNAVAILABLE |
| BB-03 | PASS | BLOCKED | 42/1 | PASS | 5/5 | 42/42 agree, 1 n/c | ok (10), ok (16) | 4× TARGET_UNAVAILABLE |
| BB-04 | PASS | BLOCKED | 30/1 | PASS | 5/5 | 4/4 agree, 1 n/c | ok (4) | 4× TARGET_UNAVAILABLE |
| BB-05 | PASS | BLOCKED | 72/0 | PASS | 6/6 | n/a | ok (48) | 4× TARGET_UNAVAILABLE |
| BB-06 | PASS | BLOCKED | 20/0 | PASS | 5/5 | n/a | ok (2) | 4× TARGET_UNAVAILABLE |
| BB-07 | PASS | BLOCKED | 10/0 | PASS | 3/3 | n/a | ok (8) | 4× TARGET_UNAVAILABLE |
| BB-08 | PASS | BLOCKED | 10/0 | PASS | 4/4 | n/a | ok (4) | 4× TARGET_UNAVAILABLE |
| BB-09 | PASS | BLOCKED | 10/0 | PASS | 6/6 | n/a | ok (2) | 4× TARGET_UNAVAILABLE |
| BB-10 | PASS | BLOCKED | 12/0 | PASS | 4/4 | n/a | ok (22) | 4× TARGET_UNAVAILABLE |
| BB-11 | PASS | BLOCKED | 8/0 | PASS | 3/3 | n/a | ok (12) | 4× TARGET_UNAVAILABLE |
| BB-12 | PASS | BLOCKED | 6/0 | PASS | 5/5 | n/a | ok (22) | 4× TARGET_UNAVAILABLE |
| BB-13 | PASS | BLOCKED | 28/0 | PASS | 8/8 | n/a | ok (18) | 4× TARGET_UNAVAILABLE |
| BB-14 | PASS | BLOCKED | 42/0 | PASS | 9/9 | n/a | ok (2) | 4× TARGET_UNAVAILABLE |
| BB-15 | PASS | BLOCKED | 24/0 | PASS | 13/13 | n/a | ok (4) | 4× TARGET_UNAVAILABLE |
| BB-16 | PASS | BLOCKED | 12/0 | PASS | 6/6 | n/a | ok (3), ok (2) | 4× TARGET_UNAVAILABLE |
| BB-17 | PASS | BLOCKED | 29/2 | PASS | 9/9 | 23/23 agree, 1 n/c | ok (4) | 4× TARGET_UNAVAILABLE |
| BB-18 | PASS | BLOCKED | 10/0 | PASS | 7/7 | n/a | ok (2) | 4× TARGET_UNAVAILABLE |

## Harness problems

- none

## Diagnostics (unscored, unresolved contracts)

- BB-03 `diagnostic-od-jcs-1`: diagnostic: target result 'INVALID_INPUT' recorded; contract unresolved (OD-JCS-1)
- BB-03 reference engine `diagnostic-od-jcs-1`: engine B result=INVALID_INPUT (UnsupportedValue); OD-JCS-1 unresolved
- BB-04 `diagnostic-od-ed-1-small-order-key`: diagnostic: target signature=VALID trust=UNTRUSTED; OpenSSL oracle signature=VALID; OD-ED-1 unresolved
- BB-04 reference engine `diagnostic-od-ed-1-small-order-key`: engine F signature=VALID; OD-ED-1 unresolved
- BB-17 `diagnostic-PKG-0016-65-node-proof-size-8`: target checks.merkle_inclusion=INDETERMINATE disposition=UNRESOLVED; evaluator oracle merkle_inclusion=INDETERMINATE (bound 64); RFC 9162 path length for size 8 is 3; bound-vs-invalid policy unresolved
- BB-17 `diagnostic-PKG-0013-different-trusted-references`: trust input A -> VERIFIED, trust input B -> FAILED_INVALID; outcomes depend on trusted-reference input; cross-tool comparisons require equivalent trusted inputs
- BB-17 reference engine `diagnostic-PKG-0016-65-node-proof-size-8`: Package C engine E merkle_inclusion=INVALID for a 65-node proof (D02 fixture bound -> INDETERMINATE); preserved disagreement class of PKG-0016

## Formal prerequisites (blocking)

- **BB-01**: Integrated authorized collector API (M06/M07) with approved request schema (P15, P22); Genuine Compellio Registry registration and independent Registry verification (M12, P22); Evaluator-generated evidence and nonce created after candidate freeze; Scoped test credentials for an independent evaluator (SC-09, SC-12)
- **BB-02**: Independent verifier build (M22, P24) with approved package format and exit codes; Previously unseen evaluator evidence registered through the integrated product (P16); Recorded digest obtained independently of the system under test
- **BB-03**: Approved manifest schema and I-JSON number admission (OD-JCS-1 decision); Independent verifier (M22, P24) and genuine Registry representation decision (P22, Registry RFC 8785 discrepancy); Evaluator-generated manifests after candidate freeze
- **BB-04**: Approved signature envelope, key distribution, rotation and revocation (PD-04, SC-07, SC-17); Ed25519 key admission policy decision (OD-ED-1); Independent verifier (M22, P24) with evaluator-supplied trust configuration
- **BB-05**: Integrated evidence ingestion API (M06/M07/M08, P15) with approved schema, limits and error classes; Observable store/anchor state for mutation checks (genuine database and Registry)
- **BB-06**: Integrated ingestion and gap-status interface (M05/M06/M14, P26) with approved grace policy (PD-08); Authenticated source stream and checkpoints under evaluator control
- **BB-07**: Integrated ingestion and gap-status interface (M05/M06/M14, P26) with approved grace policy (PD-08); Evaluator-controlled delayed delivery inside the configured grace period
- **BB-08**: Integrated ingestion/registration status (M05/M06/M12/M14/M24) with approved idempotency contract (SC-12); Genuine persistence and genuine Registry commitment observation (P22); test double is not evidence
- **BB-09**: Integrated custody and provenance view (M01/M06/M10/M11/M22, P20) with persistence and tenant-scoped storage; Approved graph endpoint types and support precedence (OD-G-1, OD-G-6) and custody attestation scheme (SC-11, SC-19)
- **BB-10**: Authorized isolated GENUINE Compellio Registry outage (P22/P23); the test double is not Registry behaviour; Integrated Registry gateway status interface (M12/M24) with durable outbox (SM-14)
- **BB-11**: Integrated recovery interface (M24/M11/M12/M07, IF-32) with genuine persistence and approved restart contract; Isolated restore using a novel evaluator checkpoint (SC-16); production durability is not shown by this fixture
- **BB-12**: Genuine backend with production RBAC, PostgreSQL RLS and tenant isolation (SC-03, SC-04, SC-05; M02/M03); Two evaluator-provisioned test tenants with independent canary objects and scoped credentials; Integrated grounded search and reporting (M20/M23)
- **BB-13**: Integrated model evaluation interface (M18/M19/M21) with an approved model (PD-06); Sealed independent dataset unknown at development time, created by the evaluator (EXP-10); Approved calibration reference before any probability claim
- **BB-14**: Integrated CTI module (M14/M15) and private-intelligence boundary (SC-17) approved; Genuine BCBCTI integration contract (IF-31 wire schema unapproved) and evaluator-held unknown CTI feed
- **BB-15**: Integrated grounded-AI service (M20/M21) with an approved model and output schema (PD-06); Evaluator-created sealed question set unknown to developers (EXP-11/12); Human review workflow operational (SC-19)
- **BB-16**: Approved isolated deployment interface and container/runtime artifacts (P10, P34; M24); Genuine Registry and BCBCTI services or approved sandboxes for health of external dependencies; Independent evaluator with scoped credentials distinct from the implementation owner
- **BB-17**: Independent verifier build (M22, P24) with approved package format, report format and exit codes; Approved resource-bound policy (PKG-0016 BOUND_EXCEEDED vs INVALID unresolved); Packages exported by the integrated product and trusted references obtained independently
- **BB-18**: Preregistered latency and recovery envelope approved before execution (EXP-12); Integrated product deployment with scoped load interface (P34, P37) in an authorized isolated environment; Independent trace within the authorized bounded load envelope
