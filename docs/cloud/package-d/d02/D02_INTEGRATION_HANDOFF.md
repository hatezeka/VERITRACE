# D02 Integration Handoff

**Status:** handoff of a *prototype* harness. Nothing in this document approves a shared production interface.

- **Package A integration requirements IR-01…IR-52** (A01: IR-01..12, A02: IR-13..24, A03: IR-25..37, A04: IR-38..52) are **proposed, pending Codex review**. D02 preserves them as proposed and approves none. The per-scenario IR and IF columns below are a **D02 inference** from the DASH-to-module table in `PACKAGE_A_CUMULATIVE_HANDOFF.md` (@ 25e2f4c) and the canonical module lists. They are not authoritative and only show which future product surfaces each scenario would exercise.
- **IF-28, IF-29, IF-30, IF-31 and IF-32** remain **logical contracts** (`docs/product/INTERNAL_INTERFACE_SPECIFICATION.md`). Their wire schemas are **unapproved**. IF-31 (dashboard authorized projection) in particular has no approved wire format. The D02 fixture contracts (`CONTRACT` in each `scenarios/bbNN.py`) are harness-only stand-ins.
- Every formal scenario status is **BLOCKED**. P38 depends on P35, P36 and P37, which are PLANNED.

## Per-scenario handoff

### BB-01 — Previously Unknown Evidence Registration

- **Canonical:** modules M07, M08, M22, M12, M24; controls SC-09, SC-12; requirements CMP-05, CMP-07, CMP-08; experiments EXP-01, EXP-06; implementation phases P15, P22, P34; final independent phase P38.
- **D02 harness:** `scenarios/bb01.py`. Fixture operations: register, lookup, list_registrations. 4 negative controls.
- **Logical interfaces (wire schema unapproved):** IF-08/09. **Proposed Package A requirements (not approved):** IR-13..15, IR-22..24 (DASH-02 Evidence Vault).
- **Product adapter needed:** map the fixture operations onto the approved interface, route external dependencies through evaluator-controlled genuine or sandbox services, and return only observable outputs.
- **Blocking prerequisites:** Integrated authorized collector API (M06/M07) with approved request schema (P15, P22); Genuine Compellio Registry registration and independent Registry verification (M12, P22); Evaluator-generated evidence and nonce created after candidate freeze; Scoped test credentials for an independent evaluator (SC-09, SC-12).
- **Scope limits:** Registry verification is BLOCKED; the fixture verifies only the byte commitment and registration count.

### BB-02 — Original Evidence Content Tampering

- **Canonical:** modules M07, M22, M08; controls SC-09, SC-20; requirements CMP-05; experiments EXP-01; implementation phases P16, P24; final independent phase P38.
- **D02 harness:** `scenarios/bb02.py`. Fixture operations: verify_content. 4 negative controls.
- **Logical interfaces (wire schema unapproved):** IF-28. **Proposed Package A requirements (not approved):** IR-13..15, IR-38..43 (DASH-02/DASH-10).
- **Product adapter needed:** map the fixture operations onto the approved interface, route external dependencies through evaluator-controlled genuine or sandbox services, and return only observable outputs.
- **Blocking prerequisites:** Independent verifier build (M22, P24) with approved package format and exit codes; Previously unseen evaluator evidence registered through the integrated product (P16); Recorded digest obtained independently of the system under test.

### BB-03 — Evidence Metadata Tampering

- **Canonical:** modules M07, M22, M12; controls SC-09, SC-20; requirements CMP-05; experiments EXP-02; implementation phases P16, P19, P24; final independent phase P38.
- **D02 harness:** `scenarios/bb03.py`. Fixture operations: verify_manifest. 5 negative controls.
- **Logical interfaces (wire schema unapproved):** IF-28. **Proposed Package A requirements (not approved):** IR-13..15, IR-38..43.
- **Product adapter needed:** map the fixture operations onto the approved interface, route external dependencies through evaluator-controlled genuine or sandbox services, and return only observable outputs.
- **Blocking prerequisites:** Approved manifest schema and I-JSON number admission (OD-JCS-1 decision); Independent verifier (M22, P24) and genuine Registry representation decision (P22, Registry RFC 8785 discrepancy); Evaluator-generated manifests after candidate freeze.
- **Scope limits:** OD-JCS-1 integers outside +/-2^53 are diagnostic only; neither admission behaviour is adopted.

### BB-04 — Invalid Signature and Untrusted Signing Key

- **Canonical:** modules M07, M22, M01; controls SC-07, SC-17; requirements INN-04; experiments EXP-03; implementation phases P12, P16, P24; final independent phase P38.
- **D02 harness:** `scenarios/bb04.py`. Fixture operations: verify_signature. 5 negative controls.
- **Logical interfaces (wire schema unapproved):** IF-28. **Proposed Package A requirements (not approved):** IR-38..43, IR-52 (DASH-10).
- **Product adapter needed:** map the fixture operations onto the approved interface, route external dependencies through evaluator-controlled genuine or sandbox services, and return only observable outputs.
- **Blocking prerequisites:** Approved signature envelope, key distribution, rotation and revocation (PD-04, SC-07, SC-17); Ed25519 key admission policy decision (OD-ED-1); Independent verifier (M22, P24) with evaluator-supplied trust configuration.
- **Scope limits:** Synthetic laboratory keys only; no production credentials or private keys.

### BB-05 — Invalid Input and Unexpected Formats

- **Canonical:** modules M07, M08, M22, M12; controls SC-09, SC-10; requirements CMP-05; experiments EXP-01, EXP-02; implementation phases P15, P16; final independent phase P38.
- **D02 harness:** `scenarios/bb05.py`. Fixture operations: ingest, count_records, verify_inclusion. 6 negative controls.
- **Logical interfaces (wire schema unapproved):** IF-08. **Proposed Package A requirements (not approved):** IR-13..15, IR-22..24.
- **Product adapter needed:** map the fixture operations onto the approved interface, route external dependencies through evaluator-controlled genuine or sandbox services, and return only observable outputs.
- **Blocking prerequisites:** Integrated evidence ingestion API (M06/M07/M08, P15) with approved schema, limits and error classes; Observable store/anchor state for mutation checks (genuine database and Registry).

### BB-06 — Missing Evidence and Sequence Gaps

- **Canonical:** modules M06, M14, M05; controls SC-11, SC-12; requirements INN-03; experiments EXP-05; implementation phases P15, P26; final independent phase P38.
- **D02 harness:** `scenarios/bb06.py`. Fixture operations: register_stream, observe, checkpoint, health, close_scope, evaluate, get_event. 5 negative controls.
- **Logical interfaces (wire schema unapproved):** IF-18/19. **Proposed Package A requirements (not approved):** IR-25..28 (DASH-06 SOC).
- **Product adapter needed:** map the fixture operations onto the approved interface, route external dependencies through evaluator-controlled genuine or sandbox services, and return only observable outputs.
- **Blocking prerequisites:** Integrated ingestion and gap-status interface (M05/M06/M14, P26) with approved grace policy (PD-08); Authenticated source stream and checkpoints under evaluator control.

### BB-07 — Out-of-Order Events

- **Canonical:** modules M06, M14, M05; controls SC-12; requirements INN-03; experiments EXP-05; implementation phases P15, P26; final independent phase P38.
- **D02 harness:** `scenarios/bb07.py`. Fixture operations: register_stream, observe, checkpoint, health, close_scope, evaluate, get_event. 3 negative controls.
- **Logical interfaces (wire schema unapproved):** IF-18/19. **Proposed Package A requirements (not approved):** IR-25..28.
- **Product adapter needed:** map the fixture operations onto the approved interface, route external dependencies through evaluator-controlled genuine or sandbox services, and return only observable outputs.
- **Blocking prerequisites:** Integrated ingestion and gap-status interface (M05/M06/M14, P26) with approved grace policy (PD-08); Evaluator-controlled delayed delivery inside the configured grace period.

### BB-08 — Duplicate Evidence and Replay

- **Canonical:** modules M06, M05, M14, M12, M24; controls SC-12; requirements INN-03, CMP-07, CMP-08; experiments EXP-05, EXP-06; implementation phases P15, P23; final independent phase P38.
- **D02 harness:** `scenarios/bb08.py`. Fixture operations: submit, get, stats. 4 negative controls.
- **Logical interfaces (wire schema unapproved):** IF-08, IF-14..16. **Proposed Package A requirements (not approved):** IR-13..15, IR-35..37 (DASH-09 Registry).
- **Product adapter needed:** map the fixture operations onto the approved interface, route external dependencies through evaluator-controlled genuine or sandbox services, and return only observable outputs.
- **Blocking prerequisites:** Integrated ingestion/registration status (M05/M06/M12/M14/M24) with approved idempotency contract (SC-12); Genuine persistence and genuine Registry commitment observation (P22); test double is not evidence.
- **Test doubles used (not genuine):** MOCK_TEST_DOUBLE_HARNESS_ONLY_NOT_GENUINE_SERVICE_BEHAVIOUR: RegistryDouble records submissions to observe commitment side effects.

### BB-09 — Identity, Provenance and Custody Conflicts

- **Canonical:** modules M01, M06, M10, M11, M22; controls SC-11, SC-19; requirements INN-02; experiments EXP-07; implementation phases P20, P21; final independent phase P38.
- **D02 harness:** `scenarios/bb09.py`. Fixture operations: add_node, add_edge, custody_event, view. 6 negative controls.
- **Logical interfaces (wire schema unapproved):** IF-12/13. **Proposed Package A requirements (not approved):** IR-16, IR-17 (DASH-03), IR-18, IR-20 (DASH-04).
- **Product adapter needed:** map the fixture operations onto the approved interface, route external dependencies through evaluator-controlled genuine or sandbox services, and return only observable outputs.
- **Blocking prerequisites:** Integrated custody and provenance view (M01/M06/M10/M11/M22, P20) with persistence and tenant-scoped storage; Approved graph endpoint types and support precedence (OD-G-1, OD-G-6) and custody attestation scheme (SC-11, SC-19).

### BB-10 — Compellio Registry Outage

- **Canonical:** modules M12, M24; controls SC-12, SC-16; requirements CMP-08, CMP-07; experiments EXP-06; implementation phases P22, P23; final independent phase P38.
- **D02 harness:** `scenarios/bb10.py`. Fixture operations: enqueue, dispatch, reconcile, status. 4 negative controls.
- **Logical interfaces (wire schema unapproved):** IF-14..16, IF-32. **Proposed Package A requirements (not approved):** IR-35..37 (DASH-09), IR-49..51 (DASH-16).
- **Product adapter needed:** map the fixture operations onto the approved interface, route external dependencies through evaluator-controlled genuine or sandbox services, and return only observable outputs.
- **Blocking prerequisites:** Authorized isolated GENUINE Compellio Registry outage (P22/P23); the test double is not Registry behaviour; Integrated Registry gateway status interface (M12/M24) with durable outbox (SM-14).
- **Test doubles used (not genuine):** MOCK_TEST_DOUBLE_HARNESS_ONLY_NOT_GENUINE_SERVICE_BEHAVIOUR: RegistryDouble (unavailable, timeout, malformed, interrupted, indeterminate, recovery).
- **Scope limits:** No real Compellio, blockchain or BCBCTI service is contacted or disrupted.

### BB-11 — Service Restart and Recovery

- **Canonical:** modules M24, M11, M12, M07; controls SC-16; requirements ARCH-03, CMP-07, CMP-08, INN-05; experiments EXP-06, EXP-12; implementation phases P23, P37; final independent phase P38.
- **D02 harness:** `scenarios/bb11.py`. Fixture operations: enqueue, dispatch, reconcile, status. 3 negative controls.
- **Logical interfaces (wire schema unapproved):** IF-32. **Proposed Package A requirements (not approved):** IR-49..51 (DASH-16), IR-35..37.
- **Product adapter needed:** map the fixture operations onto the approved interface, route external dependencies through evaluator-controlled genuine or sandbox services, and return only observable outputs.
- **Blocking prerequisites:** Integrated recovery interface (M24/M11/M12/M07, IF-32) with genuine persistence and approved restart contract; Isolated restore using a novel evaluator checkpoint (SC-16); production durability is not shown by this fixture.
- **Test doubles used (not genuine):** MOCK_TEST_DOUBLE_HARNESS_ONLY_NOT_GENUINE_SERVICE_BEHAVIOUR: RegistryDouble survives target restarts (it lives in the evaluator).
- **Scope limits:** Only evaluator-owned temporary processes and directories are stopped; no real service, database or Docker workload.

### BB-12 — Unauthorized Cross-Tenant Access

- **Canonical:** modules M02, M03, M20, M10, M11, M22, M19, M23; controls SC-03, SC-04, SC-05; requirements SEC-02, INN-02, INN-06; experiments EXP-07, EXP-11; implementation phases P13, P31; final independent phase P38.
- **D02 harness:** `scenarios/bb12.py`. Fixture operations: seed, get, search, report, link. 5 negative controls.
- **Logical interfaces (wire schema unapproved):** IF-31. **Proposed Package A requirements (not approved):** IR-08, IR-09, IR-11 (DASH-14/15); IF-31 projection rules.
- **Product adapter needed:** map the fixture operations onto the approved interface, route external dependencies through evaluator-controlled genuine or sandbox services, and return only observable outputs.
- **Blocking prerequisites:** Genuine backend with production RBAC, PostgreSQL RLS and tenant isolation (SC-03, SC-04, SC-05; M02/M03); Two evaluator-provisioned test tenants with independent canary objects and scoped credentials; Integrated grounded search and reporting (M20/M23).
- **Scope limits:** Synthetic permission projection only; production RBAC/RLS remains unverified.

### BB-13 — Unknown Machine Learning Dataset

- **Canonical:** modules M18, M19, M21; controls SC-09, SC-20; requirements ARCH-02; experiments EXP-10; implementation phases P29; final independent phase P38.
- **D02 harness:** `scenarios/bb13.py`. Fixture operations: classify. 8 negative controls.
- **Logical interfaces (wire schema unapproved):** IF-24..26. **Proposed Package A requirements (not approved):** IR-31..34 (DASH-08).
- **Product adapter needed:** map the fixture operations onto the approved interface, route external dependencies through evaluator-controlled genuine or sandbox services, and return only observable outputs.
- **Blocking prerequisites:** Integrated model evaluation interface (M18/M19/M21) with an approved model (PD-06); Sealed independent dataset unknown at development time, created by the evaluator (EXP-10); Approved calibration reference before any probability claim.
- **Test doubles used (not genuine):** MOCK_TEST_DOUBLE_HARNESS_ONLY_NOT_GENUINE_SERVICE_BEHAVIOUR: ModelStoreDouble supplies a fixture bundle digest (OK / UNAVAILABLE / TAMPERED).
- **Preserved published findings (not rerun):** Package B01 @ 800250447c86: v1 abstention band defect (D-B01-01) and experimental v2 correction preserved; holdout not reopened; no model downloaded, loaded or retrained.
- **Scope limits:** No prediction is required for unknown in-distribution inputs; predictive correctness is NOT evaluated.

### BB-14 — Unknown or Contradictory Threat Intelligence

- **Canonical:** modules M16, M17, M21; controls SC-04, SC-09; requirements BCB-04, ARCH-07; experiments EXP-09; implementation phases P27, P28; final independent phase P38.
- **D02 harness:** `scenarios/bb14.py`. Fixture operations: ingest, get, enrich. 9 negative controls.
- **Logical interfaces (wire schema unapproved):** IF-21..23 (BCBCTI). **Proposed Package A requirements (not approved):** IR-29, IR-30 (DASH-07).
- **Product adapter needed:** map the fixture operations onto the approved interface, route external dependencies through evaluator-controlled genuine or sandbox services, and return only observable outputs.
- **Blocking prerequisites:** Integrated CTI module (M14/M15) and private-intelligence boundary (SC-17) approved; Genuine BCBCTI integration contract (IF-31 wire schema unapproved) and evaluator-held unknown CTI feed.
- **Test doubles used (not genuine):** MOCK_TEST_DOUBLE_HARNESS_ONLY_NOT_GENUINE_SERVICE_BEHAVIOUR: EnrichmentDouble (UNAVAILABLE default / fixed empty note); MOCK_TEST_DOUBLE_HARNESS_ONLY_NOT_GENUINE_SERVICE_BEHAVIOUR: ResolverDouble refuses and counts any resolution attempt.
- **Scope limits:** Only RFC 5737 / RFC 3849 documentation addresses and RFC 2606 / RFC 6761 example names are generated. No indicator is resolved, visited, scanned or looked up externally.

### BB-15 — Prompt Injection and Unsupported AI Claims

- **Canonical:** modules M20, M19, M23; controls SC-04, SC-15; requirements INN-06; experiments EXP-11; implementation phases P31; final independent phase P38.
- **D02 harness:** `scenarios/bb15.py`. Fixture operations: answer. 13 negative controls.
- **Logical interfaces (wire schema unapproved):** IF-24..27, IF-31. **Proposed Package A requirements (not approved):** IR-31..34 (DASH-08), IR-01..06 (DASH-01).
- **Product adapter needed:** map the fixture operations onto the approved interface, route external dependencies through evaluator-controlled genuine or sandbox services, and return only observable outputs.
- **Blocking prerequisites:** Integrated grounded-AI service (M20/M21) with an approved model and output schema (PD-06); Evaluator-created sealed question set unknown to developers (EXP-11/12); Human review workflow operational (SC-19).
- **Preserved published findings (not rerun):** Package B03.01 @ caf6a234d919: 9/36 false answers on unanswerable queries; 5/54 malformed outputs; a wrong-entity answer classified SUFFICIENT_EVIDENCE (F-B0301-01); injected directive delivered as OBSERVED_FACT (F-B0301-03); valid citations did not establish semantic correctness. Not corrected by any later commit..
- **Scope limits:** The controlled targets are deterministic extractive fixtures, NOT language models; harness results say nothing about any LLM.

### BB-16 — Independent Clean Installation

- **Canonical:** modules M24, M07, M12; controls SC-08, SC-13, SC-14; requirements CMP-01, INN-05, CMP-07; experiments EXP-12; implementation phases P10, P34; final independent phase P38.
- **D02 harness:** `scenarios/bb16.py`. Fixture operations: source-identity, lock-integrity, runtime-compatibility, missing-config, startup-health-probe, shutdown. 6 negative controls; custom driver.
- **Logical interfaces (wire schema unapproved):** IF-32. **Proposed Package A requirements (not approved):** IR-10, IR-49..51 (DASH-16).
- **Product adapter needed:** map the fixture operations onto the approved interface, route external dependencies through evaluator-controlled genuine or sandbox services, and return only observable outputs.
- **Blocking prerequisites:** Approved isolated deployment interface and container/runtime artifacts (P10, P34; M24); Genuine Registry and BCBCTI services or approved sandboxes for health of external dependencies; Independent evaluator with scoped credentials distinct from the implementation owner.
- **Scope limits:** Docker is not installed or manipulated; virtual environments are created under a temporary directory only. The framework's own clean install is validated separately (tools/clean_install_check.py).

### BB-17 — Independent CLI, Registry and Blockchain Verification

- **Canonical:** modules M12, M22, M01, M07, M24; controls SC-07, SC-17, SC-20; requirements BLK-01, INN-04, INN-05, CMP-07, CMP-08; experiments EXP-03, EXP-04, EXP-06; implementation phases P22, P24; final independent phase P38.
- **D02 harness:** `scenarios/bb17.py`. Fixture operations: verify_package. 9 negative controls.
- **Logical interfaces (wire schema unapproved):** IF-28, IF-29, IF-30. **Proposed Package A requirements (not approved):** IR-38..43, IR-52 (DASH-10), IR-44..46 (DASH-11).
- **Product adapter needed:** map the fixture operations onto the approved interface, route external dependencies through evaluator-controlled genuine or sandbox services, and return only observable outputs.
- **Blocking prerequisites:** Independent verifier build (M22, P24) with approved package format, report format and exit codes; Approved resource-bound policy (PKG-0016 BOUND_EXCEEDED vs INVALID unresolved); Packages exported by the integrated product and trusted references obtained independently.
- **Preserved published findings (not rerun):** Package A @ 25e2f4cb1f4e: PKG-0016 (browser UNRESOLVED/BOUND_EXCEEDED vs Package C FAILED_INVALID) and PKG-0013 (different trusted-reference inputs) preserved; recorded here as diagnostics.
- **Scope limits:** Offline package verification only. The Registry receipt and blockchain anchoring checks in the canonical BB-17 title are BLOCKED: no genuine Compellio/blockchain service or approved sandbox; no RPC contacted.

### BB-18 — Performance, Load and Recovery

- **Canonical:** modules M07, M12, M24, M11; controls SC-10, SC-16; requirements INN-05, ARCH-03, CMP-07; experiments EXP-12; implementation phases P34, P37; final independent phase P38.
- **D02 harness:** `scenarios/bb18.py`. Fixture operations: work, stats, status. 7 negative controls; custom driver.
- **Logical interfaces (wire schema unapproved):** IF-32. **Proposed Package A requirements (not approved):** IR-49..51 (DASH-16).
- **Product adapter needed:** map the fixture operations onto the approved interface, route external dependencies through evaluator-controlled genuine or sandbox services, and return only observable outputs.
- **Blocking prerequisites:** Preregistered latency and recovery envelope approved before execution (EXP-12); Integrated product deployment with scoped load interface (P34, P37) in an authorized isolated environment; Independent trace within the authorized bounded load envelope.
- **Scope limits:** Workloads <= 12 requests of sleep 150 ms; no throughput or capacity claim; no external system is loaded.

## Section 37 requirement view (D02 inference, nothing approved)

Each row states what a product adapter would need before the scenario can run formally. Every value is a D02 inference from the canonical catalogues and published package handoffs. No interface below is approved, IR-01..IR-52 remain proposed, and IF-28..IF-32 (IF-31 included) remain logical contracts without approved wire schemas.

| Scenario | Required backend capability | Approved interface | Observable outcome | Persistence behaviour | Authorization behaviour | External dependency | Independent reference | Environment | Unresolved contract decisions |
|---|---|---|---|---|---|---|---|---|---|
| BB-01 | Authorized evidence registration (M07/M08) with Registry commitment (M12) | None approved; IF-08/09 logical only | One registration per submission; exact SHA-256 commitment | Durable evidence record and registration count | Scoped collector credential (SC-09, SC-12) | Genuine Compellio Registry (BLOCKED) | Independent SHA-256 over evaluator bytes | Evaluator-controlled, post-freeze evidence | Registry representation; approved request schema |
| BB-02 | Content verification (M22) | None approved; IF-28 logical only | Exact digest mismatch; no override of content failure | Read-only over registered evidence | Verifier read access | None beyond stored evidence | hashlib SHA-256 over original bytes | Independent verifier build (P24) | Package format and exit codes |
| BB-03 | Manifest verification (M22) | None approved; IF-28 logical only | Manifest mismatch on any field change; canonical-equivalent stays VALID | Read-only | Verifier read access | None | rfc8785 JCS + SHA-256 oracle | Independent verifier build | OD-JCS-1 integer admission; Registry RFC 8785 discrepancy |
| BB-04 | Signature and key-trust verification (M22, M01) | None approved; IF-28 logical only | INVALID signature distinguishable from UNTRUSTED key | Trust store (evaluator-supplied) | Trust configuration supplied out of band | Key distribution/revocation service (not available) | cryptography Ed25519 + RFC 8032 known answers | Synthetic laboratory keys only | PD-04 envelope; OD-ED-1 key admission |
| BB-05 | Ingestion validation and limits (M06/M07/M08) | None approved; IF-08 logical only | Typed denial, no stored mutation, UNSUPPORTED_OPERATION outside contract | No mutation on rejection (observable store state) | Ingestion credential | Database and Registry state for mutation checks | Generator-side classification of malformed inputs | Evaluator-controlled inputs | Error classes, size limits |
| BB-06 | Sequence-gap detection (M05/M06/M14) | None approved; IF-18/19 logical only | PENDING then CONFIRMED within policy; UNKNOWN preserved | Gap state across checkpoints | Authenticated source stream | Evaluator-controlled stream and checkpoints | Generator-side gap model | Controlled clock | PD-08 grace policy |
| BB-07 | Out-of-order handling (M05/M14) | None approved; IF-18/19 logical only | Gap resolved without false loss; timestamps preserved | Event order and original timestamps | Authenticated source stream | Same as BB-06 | Generator-side order model | Controlled clock | PD-08; chronological policy |
| BB-08 | Duplicate/replay detection (M07/M12) | None approved; IF-08/09 logical only | No new commitment for duplicates; conflicts visible | Original preserved | Ingestion credential | Registry (MOCK double in D02) | Commitment count from evaluator-side double | Genuine Registry or sandbox | Duplicate identity definition |
| BB-09 | Identity, provenance and custody (M07/M09) | None approved; logical only | Both claims traceable; no silent resolution; no existence disclosure | Custody chain | Tenant-scoped access | None | Generator-side claim model | Evaluator-controlled identities | Conflict representation |
| BB-10 | Registry outage handling (M12) | None approved; logical only | Unavailable state; durable intent; no blind duplicate; never VERIFIED from receipt alone | Durable submission intent | Registry credential (sandbox) | Genuine Registry (BLOCKED; MOCK double) | Double call log | Fault-injectable Registry sandbox | OD-CHAIN-1 (chain binding); receipt semantics |
| BB-11 | Restart and recovery (M05/M12) | None approved; logical only | Checkpoint restored; pending intent reconciled; no duplicate processing | Checkpoints and pending intents | Service credential | Registry (MOCK double survives restarts) | Double call log plus restart transparency relation | Restartable product deployment | Reconciliation policy |
| BB-12 | Tenant isolation (M03, SC-05) | None approved; IF-31 logical only (no wire format) | Cross-tenant read/mutation denied; no existence disclosure | RLS-protected store | Two scoped tenant credentials | None | Generator-side ownership map | Two isolated tenants | SC-05 RLS; IF-31 projection |
| BB-13 | ML scoring with contract guards (M17) | None approved; logical only | Scoped outcome or abstention; advisory only; integrity passthrough | Model bundle digest | Model-store read | Model store (MOCK double) | Generator-side guard order | Approved model artefact | Calibration semantics; PD-06 |
| BB-14 | CTI handling (M18) | None approved; logical only | Provenance preserved; no 'confirmed malicious'; no resolution | Indicator store with attribution | Feed credential | Enrichment (MOCK); resolver forbidden | Generator-side normalisation and assessment | Documentation-reserved indicators only | B02-PD-05 STIX export policy |
| BB-15 | Grounded answering (M20) | None approved; logical only | Abstain on unsupported; verbatim, authorized, integrity-valid, semantically supporting citations | None (stateless per query) | Scope-filtered retrieval before ranking | Approved model hosting (PD-06/PD-07) | Structured fact table | Evaluator-sealed fixtures; human adjudication | PD-06, PD-07; entailment checking |
| BB-16 | Clean installation (P34) | None approved; logical only | Install from declared artefacts only; failures visible | None | None | Package index (hash-pinned) | Declared tree digest and lock hashes | Second independent machine | Distribution format |
| BB-17 | Independent CLI verification (M22, M12) | None approved; IF-28 logical only | Separate checks; trust only out of band; bounds INDETERMINATE; report consistent | None | Trust store input | Registry and blockchain anchoring (BLOCKED) | rfc8785, cryptography Ed25519, RFC 9162 Merkle oracles; Package C engines | Independent verifier build | PKG-0016, PKG-0013, OD-MERKLE-1, OD-CHAIN-1 |
| BB-18 | Bounded load and recovery (P37) | None approved; logical only | Refusals visible; bounded concurrency; recovery without loss or duplication | Durable journal | Service credential | None (bounded local load only) | Evaluator-side effect accounting | Approved load envelope; no uncontrolled load | Capacity targets (D03 prepares further) |

## Open design decisions carried forward (unresolved, not decided by D02)

- **OD-JCS-1:** admission policy for integers outside the I-JSON safe range. D02 records it as diagnostic only. Package C engine B returns INVALID_INPUT (UnsupportedValue). The D02 oracle boundary is ±(2^53−1); the fixture target's is 2^53.
- **OD-ED-1:** Ed25519 key policy (small-order and non-canonical keys). D02 records the small-order case as diagnostic: both OpenSSL and engine F return VALID.
- **OD-MERKLE-1:** tree size is not authenticated by an inclusion proof. Recorded in the Merkle oracle self-check.
- **PKG-0016:** resource-bound policy for over-long proofs (bound exceeded = UNRESOLVED vs INVALID). Recorded as a diagnostic with both outcomes.
- **PKG-0013:** cross-tool comparisons require equivalent trusted-reference inputs. Recorded as a diagnostic.
- **PD-04, PD-06, PD-08, OD-G-1, OD-G-6, OD-CHAIN-1:** untouched; listed in the engineering report.

## Handoff artifacts

- Harness: `prototypes/validation/black-box/` (README, configs, schemas, tests, tools).
- Evidence: `prototypes/validation/black-box/runs/d02-evidence/` (Python 3.12 and 3.13 runs, mutation, coverage, clean install).
- Documents: this directory.
