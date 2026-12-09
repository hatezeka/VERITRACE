# Open blockers

| Blocker | Severity and dependency | Affected phase | Owner | Remediation and closure evidence |
|---|---|---|---|---|
| Docker Engine and storage | High, degraded storage with maintenance deferred | P00.02, P03.00, P04.00 | Developer | Maintain data and workload preservation. Satisfy the independent encrypted backup, capacity, consistent backup, verified restore, owner-approval and CET window prerequisites before recovery. |
| Live Compose | High, healthy Engine and verified images | P00.02, P03.00, P04.00 | Developer / engineering | Verify the scoped Engine-backed standalone and integrated deployments, bindings, persistence and transition. |
| WSL backend | High, approved Docker recovery | P00.02, P03.00, P04.00 | Developer | Verify WSL 2 backend health after approved storage recovery. |
| Resource headroom | Operating gate, 5 GiB physical RAM and 30 GiB SSD | P03.00, P04.00 | Developer / engineering | P04.01 met both floors. Remeasure and enforce both for the next authorized operation. |
| Git metadata ownership | Medium, workspace and metadata owners differ | All phases | Developer | Review targeted ownership fix. Close with native Git checks as the intended account. |
| P00 audit debug.log | Low, single-file removal authorization | P00 follow-up | Developer | Recheck exact identity, obtain approval, record deletion and absence. |
| External API contracts | High, provenance, unsupported cases and checksum conflict | P02.00–P04.00 | Engineering | Ten scoped native resolutions and nine open occurrences. Resolve the Registry RFC 8785 discrepancy and exact-image obligations. |
| Live Registry integration | Native lifecycle verified, container recovery and failure scenarios open | P03.00, P04.00 | Engineering | Preserve all 29 native transactions and records. Obtain selected-image, chain fault, shared-writer, outage and same-state restart evidence. |
| BCBCTI functional conformance | High, conflicting or invalid STIX reached the chain and wire defects limit retrieval | P04.00 | Developer / engineering / upstream | Review and authorize a scoped correction for version admission, STIX validation, TAXII history, status and pagination. Re-exercise failed assertions and retain export, tenant gateway and exact-image obligations. |

These operational blockers carry forward from P00.02. P01.00 documentation proceeded under explicit authorization.

P02.00 identified pinned API actions and key cryptographic implementation details. Image provenance, Registry checksum mode, version-index binding, BCBCTI native profile configuration, and exact wire behavior still gate dependent work. See [P02.00 decisions](../governance/P02.00_ARCHITECTURAL_DECISIONS.md).

P03.00 host preflight found Docker Desktop stopped and 1.63 GiB available RAM initially. The final preflight measured 4.941 GiB RAM and 33.020 GiB free disk, so the RAM gate still failed. The BCBCTI candidate image labels identify a different commit than the P02 pin, and no authentic Asset Explorer image was established. These blockers carry forward. See the [P03.00 provenance assessment](../integrations/runtime/IMAGE_PROVENANCE.md) and [open contract evidence](../integrations/runtime/OPEN_CONTRACT_EVIDENCE.md).

P03.01 verified a running Engine and WSL 2. Host capacity remains the immediate standalone blocker. The developer authorized only the pinned Registry and Anvil standalone lab under the experimental provenance exception, once 5 GiB RAM is available. RC3 source continuity is documented; integrated provenance approval and authentic, patched Explorer packaging remain outstanding. Host PostgreSQL was observed stopped and was left untouched. [P03.01 report](../reports/P03.01_ENGINEERING_REPORT.md)

P03.02 verified Engine again. Four host samples remained below the approved RAM floor. The last showed 2.854 GiB available RAM and 31.821 GiB free disk. The existing conditional standalone approval carries forward. [P03.02 engineering report](../reports/P03.02_ENGINEERING_REPORT.md)

P03.02 on 3 December verified the two approved standalone images locally. Compose startup remained gated at 4.947 GiB RAM and 31.076 GiB free disk on the bounded retry. [Updated report](../reports/P03.02_ENGINEERING_REPORT.md)

P03.03 confirmed available capacity and internal Anvil RPC. Registry entrypoint exits 255 with an I/O error and neither configured Windows loopback port accepted a connection. Standalone readiness remains blocked. [P03.03 report](../reports/P03.03_ENGINEERING_REPORT.md)

P03.04 reproduced Registry image execution failure independently of Compose. Docker WSL kernel reported loop-device read I/O faults. Anvil RPC remains reachable inside its container and the private bridge, with the Windows publication absent. See [P03.04 report](../reports/P03.04_ENGINEERING_REPORT.md).

P03.05 recorded degraded Docker storage, an unresolved origin and no verified backups or independent destination. Maintenance awaits owner consent, a window and a destination of at least 30 GiB free. The proposed proxy preserves the private backend and awaits storage recovery and isolated validation. [P03.05 report](../reports/P03.05_ENGINEERING_REPORT.md)

P03.05 final disposition (3 December 2026 CET). Maintenance DEFERRED and recovery BLOCKED pending an independent encrypted destination sized to actual backup sizes, verified application-consistent backups and successful restores, approval from all affected owners, and an approved CET window. Preserve operational Anvil and all existing data and workloads. [Final disposition](../reports/P03.05_ENGINEERING_REPORT.md#final-disposition--3-december-2026-cet)
P06.01 closure depends on recipient verification evidence for AC-P06-09. Resolve with an authoritative edition-specific workflow or limitation for authenticating exported original evidence and custody history, or an approved independent assessment of a representative export. Open customer and commercial dependencies include authorized interviews and pilot commitments, defensible quantitative inputs and version-specific procurement and distribution clearance. These dependencies are recorded separately from the existing infrastructure gates. [P06.01 reconciliation](../governance/P06.01_MARKET_EVIDENCE_RECONCILIATION.md)


P07.00 carries forward AC-P06-09 to P39, or earlier when authoritative recipient verification evidence is available. P02 and P03 are NOT_PASSED, P04 is NOT_READY, Docker maintenance is DEFERRED, and Docker storage recovery and Registry runtime are BLOCKED. All 19 external occurrences stay OPEN. Genuine Registry, BCBCTI and Asset Explorer proof, including Explorer provenance and safe packaging, is required before runtime and release acceptance. The eight product decisions have owning phases and evidence conditions in the specification. Canonical P09 remains dependent on P04. [P07 exception](../governance/P07.00_DEPENDENCY_EXCEPTION.md) · [Product decisions](../product/PRODUCT_SPECIFICATION.md#open-product-decisions)


P08.00 tracks all 19 open external contract occurrences and their dependent stories. The backlog has 14 stories pending direct genuine contract evidence and one specifically blocked current shared-host maintenance activity. Other stories retain design or prerequisite gates, including P09 entry after verified P04. P02, P03 and P06 remain NOT_PASSED, P04 remains NOT_READY and AC-P06-09 remains subject to P39 or earlier authoritative review. Docker maintenance is DEFERRED, storage recovery and Registry runtime are BLOCKED, and the historical private-network Anvil evidence is preserved. [Blocked stories](../product/BLOCKED_STORIES_REGISTER.json) · [P07 exception](../governance/P07.00_DEPENDENCY_EXCEPTION.md)


P03.06B Track A retains Docker maintenance DEFERRED, storage and Registry recovery BLOCKED, and P04 NOT_READY. No isolated Registry corrective action is verified. The measured deployment gates failed at 4.8622 GiB available physical RAM and 29.4947 GiB free on C:. Shared recovery needs an independent encrypted destination with actual sufficient capacity, application-consistent backups and successful isolated restores, and explicit approval from all affected owners for a CET maintenance window. The existing HospitalFlow PostgreSQL is paused and unhealthy, which gates any approved Keycloak restart. The original private Anvil is running. [P03.06B report](../reports/P03.06B_ENGINEERING_REPORT.md)


P03.07 cleared the sampled host resource shortfall. The existing Docker Registry and storage are still blocked and shared maintenance is DEFERRED. A2 requires explicit approval for the project-local .NET 8.0.428 and Foundry v1.5.1 intake, verified dependency restore, build and loopback-only standalone testing with the final .NET 8 patch. BCBCTI .NET 10 and source-to-image evidence and the Asset Explorer security update remain gated. P02's 19 external gaps, P04 and AC-P06-09 remain open. P09 is NOT_READY and P10 is PENDING. V1.0 production implementation requires genuine V0.0 release acceptance. [P03.07 report](../reports/P03.07_ENGINEERING_REPORT.md)


P03.08 achieved a running native Registry and Anvil. The Registry is configured exclusively for the dedicated loopback RPC. Genuine Registry-originated RPC remains pending authorized P04 validation. Docker storage recovery and the Docker Registry remain blocked, with shared maintenance DEFERRED. Genuine BCBCTI and secure Asset Explorer intake remain required. The final .NET 8 patch is approved only for the isolated lab, and supported runtime migration remains a security obligation. P03 and full P04 readiness, all 19 P02 gaps and AC-P06-09 remain open. V0.0 release acceptance precedes V1.0 production work. [P03.08 report](../reports/P03.08_ENGINEERING_REPORT.md)


P03.09 verified native read-only integration and resolved the Explorer execution vulnerability blocker for the separate, audited local build. BCBCTI has a real local Registry client, with outbound application proof pending. Registry-originated Anvil RPC, CTI ingestion, crypto validation and rendering actual TAR records remain P04 evidence obligations. Native results leave the official container deployment criteria and degraded Docker storage open. Docker maintenance remains DEFERRED. All 19 P02 gaps, AC-P06-09 and the V0.0 gate remain open. [P03.09 report](../reports/P03.09_ENGINEERING_REPORT.md)

P04.01 proved genuine native Registry writes, independent chain commitments, version binding and actual Explorer rendering. The Registry object-root checksum conflicts with Guide v1.1 RFC 8785, so an authoritative version-specific interpretation remains required. Nine occurrences have resolved native evidence and ten retain open functional evidence. Exact-image confirmation, secure container deployment and storage recovery stay open. BCBCTI write and status/manifest association, shared-writer coordination, recovery, restart and independent export evidence remain pending. Docker maintenance is DEFERRED. P02, P03 and P04 remain NOT_PASSED, full P04 remains NOT_READY, and AC-P06-09 retains its P39 assignment. P09, P10 and V1.0 retain their canonical entry gates. [P04.01 report](../reports/P04.01_ENGINEERING_REPORT.md) · [Contract ledger](../integrations/runtime/OPEN_CONTRACT_EVIDENCE.md)

P04.02 independently verified the native BCBCTI write to Registry and Anvil, while terminal success and manifest persistence disagreed. A timestamp-derived manifest filename failed on Windows. The original artifact pointer returned 404 over HTTP and remained locally verifiable. Unknown collection produced 500 with Development diagnostic output. P04.03 requires an approved persistence correction and a passing T01 reconciliation, plus its own authorization. Nine native external occurrences remain resolved and ten retain open obligations. The Registry canonicalization clarification is drafted for developer review. Container recovery and its original approval and backup prerequisites remain open, as do .NET 8 supported-runtime migration, AC-P06-09 and the V0.0 gate. [P04.02 report](../reports/P04.02_ENGINEERING_REPORT.md) · [Contract ledger](../integrations/runtime/OPEN_CONTRACT_EVIDENCE.md)

P04.02.01 resolved native BCBCTI manifest reconciliation and retrieval on the tested compatibility build. Original T01 remains FAIL. A separate live T01, verified restart and sanitized CTI08.1 errors passed. Ten scoped native occurrences are resolved and nine remain open. Version, duplicate, invalid-input, shared-writer, broader recovery, independent export and exact-image evidence remain pending. The Registry RFC 8785 conflict, Docker maintenance prerequisites, .NET 8 laboratory exception and AC-P06-09 carry forward. P02, P03 and P04 remain NOT_PASSED. [P04.02.01 report](../reports/P04.02.01_ENGINEERING_REPORT.md) · [Contract ledger](../integrations/runtime/OPEN_CONTRACT_EVIDENCE.md)

P04.02.02 confirmed the primary write and history path and zero new transactions for exact or equivalent duplicates. The separate conflict fixture accepted two conflicting updates, four negative fixtures created TARs, and TAXII version filters, page boundaries and unknown-status handling failed. X06 export and gateway-based tenant checks remain open. P04.03 requires an approved disposition for the observed defects and separate authorization for the T02 interruption and W01. Docker maintenance remains DEFERRED subject to the independent encrypted destination, capacity, consistent backups, successful isolated restores, owner approvals and CET window. [P04.02.02 report](../reports/P04.02.02_ENGINEERING_REPORT.md) · [Contract ledger](../integrations/runtime/OPEN_CONTRACT_EVIDENCE.md)

P04.03L added a new blocker. **Upstream Registry integrity defects (critical):** failed or reverted chain updates are acknowledged with 201 (D-REG-01); version-to-index binding drifts (D-REG-02); concurrent writes lose acknowledged TARs and updates (D-REG-03). There is also a persistent denial of service from a string root (D-REG-04) and the write API is unauthenticated (D-REG-05). These affect P04, P22, P23 and P24. Closure needs developer decision D-3 (gateway compensating controls, an upstream fix or a scoped patch) and verified re-execution of E3, E5 and E6 against the selected path. The Linux lab does not change the Windows Docker storage, WSL or maintenance blockers above. The external API contract blocker now reads 12 scoped resolutions and 7 open. [P04.03L report](../reports/P04.03L_ENGINEERING_REPORT.md)

MEC03 adds two workspace blockers for the competition-candidate track. **Genuine runtime unavailable in the cloud workspace:** there is no Docker daemon, .NET or Foundry, so the product gateway and verifier ran only against the labelled test double. Closure means running `product/scripts/e2e_workflow.py` against the genuine pinned Registry and Anvil, either in a capable workspace or in the developer's native lab, with the contract code hash pinned. **Package network unavailable:** FastAPI, SQLAlchemy, Alembic, psycopg, rfc8785 0.1.4, cryptography 51.0.1 and the React build could not be installed, and the substitutions are recorded as DEV-MEC03-1 to 6. Closure means installing locked dependencies and swapping them in behind the existing interfaces. Security finding SEC-MEC03-01 (PUBLIC execute on definer functions) was found and fixed in-session, with a regression test. [MEC03 report](../reports/MEC03_ENGINEERING_REPORT.md)

**MEC04 adds no new workspace blocker.** Two existing gates now block closure:

- **Genuine runtime:** Codex Local must run the [handoff](../handoff/MEC04_CODEX_LOCAL_HANDOFF.md)
  calibration TAR and workflow TAR.
- **Publication:** the local checkpoints `3c6bb55`…`78eabe4` and the evidence commit need separate developer
  authorization before Codex Local can check them out.

The creation-code digest (8,690 bytes, `e3da2f68…`) is source-derived and stays NOT_VERIFIED until the
calibration TAR's creation transaction confirms it. No production confirmation policy exists; the
laboratory rule `LAB_ANVIL_INCLUSION` is restricted to chain 31337.

**MEC04.PUBLICATION removes the publication blocker:** the candidate is published.

**Remaining:**

- **Genuine runtime.** Codex Local runs one calibration TAR and one workflow TAR (handoff preconditions
  §0).
- **DEF-PUB-01** (pre-existing, low impact). The owner cannot execute `vt.admin_tenant_by_slug`. Closing it
  needs a forward-only migration that grants EXECUTE after the ownership transfer.
- **Open key-trust findings.** No validity-period binding; duplicated Keccak; PD-04.

**MEC04.01 closed DEF-PUB-01** (migration 0004).

**Remaining:**

- **Genuine runtime.** Codex Local runs one calibration TAR and one workflow TAR.
- **Key validity periods.** BLOCKED on PD-04: no trusted signing time and no approved lifecycle policy.
- **Producer signing.** The producer does not check `vt.keyref` state when signing.

**MEC04.02 corrected the raw-route representation defect** that made the genuine calibration INVALID. It
adds no new workspace blocker.

**Remaining:**

- **Genuine requalification.** Codex Local requalifies the existing calibration in place (migrate `[4, 5]`,
  requalify, `verify-commitment`), then writes the single workflow TAR. No replacement calibration is
  authorized. If the original calibration state cannot be restored, stop and report it.
- **Disposition approval.** INVALID stays terminal. Accepting
  `REQUALIFIED_BOUND_ORIGINAL_INVALID_RETAINED` needs a developer decision.
- **Key validity periods.** BLOCKED on PD-04.

**MEC05** adds no new workspace blocker. It makes the following existing blockers visible for P19–P21:

- **PD-02** blocks US-M11-002 (receipt attestation for disclosure) and retention.
- **PD-04** leaves custody and examination records unsigned. The independent `custody-check` therefore never
  reports VERIFIED.
- **Phase ownership.** Incident case assignment and closure belong to P25 (M15).
- **Open decisions.** OD-G-1 to OD-G-6 (Engine G) and OD-MEC05-01 to OD-MEC05-07 (product readings) need approval.
- **Publication.** The MEC05 branch is local and uncommitted. Publication needs separate authorization.

**MEC05.PUBLICATION** keeps every blocker above visible and adds the following items:

- **Canonical conflicts CC-1 to CC-4.** See the decision register:
  - SM-07 "Worker" versus US-M11-001 "named executor";
  - no canonical ESTABLISH or recovery authority;
  - recipient recording is not receipt attestation;
  - an examination is not an incident case.
- **OD-MEC05-05.** Approval validity is OPEN.
- **Integration with F04-INT-01.** The published patch does not apply cleanly to MEC05 (`api.py`). In addition,
  `ForensicService._read_original` must adopt F04's hardened vault opener. F04-GW-01 is still open.
- **F04-DEP-01.** PostgreSQL 16.15 (CVE-2026-120154) also applies to the MEC05 laboratory.
- **Publication.** No longer a blocker: MEC05 is published to its dedicated branch. It is not merged and no pull request was opened.

COMPETITION.01 (9 December 2026 CET). Submission blockers before 13 December 23:59 CET: applicant identity (D-01), Compellio repository access (D-03), the demo video (D-04) and one authorized genuine product run (D-05, decision AUTH-01). Verifier decision CR-07 keeps BB-03/SC-09 FAIL; PD-04/CR-09 keeps SC-06 FAIL. Laboratory PostgreSQL 16.15 (DEF-F05-11) is unchanged. [Submission status](../competition/SUBMISSION_STATUS.md)

PHASE-COMPLETION.01 (9 December 2026 CET). BB-03/SC-09 and SC-20 failures are closed and SC-06 no longer fails, subject to developer confirmation of CR-07 option (a) and the laboratory encryption exception (PD-04 key custody stays open). Open: C1–C5 in the Codex Local work order, CR-11 approved quotas, P38 human evaluator and EXP-09/EXP-11 adjudicators, retention (SC-18), key rotation (SC-17), TLS (SC-01) and containers (SC-14).

Cloud consolidation (9 December 2026 CET). The four historical F04 failures have been corrected and their applicable defensive obligations passed. One direct reproduction case remains unexecuted. PD-04 production key governance, PD-08 independent science and parameters, TLP:RED source authority and audience-kind semantics, current genuine BCBCTI qualification, and durable product NLP with two-process R7 and RL-08 remain open. AUTH-01 remains at two conditional creations, zero consumed. Any AUTH-01 genuine execution must still meet its original candidate and service conditions. [Disposition and remaining decisions](../evidence/CLOUD_CLOSEOUT/README.md)

P30 durable execution. Exact vault-bound admission, replay and queued cancellation use the shared SM-12 repository. Product worker leasing and heartbeat, ongoing cancellation, termination and recovery, fenced result persistence, review, and the public-route element of R7/RL-08 remain open. PD-06, PD-07 and OD-I-8 remain in force. [Qualification boundaries](../evidence/CLOUD_CLOSEOUT/CONSOLIDATED_REGRESSION.json)
