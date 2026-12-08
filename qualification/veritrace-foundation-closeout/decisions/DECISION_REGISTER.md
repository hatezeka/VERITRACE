# Owner decision register

Prepared on 8 December 2026 for the project owner, who keeps final authority. Nothing here is decided, adopted or promoted. Source aliases (B, C01, L, M5, F2, F3, PC, D1) resolve to exact commits in [the evidence index](../EVIDENCE_INDEX.json).

Part B lists the decisions that sit on the shortest path to closing V0.0. Part A lists the policy decisions you asked for (PD-01..PD-08, OD-I-8, confirmation policy, retention and recovery targets). None of Part A is needed to close V0.0 if V0-15 is approved, because P09 can bind those thresholds at their owning phases.

## Canonical wording differences (logged, not resolved)

- The brief's "receipt attestation PD-02" is not PD-02's canonical title ("Retention and controlled disclosures"). The P08 register binds US-M11-002, the receipt-attestation story, to PD-02, so DR-02 treats it as part of PD-02.
- "Collector enrollment PD-03" corresponds to one clause of PD-03 "Source protocol profiles" ("enroll stable source/stream keys").
- "Hosting policy PD-07" corresponds to the "model hosting/data processing by classification" clause of PD-07 "Evidence retrieval and model processing permissions".
- Key custody and trusted time are not in PD-04's canonical text; they enter through OD-K-9 and the MEC04.01 block on validity periods.
- No canonical PD covers production confirmation; the nearest records are P02 question Q11 and the laboratory rule LAB_ANVIL_INCLUSION.

## Part B — decisions on the V0.0 closure path

| ID | Decision | Recommended | Effect if approved |
|---|---|---|---|
| V0-01 | Cloud laboratory scope for non-Windows P03 criteria | Accept for AC-P03-15/16/24/30 | P03 25/11 → 30/6 together with V0-02. |
| V0-02 | Evidence sufficiency for AC-P02-18 and AC-P03-23 | Accept both | P02 28/2 → 29/1; P03 +1. |
| V0-03 | Contract-ledger semantics of RESOLVED | Characterized-on-selected-runtime reading | CTI01.1, CTI01.2, CTI02.1, CTI03.1, CTI04.1 become resolved-as-characterized; ledger 18/1 with V0-04/V0-05, or 13/6 under the second reading. |
| V0-04 | REG01.2 provenance without a publisher signature | Accept with UNSIGNED residual (lab) | REG01.2 resolved with residual; AC-P02-23 narrows. |
| V0-05 | REG06.1 laboratory sizing envelope | Approve the measured lab envelope | REG06.1 resolved for the laboratory envelope. |
| V0-06 | Acceptance weight of evidence obtained outside the approved protocol | Reject acceptance weight; re-run under protocol | REG03.1 stays OPEN until V0-10 executes; REG04.1 correction is re-confirmed in the same run. |
| V0-07 | Authoritative BCBCTI runtime and integrated exception | Option A + integrated exception (lab) | CTI items characterized on A; AC-P03-12 BCBCTI half and AC-P03-24 condition met. |
| V0-08 | Registry representation policy and J01–J12 disposition | Two-layer integrity separation | Allows a P04 disposition without re-scoring history. |
| V0-09 | Re-execution rule for historically failed or partial canonical cases | CURRENT_PASS alongside HISTORICAL_FAIL | T01 can carry CURRENT_PASS only from a conforming run on the selected runtime; on A the artifact-URL 404 (EXT-CTI-04) needs a disposition because retrieval fails while digest binding passes. |
| V0-10 | Authorize the remaining state-changing P04 experiments | Authorize C02-T02I and C02-W01 only | Completes the last unexecuted canonical case and the T02 remainder. |
| V0-11 | Windows-specific P03 criteria and storage restoration | Execute the restoration prerequisites (A) | P03 30/6 → 35/1 after A and V0-13 (AC-P03-12 remains until V0-12). |
| V0-12 | Asset Explorer artifact identity | VERITRACE-built image from pinned source + audited patch | AC-P03-12 and the Explorer part of AC-P02-23 can close. |
| V0-13 | Compose host-publication design (SD-C01-03) | Revise compose and verify on the host | Unblocks AC-P03-14/29 and the compose part of AC-P02-23. |
| V0-14 | AC-P06-09 disposition | Authorize the inquiry; carry to P39 if unanswered | P06 stays 31/1 until an answer or witnessed result exists; V0.0 closure becomes conditional on the carry-forward. |
| V0-15 | P09 acceptance identifiers and policy-dependent thresholds | BS-* scenarios as acceptance units + AC-P09-NN | P09 can be accepted once P04 closes, without the policy decisions of Part A. |
| V0-16 | P10 provisioning, CI and integration line | Wheelhouse/egress, adopt candidates, name an integration line | P10 can be accepted after the candidates run green on the approved runner. |

### V0-01 Cloud laboratory scope for non-Windows P03 criteria (Codex D1; P04.03L D-1)

**Exact canonical basis.** AC-P03-15, 16, 24, 30 gaps (P03 reassessment). P03.01 exception covered a standalone Registry and Anvil lab conditional on 5 GiB RAM.

**Alternatives.**

- Accept the session-local Engine with the exact locked images as qualifying scope for non-Windows criteria
- Reject (criteria stay PARTIAL until the Windows host is recovered)
- Accept only after an independent-machine or independent-reviewer repeat

**Recommended.** Accept for AC-P03-15, 16, 24 and 30; Windows-specific criteria are untouched. The same-host 28/28 repeat is recorded as same-host only.

**Security and operational consequences.** Security: none added; the cloud lab has no published ports and no egress. Operational: the evidence is same-host only, so a later independent repeat may still be requested.

**Laboratory scope.** Session-local Engine 29.9.3, linux/amd64, exact digests, synthetic data.

**Production implications.** None; laboratory scope only.

**Required implementation changes.** Canonical P03 reassessment update (Codex-owned).

**Required acceptance tests.** None new; evidence exists (C01-NET, C01-RST, C01-R11, C01-REPRO).

**Effect if approved.** P03 25/11 → 30/6 together with V0-02.

**Decision owner.** Project owner (the developer) — final decision authority.

### V0-02 Evidence sufficiency for AC-P02-18 and AC-P03-23 (Codex D2, D3)

**Exact canonical basis.** AC-P02-18 "BCBCTI API contracts and exact wire semantics"; AC-P03-23 "Runtime and source API comparison".

**Alternatives.**

- Accept: both are analysis/comparison criteria, now measured on selected images; defects move to P04/P09
- Hold until conforming upstream behaviour exists

**Recommended.** Accept. Neither criterion requires conformance; the defects stay recorded (EXT-CTI-01..07, D-CTI-01..04).

**Security and operational consequences.** Security: none. Operational: the CTI defects must be carried as P04/P09 blockers so they are not lost when P02 closes.

**Laboratory scope.** Selected images in the cloud lab.

**Production implications.** Gateway compensating controls become mandatory product requirements.

**Required implementation changes.** P02 and P03 acceptance records; blocker ledger carries EXT-CTI-01..07.

**Required acceptance tests.** None new.

**Effect if approved.** P02 28/2 → 29/1; P03 +1.

**Decision owner.** Project owner (the developer) — final decision authority.

### V0-03 Contract-ledger semantics of RESOLVED (C01 vs P04.03L vocabularies)

**Exact canonical basis.** OPEN_CONTRACT_EVIDENCE.md closure texts ask for "redacted request/response and recorded assertions under the exact locked image".

**Alternatives.**

- RESOLVED_<scope> = behaviour characterized with recorded assertions on the selected runtime; defects tracked separately (P04.03L reading)
- RESOLVED only when behaviour conforms (C01 reading for CTI items)

**Recommended.** The first reading: it matches the canonical closure wording (characterize under the exact image) and keeps conformance failures visible as defects that P22/P23/P28 must compensate for.

**Security and operational consequences.** Security: a resolved occurrence can still be defective, so every resolved-defective item must have a named compensating control. Operational: ledger readers must not read RESOLVED as safe.

**Laboratory scope.** Selected images.

**Production implications.** P22/P23/P28 inherit the compensating controls.

**Required implementation changes.** Ledger vocabulary note in OPEN_CONTRACT_EVIDENCE.md.

**Required acceptance tests.** None new.

**Effect if approved.** CTI01.1, CTI01.2, CTI02.1, CTI03.1, CTI04.1 become resolved-as-characterized; ledger 18/1 with V0-04/V0-05, or 13/6 under the second reading.

**Decision owner.** Project owner (the developer) — final decision authority.

### V0-04 REG01.2 provenance without a publisher signature (Codex D5; P04.03L REG01.2)

**Exact canonical basis.** REG01.2 required evidence: "OCI digests and authenticated source-to-build evidence match the selected pin."

**Alternatives.**

- Accept reproducible equivalence (65/65 files; IL 306/306) with residual UNSIGNED_PUBLISHER_PROVENANCE for laboratory use
- Keep OPEN until the publisher signs or attests
- Build and sign VERITRACE-owned images from the pinned source (then the runtime is no longer the official image)

**Recommended.** First option for the laboratory, recording that the canonical word 'authenticated' is met by independent reproduction, not by signature; production requires either a publisher attestation or VERITRACE-signed rebuilds.

**Security and operational consequences.** Security: supply-chain trust rests on reproduction, not signature; a compromised registry tag would still be caught by digest pinning. Operational: rebuild comparison must be repeated on any digest change.

**Laboratory scope.** Locked digests only.

**Production implications.** Publisher attestation or VERITRACE-signed rebuilds required before production.

**Required implementation changes.** Ledger entry with residual.

**Required acceptance tests.** None new; re-run rebuild_compare.sh if any digest changes.

**Effect if approved.** REG01.2 resolved with residual; AC-P02-23 narrows.

**Decision owner.** Project owner (the developer) — final decision authority.

### V0-05 REG06.1 laboratory sizing envelope (C01 D4 vs P04.03L)

**Exact canonical basis.** REG06.1 required evidence: "bounded approved fixture sizing"; P04 protocol: "approved fixture sizing … without overload".

**Alternatives.**

- Approve a laboratory envelope equal to the measured range (C01: registry sized to 76 TARs, find returning up to 66 matches and about 1.13 MB per response, payloads to 1 MiB; P04.03L: up to 108 stored payloads, find 75–130 ms)
- Define a larger envelope and authorize a new bounded run
- Leave REG06.1 open until PD-05 production sizing

**Recommended.** Approve the measured laboratory envelope; production sizing stays with PD-05 (DR-05). The unbounded find (D-REG-07) remains a defect the gateway must avoid.

**Security and operational consequences.** Security: unbounded find is a denial-of-service vector; the gateway must not call it on large tenants. Operational: production sizing deferred to DR-05.

**Laboratory scope.** Up to the measured TAR counts and response sizes.

**Production implications.** Production envelope under PD-05.

**Required implementation changes.** Ledger entry; gateway rule documented.

**Required acceptance tests.** None new.

**Effect if approved.** REG06.1 resolved for the laboratory envelope.

**Decision owner.** Project owner (the developer) — final decision authority.

### V0-06 Acceptance weight of evidence obtained outside the approved protocol (P04.03L D-5)

**Exact canonical basis.** P04 protocol gates dependency interruption to separately authorized T02/R11 and forbids uncontrolled parallel writes in W01.

**Alternatives.**

- Accept E3/E5/E6 for contract disposition
- Reject acceptance weight; keep them as recorded technical findings and close REG03.1 through a protocol-conformant C02-T02I run that includes an update-during-outage case

**Recommended.** Reject acceptance weight and re-run under protocol. The defects (D-REG-01..04) stay registered and the gateway compensating controls stay mandatory; only the acceptance basis changes. The re-run is needed for T02 anyway.

**Security and operational consequences.** Security: defects stay registered and compensated regardless. Operational: one additional authorized run, which T02 needs anyway.

**Laboratory scope.** Fresh isolated project, synthetic data.

**Production implications.** None.

**Required implementation changes.** C02-T02I protocol gains an update-during-outage case.

**Required acceptance tests.** C02-T02I with an added update-while-RPC-unreachable case.

**Effect if approved.** REG03.1 stays OPEN until V0-10 executes; REG04.1 correction is re-confirmed in the same run.

**Decision owner.** Project owner (the developer) — final decision authority.

### V0-07 Authoritative BCBCTI runtime and integrated exception (Codex D6 (SD-C01-02), D7)

**Exact canonical basis.** BCBCTI is internally mandatory (CF03); P02 pin 0670c345; image lock entry OCI_LABEL_DIFFERS_FROM_P02_PIN pending.

**Alternatives.**

- A. Selected unpatched upstream image 8c486b99 (code-identical to the pin; only appsettings.json differs)
- B. VERITRACE compatibility patch (native 928-line diff) built as a VERITRACE-owned image with its own provenance and Apache-2.0 notice
- C. Wait for an upstream fix

**Recommended.** A with the integrated exception granted for laboratory use. It keeps the integration genuine and unmodified; the defects are compensated in VERITRACE (validate STIX before submission, order versions itself, verify through Registry raw bytes). Native patched results stay preserved as historical evidence. Consequence: T02 sequential assertions and T01 artifact retrieval cannot pass on A, so V0-09 must state their disposition.

**Security and operational consequences.** Security: invalid STIX and conflicting versions can be committed by BCBCTI; VERITRACE must validate and order before submission and never treat BCBCTI success as validity. Operational: no upstream patch to maintain.

**Laboratory scope.** Selected image 8c486b99 with RegistryApi Mock=false.

**Production implications.** Re-pin and re-run when Compellio releases fixes.

**Required implementation changes.** Image lock: grant the integrated exception; ledger notes CTI08.1 differs on the selected image.

**Required acceptance tests.** CTI01.x invalid-input re-check is already measured on A (C01-CTI-NEG); no new run unless B is chosen.

**Effect if approved.** CTI items characterized on A; AC-P03-12 BCBCTI half and AC-P03-24 condition met.

**Decision owner.** Project owner (the developer) — final decision authority.

### V0-08 Registry representation policy and J01–J12 disposition (Codex D9 (SD-C01-01); P04.03L D-2)

**Exact canonical basis.** Guide v1.1 p.1 states RFC 8785; pinned Registry commits SHA-256 of the lexical root (TAR.cs:53-55).

**Alternatives.**

- Adopt the two-layer separation: VERITRACE's internal RFC 8785 boundary stays mandatory (reference 15/15); external Registry integrity is verified as SHA-256 of the exact version/raw bytes against getChecksum(v-1)
- Treat RFC 8785 as the Registry contract and keep P04 failing until upstream changes

**Recommended.** Adopt the separation and record J01–J03, J05–J09 and J12 as FAIL_PRESERVED (upstream non-conformance to the guide), not as VERITRACE failures. Optionally authorize sending the existing clarification draft to Compellio; nothing has been sent.

**Security and operational consequences.** Security: verifiers that canonicalize would reject genuine TARs; hashing exact raw bytes avoids that. Operational: two digests per item must be stored and explained.

**Laboratory scope.** All laboratories.

**Production implications.** Same rule; revisit if the publisher changes the commitment.

**Required implementation changes.** Canonical checksum section and verifier contract cite the separation.

**Required acceptance tests.** Existing C01-J17/JCS and E1 evidence; product verifier tests already reject JCS-style and version-1 binders.

**Effect if approved.** Allows a P04 disposition without re-scoring history.

**Decision owner.** Project owner (the developer) — final decision authority.

### V0-09 Re-execution rule for historically failed or partial canonical cases (new)

**Exact canonical basis.** AGENTS.md: preserve comparator results and limitations; historical T01 FAIL and nine JCS failures must be preserved.

**Alternatives.**

- Historical result stays; a later conforming execution of the same case on the selected runtime records CURRENT_PASS alongside HISTORICAL_FAIL
- Historical result is final for the phase

**Recommended.** First option, with the rule that P04 acceptance requires each canonical case to be CURRENT_PASS or carry an owner-approved disposition (as for the J cases under V0-08).

**Security and operational consequences.** Security: none. Operational: every P04 case needs an explicit current status and its history.

**Laboratory scope.** Selected runtime.

**Production implications.** Same rule for later phases.

**Required implementation changes.** P04 acceptance table format.

**Required acceptance tests.** One canonical T01 on the selected image with a corrected evaluator (C01-T01X was PARTIAL).

**Effect if approved.** T01 can carry CURRENT_PASS only from a conforming run on the selected runtime; on A the artifact-URL 404 (EXT-CTI-04) needs a disposition because retrieval fails while digest binding passes.

**Decision owner.** Project owner (the developer) — final decision authority.

### V0-10 Authorize the remaining state-changing P04 experiments (Codex D10)

**Exact canonical basis.** P04 protocol T02 (controlled dependency interruption) and W01 (two serialized intents, ambiguous response, no uncontrolled parallel writes).

**Alternatives.**

- Authorize C02-T02I and C02-W01 in a fresh, separate isolated project with synthetic fixtures and a local chain
- Also authorize T02K and W01C (destructive)
- Do not authorize (P04 cannot close)

**Recommended.** Authorize C02-T02I (with the update-during-outage case from V0-06) and C02-W01 only. All writes are local synthetic laboratory writes; no Compellio-operated or external system is written.

**Security and operational consequences.** Security: local synthetic writes only; no external system is touched. Operational: a separate Compose project so the C01 evidence volumes are untouched.

**Laboratory scope.** Fresh isolated cloud project or the approved Windows lab.

**Production implications.** Results define the gateway's interruption and single-writer rules.

**Required implementation changes.** None before execution.

**Required acceptance tests.** As in P04_INTERRUPTION_AND_WRITER_PROPOSED_PROTOCOL.md.

**Effect if approved.** Completes the last unexecuted canonical case and the T02 remainder.

**Decision owner.** Project owner (the developer) — final decision authority.

### V0-11 Windows-specific P03 criteria and storage restoration (P03.05 prerequisites)

**Exact canonical basis.** AC-P03-05, 06, 07, 14, 29; recovery requires an independent encrypted destination sized to actual backups, verified application-consistent backups and successful restores, all affected owners' approval and an approved CET window.

**Alternatives.**

- A. Execute the restoration prerequisites, then verify the criteria on the approved host
- B. Explicit scope change: approve the Windows-native lab plus the Linux Engine lab as the P03 deployment targets and retire the Docker Desktop/WSL criteria (requires recorded scope-change approval)
- C. Keep P03 open and close V0.0 conditionally

**Recommended.** A. It preserves the approved scope and protects the unrelated workloads on the shared host. B is the only way to avoid the restoration work and needs explicit scope-change approval; this package does not recommend weakening the scope.

**Security and operational consequences.** Security: protects unrelated workloads and data on the shared host. Operational: needs an encrypted independent destination, consistent backups, restore tests, owner approvals and a CET window.

**Laboratory scope.** Approved Windows host only.

**Production implications.** None directly.

**Required implementation changes.** None by this package; Codex executes after approval.

**Required acceptance tests.** AC-P03-05/06/07/14/29 checks plus the SD-C01-03 publication check on the host.

**Effect if approved.** P03 30/6 → 35/1 after A and V0-13 (AC-P03-12 remains until V0-12).

**Decision owner.** Project owner (the developer) — final decision authority.

### V0-12 Asset Explorer artifact identity (ASSET_EXPLORER_PROVENANCE; AC-P03-12; AC-P02-23)

**Exact canonical basis.** Genuine, security-patched Explorer container; no official image exists (source 02bebaa only).

**Alternatives.**

- Approve a VERITRACE-built image from the pinned source plus the audited P03.09 patch, with digest, rebuild comparison and GPL-3.0 notices
- Accept the native audited Explorer build as the artifact (no container)
- Request an official image from Compellio

**Recommended.** First option; it gives the exact-digest identity the criterion asks for while the source stays genuine. The patch must stay minimal and published with the image.

**Security and operational consequences.** Security: the patch must be minimal and reviewed; GPL-3.0 source obligations apply. Operational: one more image to rebuild-compare.

**Laboratory scope.** Laboratory.

**Production implications.** Production use needs the same provenance record.

**Required implementation changes.** Explorer build recipe and provenance record.

**Required acceptance tests.** Rebuild comparison, render of current and historical TAR as in P04.01/P04.02.02.

**Effect if approved.** AC-P03-12 and the Explorer part of AC-P02-23 can close.

**Decision owner.** Project owner (the developer) — final decision authority.

### V0-13 Compose host-publication design (SD-C01-03) (Codex D8)

**Exact canonical basis.** The canonical compose publishes loopback ports for services attached only to internal networks; Engine 29.9.3 silently does not publish them.

**Alternatives.**

- Verify on the approved Windows host after V0-11
- Revise the canonical compose to a dual-network access proxy (the P03.05 secure host access proxy design)
- Both

**Recommended.** Both: prepare the revision now (Codex-owned files) and verify the revised design on the Windows host.

**Security and operational consequences.** Security: avoids accidental exposure through ad-hoc port publishing. Operational: one proxy service to maintain.

**Laboratory scope.** Both Engines.

**Production implications.** Same topology for production deployment.

**Required implementation changes.** Canonical compose files (Codex-owned).

**Required acceptance tests.** Host publication and isolation checks on both Engines.

**Effect if approved.** Unblocks AC-P03-14/29 and the compose part of AC-P02-23.

**Decision owner.** Project owner (the developer) — final decision authority.

### V0-14 AC-P06-09 disposition (P06.01; P07.00 exception; CLAUDE.CORE.P06)

**Exact canonical basis.** Close on an authoritative recipient procedure or an explicit publisher boundary … or an independently witnessed, authorized evaluation of a representative export.

**Alternatives.**

- Authorize sending the existing Axon clarification draft (questions 1–4 and 8)
- Authorize the witnessed assessment protocol with an authorized test export
- Formally carry AC-P06-09 to P39 under the P07.00 exception and accept V0.0 closure with P06 at 31/32
- Combination

**Recommended.** Authorize the inquiry now (lowest cost) and, if no attributable answer arrives before the V0.0 decision date, carry AC-P06-09 to P39 explicitly. Absence of documentation is not recorded as absence of capability.

**Security and operational consequences.** Security: no data is shared with the vendor beyond the drafted questions. Operational: an answer may arrive after the deadline.

**Laboratory scope.** Not applicable.

**Production implications.** Comparative claims stay limited (no superiority or equivalence claim).

**Required implementation changes.** None until evidence arrives.

**Required acceptance tests.** As in P06_INDEPENDENT_WITNESSED_ASSESSMENT_PROTOCOL.md.

**Effect if approved.** P06 stays 31/1 until an answer or witnessed result exists; V0.0 closure becomes conditional on the carry-forward.

**Decision owner.** Project owner (the developer) — final decision authority.

### V0-15 P09 acceptance identifiers and policy-dependent thresholds (new; F02 notes no AC-P09 identifiers)

**Exact canonical basis.** Roadmap P09: "Observable acceptance and evidence obligations"; DoD requires review against "exact requirement, capability, scenario and corresponding P09 contracts".

**Alternatives.**

- Use the 465 stable BS-* scenario identifiers as the acceptance units plus a small AC-P09-NN set for phase-level checks; PD-dependent thresholds are bound at the owning phase and marked PARAMETER_PENDING
- Mint new acceptance identifiers per story
- Wait until all PD decisions are made

**Recommended.** First option. It reuses approved identifiers, keeps denominators exact (63/104/465) and removes PD-01..08 from the V0.0 critical path.

**Security and operational consequences.** Security: none. Operational: a single identifier space for tests and evidence.

**Laboratory scope.** Not applicable.

**Production implications.** Same identifiers carry into P35-P38 evidence.

**Required implementation changes.** P09 acceptance record built from P09_ACCEPTANCE_BASELINE.json.

**Required acceptance tests.** Regenerate P09_ACCEPTANCE_BASELINE.json and compare; every scenario mapped.

**Effect if approved.** P09 can be accepted once P04 closes, without the policy decisions of Part A.

**Decision owner.** Project owner (the developer) — final decision authority.

### V0-16 P10 provisioning, CI and integration line (new)

**Exact canonical basis.** Roadmap P10: "Reproducible repository, CI and development setup". README: no direct development on main; merges need explicit approval.

**Alternatives.**

- Approve (i) a hash-verified wheelhouse and npm cache or allowlisted package egress for CI, (ii) adoption of the two inert CI candidates after action pinning, (iii) a named integration line for P11+ product code
- Keep per-branch manual reproduction

**Recommended.** First option. Without (i), 9 of 11 suites cannot run anywhere offline; without (iii) the five divergent product branches have no reproducible combined build.

**Security and operational consequences.** Security: CI must use hash-locked installs and pinned actions; no secrets needed. Operational: someone must own the runner and the wheelhouse refresh.

**Laboratory scope.** CI runner without Compellio services.

**Production implications.** Same pipeline gates P11+.

**Required implementation changes.** Install the two CI candidates under .github/workflows after coordination; publish the wheelhouse.

**Required acceptance tests.** foundation-qualification and entry-points candidates green; two-run reproducibility of each suite.

**Effect if approved.** P10 can be accepted after the candidates run green on the approved runner.

**Decision owner.** Project owner (the developer) — final decision authority.


## Part A — policy decisions

### DR-01 Identity and authority (PD-01)

**Exact canonical requirement.** PD-01 Identity and service enrollment policies — "Choose identity provider and supported interaction profiles, record token ages and revocation propagation bounds, and test revocation with tenant and worker contexts." Owning phases P12/P13.

**Sources.** B:docs/product/PRODUCT_SPECIFICATION.md (design-decision table); B:docs/product/BLOCKED_STORIES_REGISTER.json PD-01

**Blocks.** US-M01-001 (issue session), US-M01-002 (enroll and revoke a scoped service identity), US-M02-002

**Alternatives.**

- A. External OIDC identity provider for all principals; stateless signed access tokens with short lifetime and introspection.
- B. VERITRACE-internal identity: hashed credentials and opaque server-side sessions with expiry and revocation (the model the MEC03+ product implements in the laboratory).
- C. Hybrid: keep B's opaque server-side session and authorization model as the enforcement point; add an OIDC federation adapter for human sign-in in production; workers and collectors use separately enrolled service principals with tenant-scoped grants.

**Recommended.** C. Opaque server-side sessions make revocation effective on the next request, which is directly testable; federation adds enterprise sign-in without moving authorization out of VERITRACE. Token ages and the propagation bound are owner-set parameters recorded before P12 tests; this register does not choose the numbers.

**Security consequences.** Server-side revocation removes the stateless-token revocation window. Service principals keep collector and integration actions attributable after rotation. An external IdP adds a trust dependency (issuer keys, MFA policy) that must be pinned per tenant.

**Operational consequences.** An IdP integration and its outage mode (existing sessions continue, new sign-ins fail closed) must be operated; service credentials need rotation runbooks.

**Laboratory scope.** Laboratory principals with generated credentials (mode 0600), loopback only, labelled LAB_ONLY; no IdP.

**Production implications.** IdP selection, MFA and recovery policy, per-tenant issuer pinning, service-credential custody (links DR-04).

**Required implementation changes.** P12 OIDC adapter behind the existing session issuer; P13 service-principal enrollment and grant model; revocation propagation instrumentation.

**Required acceptance tests.** BS-M01-001-* and BS-M01-002-* scenarios; BB-12; revoke a human session and a worker credential and observe denial on the next request in tenant and worker contexts; expired and suspended principals denied; cross-tenant access returns the uniform 404.

**Decision owner.** Project owner (the developer) — final decision authority. On V0.0 critical path: no (under V0-15).

### DR-02 Receipt attestation (PD-02 (receipt-attestation part))

**Exact canonical requirement.** PD-02 Retention and controlled disclosures — "Approve retention/hold rules, custody disclosure and package access scope per class, including what can be recalled and how external copies are handled. Exercise hold, expiry and controlled restore." Owning phases P18/P21/P35. Receipt attestation is not a separate canonical PD: the P08 register binds US-M11-002 "Attest actual receipt separately from authorized transfer" to PD-02.

**Sources.** B:docs/product/PRODUCT_SPECIFICATION.md; B:docs/product/BLOCKED_STORIES_REGISTER.json PD-02; M5:docs/reports/MEC05_DEVELOPER_DECISION_REGISTER.md (CC-3 recording is not receipt attestation); F3:docs/cloud/package-f/f03/F03_MEC05_INTEGRATION_REQUIREMENTS.md (receipt UNKNOWN until PD-02)

**Blocks.** US-M11-002 directly; PD-02 also blocks US-M02-002, US-M03-002, US-M08-001..003, US-M17-004, US-M23-002, US-M23-003

**Alternatives.**

- A. Recipient recording only: the named executor records the handover (current MEC05 laboratory behaviour). No cryptographic acknowledgement.
- B. Recipient-signed acknowledgement: the recipient signs the exact handover record digest with an enrolled recipient key; the custodian's transfer record and the acknowledgement stay separate records.
- C. B plus anchoring: the acknowledgement digest is also committed through the Registry gateway, giving an independently checkable time bound.

**Recommended.** B now as the target contract, C optional per disclosure class. Until DR-04 (PD-04) fixes key custody, receipt stays UNKNOWN and is never shown as complete — the rule F03 already applies.

**Security consequences.** A cannot prove the recipient received the exact bytes; B binds identity and content but depends on recipient key custody; C adds non-repudiable timing at the cost of a chain write per receipt.

**Operational consequences.** B needs recipient key enrollment and revocation (DR-04); C adds Registry load and inherits Registry defects D-REG-01..03, so it must go through the serialized gateway.

**Laboratory scope.** Synthetic recipients with laboratory keys labelled LAB_ONLY_NOT_PD04.

**Production implications.** Disclosure classes, recall rules for external copies and legal review of acknowledgement wording.

**Required implementation changes.** Separate ENT receipt-attestation record; signing purpose string for acknowledgements; verifier rule for acknowledgement validity; UI state RECEIPT_ATTESTED vs RECORDED.

**Required acceptance tests.** US-M11-002 scenarios; tampered acknowledgement INVALID; acknowledgement by a non-recipient UNTRUSTED; transfer without acknowledgement shows RECORDED/UNKNOWN, never ATTESTED; cross-tenant acknowledgement rejected.

**Decision owner.** Project owner (the developer) — final decision authority. On V0.0 critical path: no (under V0-15).

### DR-03 Collector enrollment (PD-03)

**Exact canonical requirement.** PD-03 Source protocol profiles — "Specify supported collector transports and source capabilities, enroll stable source/stream keys, and prove sequence, epoch, heartbeat, buffering and scope assumptions in fixtures." Owning phases P14/P15/P26.

**Sources.** B:docs/product/PRODUCT_SPECIFICATION.md; B:docs/product/BLOCKED_STORIES_REGISTER.json PD-03; L:product/docs/ENTITY_COVERAGE.md (ENT-COLLECTOR deferred)

**Blocks.** US-M05-001 (enroll a collector with exact source and stream scope), US-M05-002, US-M05-003, US-M14-002, US-M14-003

**Alternatives.**

- A. Authenticated push collectors: per-collector enrollment with an approval record, a collector signing key and mutually authenticated transport; each submission carries source, stream, epoch and sequence.
- B. Agentless pull or forwarded logs: source identity derived from transport only.
- C. Both, as declared source profiles, with B labelled a lower-assurance class whose gap detection is INDETERMINATE where sequence is absent.

**Recommended.** C, with A as the default enrollment profile. Only profiles that carry sequence and epoch can support missing-evidence claims (P26); B stays usable but cannot produce completeness claims.

**Security consequences.** A gives attributable, replay-resistant submissions; B cannot distinguish a dropped record from a quiet source.

**Operational consequences.** A requires key distribution to collectors and rotation (DR-04); C requires per-profile documentation and fixtures.

**Laboratory scope.** Synthetic collectors and fixture streams only.

**Production implications.** Supported transport list, heartbeat and buffering bounds per profile, enrollment approval by organization administrator.

**Required implementation changes.** ENT-COLLECTOR and its relations (ENT-SOURCE, ENT-STREAM, ENT-KEYREF, ENT-APPROVAL); profile registry; sequence/epoch admission checks.

**Required acceptance tests.** US-M05-* and US-M14-002/003 scenarios; unenrolled collector rejected; out-of-scope stream rejected; replayed sequence detected; gap fixtures produce the declared outcome per profile.

**Decision owner.** Project owner (the developer) — final decision authority. On V0.0 critical path: no (under V0-15).

### DR-04 Key custody, validity, trusted time, rotation and revocation (PD-04)

**Exact canonical requirement.** PD-04 Local signature and verifier trust distribution — "Freeze accepted manifest/package and key/checkpoint policy versions and separately trusted distribution, rotation and historical compatibility tests." Owning phases P16/P24. Key custody and trusted signing time are not named in the PD-04 text; they enter through OD-K-9 (Package C) and the MEC04.01 block on key validity periods.

**Sources.** B:docs/product/PRODUCT_SPECIFICATION.md; PC:docs/cloud/package-c/C03_INTEGRATION_HANDOFF.md (OD-K-9); L:docs/progress/ENGINEERING_LEDGER.md (key validity BLOCKED on PD-04); M5:docs/reports/MEC05_ENGINEERING_REPORT.md (custody records unsigned)

**Blocks.** US-M07-001..003, US-M22-001..005, US-M23-002, US-M23-003; product key validity periods; signed custody records

**Alternatives.**

- Custody: A. software keys in protected files (current laboratory); B. non-exportable keys in an HSM or managed KMS; C. B for signing keys, A only for laboratory profiles.
- Trusted time: a. RFC 3161 timestamp authority; b. Registry/chain anchoring of the signature digest; c. both, with anchoring required for evidence and TSA optional.
- Distribution: versioned signed trust bundle delivered out of band, with rotation by overlapping validity and a signed revocation list carrying effective times.

**Recommended.** C + c + signed trust bundle. A signature by a later-revoked or expired key verifies only if its digest was anchored before the revocation or expiry time under the confirmation policy of DR-11; otherwise INDETERMINATE (the existing OD-K-9 prototype rule). Laboratory keys stay labelled LAB_ONLY_NOT_PD04.

**Security consequences.** Non-exportable keys prevent silent key copying; anchoring gives a time bound that an administrator cannot back-date; the revocation list must itself be signed and versioned to avoid rollback.

**Operational consequences.** HSM/KMS cost and availability; key ceremonies; trust-bundle publication and verifier update cadence.

**Laboratory scope.** Ephemeral laboratory signers; no production key material in Git (the P10 foundation scan reports zero hits on the baseline).

**Production implications.** KMS/HSM choice, rotation period, revocation authority and separation of duties for key administration.

**Required implementation changes.** Key lifecycle states with effective times; trust-bundle format v1 and verifier support; producer must check key state before signing (open MEC04.01 finding); custody record signing (MEC05).

**Required acceptance tests.** Historical-compatibility vectors across a rotation; revoked-before-anchor INVALID/UNTRUSTED, anchored-before-revocation VALID, unanchored INDETERMINATE; tampered trust bundle rejected; rollback to an older bundle detected.

**Decision owner.** Project owner (the developer) — final decision authority. On V0.0 critical path: no (under V0-15).

### DR-05 Retention and recovery targets (PD-02 (retention part) + PD-05)

**Exact canonical requirement.** PD-02 — "Approve retention/hold rules … Exercise hold, expiry and controlled restore." (P18/P21/P35). PD-05 Workload, service and recovery targets — "Preregister cooperating system envelope, isolation load, quotas, response budgets, RTO and RPO. Measure exact stack, combined outage and sustained operation." (P35/P36/P37).

**Sources.** B:docs/product/PRODUCT_SPECIFICATION.md; B:docs/reports/P03.05_ENGINEERING_REPORT.md (laboratory recovery prerequisites)

**Blocks.** PD-05: US-M24-005, US-M24-006; PD-02 retention: see DR-02; REG06.1 sizing envelope (V0-05) is a laboratory instance of the same envelope question

**Alternatives.**

- A. Owner sets numeric RTO/RPO and retention periods now, before measurement.
- B. Owner approves structural rules now and numeric targets after P37 measurement: legal hold overrides expiry; payload deletion never removes the on-chain commitment or its custody record; acknowledged evidence and write intents have RPO = 0 (durable before acknowledgement).
- C. Defer everything to P35–P37.

**Recommended.** B. The structural rules follow from existing contracts (durable outbox, acknowledged-means-stored) and can be tested now; numbers without measurement would be unsupported service-level claims, which PD-08 forbids.

**Security consequences.** RPO = 0 for acknowledged evidence protects custody continuity; retention deletion must be authorized, audited and must leave the commitment verifiable.

**Operational consequences.** Backups must be encrypted, application-consistent and restore-tested; the same prerequisites already gate the Windows laboratory storage recovery (independent encrypted destination, verified consistent backups and restores, owner approvals, CET window).

**Laboratory scope.** Laboratory recovery remains bound by the P03.05 prerequisites; no backup or restore was executed by this package.

**Production implications.** Retention classes per evidence class and jurisdiction; RTO/RPO per service tier after measurement.

**Required implementation changes.** Retention/hold engine (P18); restore runbook and drills (P37); RPO = 0 assertion in the intake and outbox tests.

**Required acceptance tests.** Hold blocks expiry; expiry deletes payload but commitment still verifies with payload MISSING; restore from backup reproduces evidence digests and audit chain; crash after acknowledgement loses nothing.

**Decision owner.** Project owner (the developer) — final decision authority. On V0.0 critical path: no (under V0-15).

### DR-06 Model policy (PD-06)

**Exact canonical requirement.** PD-06 Separate model and model evaluation selection — "Compare approved ML, NLP and LLM approaches on their distinct held-out tasks. Capture calibration, drift, abstention and unsupported input thresholds for each use case." Owning phases P29/P30/P31/P36.

**Sources.** B:docs/product/PRODUCT_SPECIFICATION.md; B:docs/product/BLOCKED_STORIES_REGISTER.json PD-06

**Blocks.** US-M18-001..004, US-M19-001, US-M19-002, US-M20-001..003

**Alternatives.**

- A. Per-discipline selection on distinct held-out tasks (ML anomaly scoring, NLP extraction, LLM/RAG explanation), each with its own calibration, drift and abstention thresholds.
- B. One general model for all three uses.
- C. For the competition window, deterministic rules and extractive fallbacks only, with ML/NLP/LLM shown as research results.

**Recommended.** A. It is the only option consistent with AGENTS.md (keep ML, NLP and LLM distinct) and with the separate EXP-10/EXP-11 protocols. Abstention is mandatory and outputs remain non-authoritative under DR-10.

**Security consequences.** Per-use thresholds limit silent degradation; unsupported inputs must be refused, not scored.

**Operational consequences.** Three evaluation pipelines and drift monitors to maintain.

**Laboratory scope.** Synthetic and public datasets as registered in DATASET_REGISTER.json.

**Production implications.** Model approval record per use case with version pinning and re-evaluation triggers.

**Required implementation changes.** Model registry entries with calibration reference; abstention and unsupported-input outcomes in each API.

**Required acceptance tests.** EXP-10/EXP-11 held-out results per discipline; abstention on out-of-distribution fixtures; drift alarm on shifted fixture; no single model reused across disciplines without its own evaluation.

**Decision owner.** Project owner (the developer) — final decision authority. On V0.0 critical path: no (under V0-15).

### DR-07 Hosting policy (PD-07)

**Exact canonical requirement.** PD-07 Evidence retrieval and model processing permissions — "Approve tenant-sensitive retrieval scopes and model hosting/data processing by classification. Prove ACL prefilter, source recheck, cache isolation and review controls." Owning phases P31/P35.

**Sources.** B:docs/product/PRODUCT_SPECIFICATION.md; B:docs/product/FUNCTIONAL_MODULE_SPECIFICATION.md ("no default transfer of scoped data (PD-06/07)")

**Blocks.** US-M20-001..003

**Alternatives.**

- A. Self-hosted models only, for every classification.
- B. Third-party hosted models under a data-processing agreement for all classifications.
- C. Classification-tiered: evidence and confidential data processed only by self-hosted models; external hosting permitted only for public or synthetic inputs, by explicit tenant opt-in.

**Recommended.** C with default deny for external transfer, matching the existing "no default transfer of scoped data" contract.

**Security consequences.** Prevents evidence and private threat intelligence leaving the tenant boundary by default; ACL prefilter before retrieval prevents cross-tenant context in prompts.

**Operational consequences.** Self-hosted inference capacity for sensitive tiers; per-tenant configuration and audit of any external call.

**Laboratory scope.** Synthetic data only; external model calls disabled.

**Production implications.** Data-processing agreements and jurisdiction review for any external tier.

**Required implementation changes.** Classification label on every retrievable item; policy check before model dispatch; cache keyed by tenant and classification.

**Required acceptance tests.** Cross-tenant retrieval attempt returns nothing; confidential item routed only to local model; external dispatch refused without opt-in; cache isolation test across tenants.

**Decision owner.** Project owner (the developer) — final decision authority. On V0.0 critical path: no (under V0-15).

### DR-08 Gap and batch timing policy (PD-08)

**Exact canonical requirement.** PD-08 Gap and batch timing policies — "Preregister fixed comparison windows, delay quantiles, deadline and resource bounds by source/readiness cohort. Measure genuine confirmation distributions before admitting service-level claims." Owning phases P17/P23/P26/P36/P37.

**Sources.** B:docs/product/PRODUCT_SPECIFICATION.md; PC:docs/cloud/package-c/C03_INTEGRATION_HANDOFF.md (OD-J-1, OD-J-7)

**Blocks.** US-M07-004..006, US-M12-005, US-M12-006, US-M14-002..004

**Alternatives.**

- A. Per-item anchoring, no batching (the current single-TAR product scope).
- B. Deadline-bounded Merkle batching using the Package C rent-or-buy rule (recorded as not proven optimal).
- C. Fixed-interval batching.

**Recommended.** A until genuine confirmation-time and cost distributions are measured (EXP-04/EXP-12), then preregister B's parameters. No latency or cost claim before measurement.

**Security consequences.** Batching widens the window in which evidence is acknowledged but not anchored; per-item anchoring narrows it at higher cost.

**Operational consequences.** A multiplies Registry writes, which must stay serialized because of D-REG-03.

**Laboratory scope.** Single-TAR anchoring on the local chain; simulated batching only.

**Production implications.** Batch deadline, size and partition policy after measurement.

**Required implementation changes.** None for A; for B the OD-J decisions and a durable batch outbox.

**Required acceptance tests.** Preregistered comparison windows; deadline met under the measured service-time quantile; partial batch sealed or held per OD-J-6.

**Decision owner.** Project owner (the developer) — final decision authority. On V0.0 critical path: no (under V0-15).

### DR-09 Mathematical and detection policy obligations (Package C open decisions; detection rule catalog)

**Exact canonical requirement.** Canonical models: TRUST_INTELLIGENCE_MATHEMATICAL_MODEL.md, MISSING_EVIDENCE_DETECTION_MODEL.md, ADAPTIVE_MERKLE_BATCHING_MODEL.md, EVIDENCE_PROVENANCE_GRAPH_MODEL.md. Open interpretations (none approved): C01 OD-JCS-1, OD-MERKLE-1, OD-MERKLE-2, OD-ED-1, OD-CHAIN-1; C02 OD-G-1..6, OD-H-1..9, OD-X-1 and SD-C02-1..3; C03 OD-I-1..8, OD-J-1..7, OD-K-1..9; cross-cutting C01-07 and C01-17. Detection: no approved VERITRACE detection rule catalog exists; EXP-08 harness rules are placeholders.

**Sources.** PC:docs/cloud/package-c/PACKAGE_C_CUMULATIVE_HANDOFF.md §6; PC:docs/cloud/package-c/C03_INTEGRATION_HANDOFF.md §6; D1:docs/cloud/package-d/d01/D01_THREATS_TO_VALIDITY.md (TV-C3)

**Blocks.** P17, P20, P24, P26, P32 integration of the Package C engines; P25 detections; EXP-08

**Alternatives.**

- A. Approve all prototype assumptions en bloc for the laboratory.
- B. Decide each open interpretation individually with the evidence each one names.
- C. Approve now the decisions that only fix vocabulary or fail-closed precedence (OD-I-1, OD-I-2, OD-I-5, OD-I-6, OD-K-9 and the C01 encoding items), and defer the calibration-dependent ones (OD-I-3, OD-I-4, OD-I-7, OD-J-1, OD-J-7, OD-H thresholds) until labelled data or genuine measurements exist.

**Recommended.** C. The fail-closed items are testable now and unblock integration; calibration items would otherwise become unsupported numeric claims. Detection outputs remain labelled as harness rules until a versioned rule catalog is approved for P25.

**Security consequences.** Noncompensatory precedence (INVALID > UNTRUSTED > CONFLICTING > INDETERMINATE > UNAVAILABLE > MISSING) prevents a good score from masking a failed proof.

**Operational consequences.** Each approved OD becomes a versioned contract that engines and UI must follow.

**Laboratory scope.** Package C prototypes run on synthetic inputs only.

**Production implications.** Calibrated reliability and risk scales require labelled adjudication data.

**Required implementation changes.** Approved ODs copied into canonical model documents with version identifiers; engine enum alignment.

**Required acceptance tests.** Package C property tests extended to approved rules; precedence table test; INDETERMINATE completeness when no trusted end boundary exists.

**Decision owner.** Project owner (the developer) — final decision authority. On V0.0 critical path: no (under V0-15).

### DR-10 OD-I-8 Engine I input contract for genuine AI observations (OD-I-8)

**Exact canonical requirement.** OD-I-8 (C03, sources EXP-10/EXP-11): "How labelled ML / NLP / LLM outputs may inform analysts"; prototype assumption "recorded with no authority over I, A, C or R; LLM numeric confidence refused"; required evidence "approved model-input contract". The reference Engine I rejects any non-synthetic model input.

**Sources.** PC:docs/cloud/package-c/C03_INTEGRATION_HANDOFF.md §6; F2:docs/cloud/package-f/f02/F02_OD_I_8_DECISION_REQUEST.md

**Blocks.** P32 full integration of genuine AI outputs (F02 acceptance matrix)

**Alternatives.**

- A. Keep the refusal: genuine AI results never enter ENT-TRUST and are shown only beside the trust vector.
- B. Recorded observation input: Engine I accepts non-synthetic inputs with the mandatory provenance fields, authority none, excluded from I, A, C, R, Q and U computation (new Engine I version).
- C. Separate observation channel: a new ENT-TRUST field listing AI result digests, outside the model inputs (schema change).

**Recommended.** A now, B as the P32 target once F01 ships the new Engine I version with the five invariants tested. B makes AI context reproducible inside the snapshot without compensation; A carries no risk while Engine I is unchanged.

**Security consequences.** All options must keep: unchanged trust output with and without AI inputs, AI never lifts a failed proof, no aggregate score, tenant match, no relabelling.

**Operational consequences.** B needs an Engine I release and migration of stored snapshots' input_digest semantics.

**Laboratory scope.** Synthetic model inputs only (current behaviour).

**Production implications.** Model governance record per AI result (DR-06) before any genuine observation is recorded.

**Required implementation changes.** B: Engine I input schema and version; F02 boundary updated only where the decision states.

**Required acceptance tests.** The F02 9 boundary tests; property test extended to GENUINE_OBSERVATION; replay test of input_digest; unknown resultDigest refused.

**Decision owner.** Project owner (the developer) — final decision authority. On V0.0 critical path: no (under V0-15).

### DR-11 Production confirmation policy (Q11 (P02) — no PD)

**Exact canonical requirement.** P02 open question Q11 — "Local-first decision recorded. Testnet provenance, retention and confirmation policy remain optional follow-up." The laboratory rule LAB_ANVIL_INCLUSION is restricted to chain 31337; no production confirmation policy exists.

**Sources.** B:docs/governance/P02.00_ARCHITECTURAL_DECISIONS.md (Q11); B:docs/product/BLOCKED_STORIES_REGISTER.json Q11; L:docs/progress/BLOCKERS.md and docs/handoff/MEC04_CODEX_LOCAL_HANDOFF.md (LAB_ANVIL_INCLUSION)

**Blocks.** US-M12-007, US-M22-005; DR-04 anchored-time rule; PD-08 measurements

**Alternatives.**

- A. Fixed confirmation depth k per network, with block-hash recheck at verification time.
- B. Finality-based: require the network's finalized checkpoint where the network exposes one; fall back to A otherwise.
- C. Delegate to the Compellio production network's operator policy (unknown today).

**Recommended.** B, with A as the fallback and k chosen per network from measured reorganization data, plus a mandatory recheck of the containing block hash during independent verification. The production network itself (testnet, mainnet or a Compellio-operated chain) is part of this decision and is not determined by any canonical record.

**Security consequences.** Inclusion on a local dev chain proves nothing about finality; the verifier must not trust the producer's block choice (an open MEC03 finding).

**Operational consequences.** Confirmation latency feeds PD-08 batch deadlines and user-visible pending states.

**Laboratory scope.** LAB_ANVIL_INCLUSION on chain 31337 only, always labelled.

**Production implications.** Network selection, finality source, reorg handling and confirmation-time measurement.

**Required implementation changes.** Per-network confirmation policy object in trust configuration; verifier recheck of block hash; PENDING_CONFIRMATION state.

**Required acceptance tests.** Reorg simulation reverts an unconfirmed anchor to PENDING; finalized anchor stays VERIFIED; producer-supplied block ignored by the verifier; wrong-network fingerprint rejected (X02).

**Decision owner.** Project owner (the developer) — final decision authority. On V0.0 critical path: no (under V0-15).
