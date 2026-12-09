# VERITRACE — CODEX.PHASE.COMPLETION (from the verified branch state)

You are Codex Local, the sole cumulative integration owner of VERITRACE (owner: Hata Zeka). Your job is to
**complete every phase obligation that belongs to Codex**, problem by problem, on the real code. Do not run
another general audit. Do not repeat completed work. For each item, follow this loop:

reproduce → locate file/function/line → root cause → fix → targeted test → affected regression → evidence (before/after + SHA256SUMS) → publish (no force) → next item.

If a fix fails, return to the root cause. Do not stop after diagnosing a problem. Do not weaken tests or
security controls to make them pass.

Deadline for the competition candidate: **Sunday 13 December 2026, 23:59 CET**. Priorities A–D come first.

---

## 0. Verified state (9 December 2026, 21:45 CET; verify again before you start)

| Item | Verified fact |
|---|---|
| Cumulative branch | `integration/veritrace-total-remediation` @ `807cd4a1d1b17bf7e47435aa7905becbf0952134`, product tree `6526a0e3b79166655f2aa2267fc02f04188bd387` |
| Migration head | `0015_shared_api_request_quota.sql` (0013 vault encryption status, Cloud; 0014 shared login accounting; 0015 shared API quota). The next free number is **0016**. Never renumber or rewrite an applied migration. |
| Cloud branch | `feature/veritrace-cloud-phases` @ `351bb431067cb1ea4abe450d185c4e8939570d97`. It already contains `807cd4a` as a merge, and the merge is clean. 12 non-merge commits, 74 files, 14 new routes, **no migrations**. |
| Cloud results on that head | Product suite 641/641 in both vault profiles; e2e 42/42 with encryption on; F05 run E: 1,457 cases, 1,442 PASS, 0 FAIL, 14 BLOCKED, 1 NOT_VERIFIED. **These belong to the Cloud head, not to the cumulative branch.** |
| F04 companion suite (`feature/veritrace-security-hardening@8dd8114`, `security/f04`) | **40/44 on `e72b501` and on `807cd4a`**, and 44/44 on `8907e45`. That gives F05 control SC-20 = FAIL (a control-level result in `summary.json`, outside the 1,457 cases). |
| F01 mathematical corrections | `feature/veritrace-f01-mathematical-engine@619639d` (commit `beb67c0`: engines B/E/F corrected, Engine K O1/O2/K-01). They were made in `prototypes/mathematical-engines/**`, which does **not** exist in the cumulative branch. The product uses its own copy, `product/src/veritrace_math`. **F01 is not integrated into the product.** |
| F02 AI branches | `f02-ai-integration@fa9b4ca` and `f02-resource-safety@6254925` are not ancestors of the cumulative branch; 25/114 and 31/130 of their product files still differ. Integration is partial and must be verified file by file. |
| AUTH-01 | 2 conditionally granted, 0 consumed. Registry and Anvil are stopped. Preflight was not run. C6 is unauthorized. |

Read these in the Cloud branch:

- `docs/handoff/CLOUD_PHASES_INTEGRATION_INVENTORY.md` and `.json`
- `docs/problems/CLOUD_PROBLEM_REGISTER.json` (PRB-CL-01..25)
- `docs/handoff/CODEX_TLP_RED_CONTRACT_PROPOSAL.md`
- `docs/evidence/CLOUD_PHASES/**`
- `docs/evidence/F05_INTEGRATED_RUN/E-cloud-5cb6b0d/`

Also read the Part 1 checkpoint `checkpoint-e72b501` (NEW-P1-10/11/12).

## 1. Ownership (do not cross it)

**Codex owns:**

- cumulative integration and publication;
- migrations;
- identity, shared login and API accounting (`quota.py`, Envelope);
- the React console (P33);
- ML/NLP/LLM (P29–P31);
- F01 and Engine I (P16, P17, P24, P32);
- deployment, TLS, containers and CI (P10, P35);
- performance and recovery (P37);
- AUTH-01 and every genuine service operation (P04, P22–P24, P28 C4, P40 C1).

**Cloud owns** (integrate it; do not rewrite it):

- `veritrace/storage.py` and `vt_mec06/vault_io.py` (P18);
- the SOC/CTI/BCBCTI modules added in PRB-CL-01..24;
- the EXP-05 scripts and results;
- F05 runs on the frozen candidate.

If a Cloud file needs to change, record the exact reason and the change in the handoff.

**Owner decisions:** see §6. Prepare the exact decision text. Do not decide on the owner's behalf.

---

## Priority A — F04 back to 44/44 (PRB-CL-25 = NEW-P1-10/11/12; P12, P35)

The four failing tests (reproduce them on `807cd4a` first):

1. `tests/test_f04_db_qualification.py::test_every_security_definer_function_is_pinned_and_schema_qualified`
   reports `('login_accounting_begin', 'recent')`.
   - In migration 0014, `recent` is a PL/pgSQL **variable** (`SELECT failures INTO recent`).
   - Establish whether this is a checker false positive.
   - If it is, correct the checker so that it recognises declared PL/pgSQL variables, and add a negative test
     showing that a genuinely unqualified relation is still caught.
   - Check `login_accounting_finish` the same way.
   - If any genuine violation exists, fix it in migration **0016**.
2. `tests/test_f04_db_qualification.py::test_every_vt_table_forces_rls_and_every_policy_is_tenant_bound`
   reports `table without any policy: login_accounting`.
   - The table holds pre-authentication accounting. The application role has no grants, and access is only
     through SECURITY DEFINER functions.
   - Do **not** invent a tenant policy built on an untrusted tenant identifier.
   - Do **not** grant anything broad.
   - Prepare a narrow, recorded exception for owner decision (§6). It must be deny-all for `veritrace_app`,
     definer functions only, and hold no tenant data.
   - Add a test that verifies exactly those properties, so the exception cannot widen silently.
   - Until the owner decides, this test stays FAIL and is reported as such.
3. `tests/test_f04_api_auth.py::test_throttle_state_is_bounded_and_expires` and
4. `tests/test_f04_api_auth.py::test_throttle_inflight_counts_against_limit`
   - Both import the removed in-memory `_Throttle`.
   - Port them to behavioural tests of the PostgreSQL accounting, preserving the same guarantees: the
     65,536-identity bound, expiry after the window, 4 concurrent scrypt slots, and the in-flight attempt counted
     against the limit.
   - Run them across two API processes.
   - Do not delete either property.

**Done when:** F04 shows 44/44 (or 43/44 with only item 2 waiting on the owner decision, stated explicitly), the
full product suite passes, and the CVE-2026-120154 case still passes.

## Priority B — integrate the Cloud work (P18, P25, P26, P27, P28)

Integrate from `feature/veritrace-cloud-phases@351bb43`. Do it semantically, following the inventory, not as
a blind merge (the Cloud branch already contains `807cd4a`).

- **P18 (PRB-CL-24).** Also available alone, on top of `807cd4a`: branch `feature/veritrace-p18-post-c0` @ `b03e20b`
  (product tree `5d339601…`, suite 613/613 in both vault profiles, F04 40/44 with the same 4 pre-existing failures).
  - What to integrate: staging files are sealed with a per-upload key held in memory (`vault_crypt.StagingSealer`).
  - What to verify:
    - both paths (HTTP intake and collector/derived);
    - abort;
    - an interrupted publication (no plaintext and no partial `.enc` left behind);
    - a process killed during upload, in which case the staging bytes are unrecoverable by design and removed by
      the sweep;
    - both vault profiles;
    - the historical package still verifies.
  - Do not claim that interrupted uploads are recoverable.
  - Run Codex's own reproduction `docs/evidence/C0_LOCAL_VALIDATION/p18_staging_observation.py`: it must now fail
    at its first observation.
  - `LAB_ONLY_NOT_PD04` stays.
- **P25 (PRB-CL-01..07, 19, 20).**
  - Alert lifecycle, alert and event lists, alert actions and windowed evaluation.
  - Handoff recipient: the principal UUID of an eligible custody actor, distinct from the requester. The
    recipient cannot decide its own release.
  - The new route `POST /api/v1/incidents/{id}/handoffs/{handoff}/custody-proposals` (current custody holder,
    `Idempotency-Key`).
  - An approved handoff never becomes a completed transfer automatically. MEC05 requires a separate custodian
    and the recipient's acceptance.
- **P27 (PRB-CL-08..11, 16, 17, 18).**
  - Activation and matching.
  - The collection audience applies to matches, retrospective correlation (`withheld`) and every derived view.
  - CAP-17-03 grants with no self-approval and immediate revocation.
  - TLP:RED stays **BLOCKED** until the owner decides on the contract.
- **P28 (PRB-CL-12, 13, 21).**
  - Read-only status, manifest and content-addressed artifact checks.
  - The artifact result stays separate from the outer TAR/chain verification.
  - Keep the historical genuine 404 observation. Do not fabricate a genuine readback.
- **P26 (PRB-CL-14, 15, 22).**
  - Integrate the pilot, the sensitivity analysis (2,160 runs) and requirements R1–R8 unchanged, including the
    unfavourable findings. PD-08 stays open.
- **PRB-CL-23.**
  - Review the test change (drop before and after; assertions unchanged).
  - Confirm that it does not weaken the migration-safety check.

**Done when:**

- the full suite passes on the integrated candidate in both vault profiles;
- e2e passes (42 steps, with `--registry-control`);
- every PRB-CL item has a disposition in the cumulative register, without double-counting against the original
  32 problems;
- the API contract digest is regenerated.

## Priority C — P33 console for the integrated contracts

- Handoff form: `recipient` = the principal UUID of an eligible custody actor. Hide "Review custody handoff" when
  the session principal is the handoff recipient (the server answers 403 `SELF_APPROVAL_PROHIBITED`). Show
  `handoffs[].custody`.
- Bind, with explicit unavailable and blocked states and no fabricated data:
  - the event list;
  - the alert list and actions;
  - CTI activation and matches (audience-filtered by the server);
  - audience grants;
  - BCBCTI reconciliation (`artifact`, `BLOCKED`);
  - `activation: {outcome: BLOCKED}` for TLP:RED.
- Run TypeScript, Vite, ESLint (0/0), Vitest, Playwright and axe. Keep the existing 661 cases.

## Priority D — freeze the competition candidate and AUTH-01 (P34, P22–P24, P40)

1. After A–C, freeze one exact commit (commit and product tree) and hand it to Cloud for the final F05 run.
2. AUTH-01 is scoped to `e72b501`. **Do not transfer it to the new candidate silently.** Restarting Registry and
   Anvil may trigger the restart restriction. Prepare the exact owner question:
   - may the authorization move to the frozen commit;
   - may the services be started.

   Run nothing until the answer arrives.
3. If authorized:
   - Run `scripts/competition_genuine_run.sh`, 1 TAR.
   - Record the sanitized D-05 record.
   - Get VERIFIED from `veritrace_verify`.
   - Keep the historical D-05 (block 2) evidence separate from the new run.

## Priority E — remaining Codex phases (continue after A–D; same loop)

| Phase | Concrete obligation on the code |
|---|---|
| P16, P17, P24, P32 | Port the F01 corrections (`beb67c0`) to `product/src/veritrace_math`. Engines B (numeric admission), E (proof bounds), F (signature) and K (O1/O2/K-01). Bring their tests `test_f01_engine_*` into the product suite. Do not bring in the rejected numerical experiment (`experiments/shortest_roundtrip_admission.py`). OD-JCS-1 and OD-I-8 stay open. The historical package must verify. |
| P29 | Evidence-bound ML availability. Mandatory evidence binding. `MODEL_UNAVAILABLE` stays explicit. |
| P30 | Durable NLP: a vault-backed queue, admission, child-worker lease, heartbeat and cancellation, transactional completion, restart recovery, review. Product-level R7 and RL-08 across two processes. Reuse the F02 components; do not rebuild them. Verify the 25 and 31 files that still differ from the F02 branches. |
| P31 | LLM/RAG remains RESEARCH until PD-06 and PD-07. Unsupported operations stay disabled. |
| P12, P13 | SC-02 session expiry and revocation cases. Generic M03 grants and approvals, if the contract exists. |
| P35 | TLS (SC-01), containers (SC-14), dependency lock/scan (SC-13), within the existing approvals. Key rotation (SC-17) waits for PD-04. |
| P37 | Load and recovery against limits. RPO/RTO wait for CR-11, so report the measurements without a verdict. |
| P10 | Reproducible CI outside the lab. PostgreSQL ≥ 16.16 (C5). |
| P11 | Clean install and upgrade 0001→0016 with reapplication. Every migration byte-identical to its published version. |

## 2. Constraints

- Do not modify `main` or the component branches. Publish without force only to `integration/veritrace-total-remediation`.
- No genuine Registry writes, STIX submissions or chain transactions outside AUTH-01 as authorized. C6 is unauthorized.
- Do not add up test inventories that overlap. Report each suite separately: collected, executed, passed,
  failed, skipped.
- Maintain at least 30 GiB free on C: after projected allocations, and 5 GiB of RAM. Do not delete or move
  artifacts without approval.
- Do not declare formal acceptance of a phase from laboratory tests. P01, P05, P07 and P08 are the only accepted
  phases, and 0 of 7 release gates have passed.

## 3. Owner decisions to prepare (exact text, with the safe default until decided)

1. **`vt.login_accounting`:** a narrow RLS exception (deny-all to the application role, definer functions only,
   no tenant data), or another design. Default: F04 item 2 stays FAIL and is reported.
2. **TLP:RED contract** (`permitted_use`, `source_authorization_*`) **and `audience_kind`**, which separates
   internal visibility from BCBCTI share audiences. Default: RED is BLOCKED, and no product share path exists.
3. **AUTH-01:** move it to the frozen commit, and allow the service start. Default: no genuine run.
4. Release, submission branch and repository access (D-03). Default: none.

## 4. Return at each checkpoint

`EXACT_COMMIT`, `PRODUCT_TREE`, `MIGRATION_HEAD`, `F04_BEFORE_AFTER`, `SC20_STATUS`,
`PRB_CL_01_25_DISPOSITIONS`, `NEW_P1_10_11_12_DISPOSITIONS`, `P18_INTEGRATED`, `P25_P28_INTEGRATED`,
`F01_PRODUCT_STATUS`, `NLP_R7_RL08`, `FRONTEND_RESULTS`, `BACKEND_RESULTS_PER_SUITE`, `API_CONTRACT_DIGEST`,
`FROZEN_CANDIDATE_FOR_F05`, `AUTH01_STATUS`, `OWNER_DECISIONS_PENDING`, `P01_P40_STATUS`, `NEXT_ACTION`.
