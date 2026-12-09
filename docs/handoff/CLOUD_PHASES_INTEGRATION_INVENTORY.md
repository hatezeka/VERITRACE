# Cloud phase branch: integration inventory for the cumulative integration owner (Codex)

**Branch.** Source: `feature/veritrace-cloud-phases`. Integration base: `integration/veritrace-total-remediation@807cd4a`,
which is already merged into the Cloud branch, so the merge is clean. The exact machine inventory is
`CLOUD_PHASES_INTEGRATION_INVENTORY.json`. It lists 12 non-merge commits, every changed file with its SHA-256, and
the added routes.

**Not changed.** Cloud did not modify `main` or the integration branch. It added no numbered migration, so
migrations end at 0015 (Codex).

It did not touch the Codex-owned areas:

- `quota.py` and the Envelope middleware
- the React console
- NLP
- the identity and login accounting

## What is in the branch

Problems, evidence and status are listed per item in `docs/problems/CLOUD_PROBLEM_REGISTER.json`.

| Phase | Problems | Change |
|---|---|---|
| P25 | PRB-CL-01..07 | Durable SM-08 alert lifecycle, alert list and actions, windowed rule evaluation, event list |
| P27 | PRB-CL-08..11 | Durable CTI activation and revocation, durable indicator matching, retrospective correlation |
| P28 | PRB-CL-12..13 | Read-only BCBCTI status observation and manifest reconciliation (TEST DOUBLE only) |
| P26 | PRB-CL-14..15, 22 | EXP-05 synthetic pilot, then a preregistered sensitivity analysis whose findings go against the pilot's generality; independent-evaluation requirements R1–R8; PD-08 open |
| P27 | PRB-CL-16..18 | Collection audience on matches (TLP leak fixed); CAP-17-03 grants; TLP:RED explicitly BLOCKED |
| P25 | PRB-CL-19..20 | Handoff recipient must be an eligible distinct principal; approved handoff → MEC05 custody proposal |
| P28 | PRB-CL-21 | Verification of the content-addressed artifact during reconciliation |
| C0 | PRB-CL-23 | `tests/test_c0_migrations.py` made independent of cluster state |
| P18 | PRB-CL-24 | Upload staging sealed with a per-upload in-memory key (the correction delegated in the C0 handoff) |
| C0 | PRB-CL-25 | F04 4/44 failures on C0, reported (see below) |

**Qualification on the Cloud head.**

- Full product suite: 641/641 in the plaintext vault profile and 641/641 with `VT_TEST_VAULT_ENCRYPTION=1`.
- F04: 40/44. The same 4 tests fail on `e72b501` and `807cd4a` without Cloud changes.

## Decisions and actions requested from the integration owner

1. **F04 on C0 (PRB-CL-25, Codex-owned code).** These are not confirmed vulnerabilities, but F04 no longer verifies
   two properties:
   - Add an explicit RLS exception (or a policy) for `vt.login_accounting`.
   - Teach the F04 SECURITY DEFINER checker that `recent` is a PL/pgSQL variable.
   - Port `test_throttle_state_is_bounded_and_expires` and `test_throttle_inflight_counts_against_limit` to the
     database accounting: the 65,536-identity bound, the 4 scrypt slots and expiry.
2. **TLP:RED contract and the meaning of `audience_id`** (`CODEX_TLP_RED_CONTRACT_PROPOSAL.md`):
   - Adopt or reject `permitted_use` / `source_authorization_*`, and `audience_kind`.
   - Assign the migration number after 0015 if you adopt them.
3. **Incident console (P33, Codex-owned frontend).** The handoff form sends `recipient` as free text. The API now
   requires the principal UUID of an ACTIVE tenant member who holds CAP-11-01 `request`. Otherwise it returns 400
   with `HANDOFF_RECIPIENT_NOT_ELIGIBLE` or `HANDOFF_RECIPIENT_IS_REQUESTER`.
   - "Review custody handoff" should also be hidden when the session principal is the handoff recipient. The API
     refuses with 403 `SELF_APPROVAL_PROHIBITED`.
   - The incident record now carries `handoffs[].custody` (custody action id and state per evidence item).
   - The new route is `POST /api/v1/incidents/{id}/handoffs/{handoff}/custody-proposals`. It needs an
     `Idempotency-Key` and the current custody holder.
4. **API contract changes beyond the new routes.**
   - CTI match list and get now apply collection audience.
   - `POST .../correlations` returns `withheld`.
   - BCBCTI reconciliation returns `artifact`, and the binding can become `BLOCKED` with reason
     `ARTIFACT_CONTENT_MISMATCH`.
   - The CTI object detail can carry `activation: {outcome: BLOCKED}`.
5. **`tests/test_c0_migrations.py` (PRB-CL-23).** The only edit is a drop before and after the test. The
   assertions are unchanged.

## Unchanged boundaries

- No genuine Registry write, STIX submission or blockchain transaction, and no AUTH-01 use.
- PD-04, PD-08 and PD-02 are open.
- BCBCTI is qualified only against a TEST DOUBLE.
- EXP-05 is synthetic, AI-run, and not P36/P38 evidence.
