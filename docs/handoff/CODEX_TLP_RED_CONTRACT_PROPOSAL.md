# Proposal for the cumulative integration owner: TLP:RED recipient authorization contract

Status: PROPOSAL, not implemented. Prepared by Cloud on `feature/veritrace-cloud-phases` under the
CLOUD.PHASE.COMPLETION.CONTINUE directive ("If implementing this policy requires a new canonical authorization
contract or shared migration, prepare the exact proposal for the cumulative integration owner"). No shared migration
was written and no canonical policy definition was changed.

## Problem (PRB-CL-18)

FIRST TLP 2.0 limits TLP:RED to the individual recipients that the information source authorized, for the use the
source authorized. A second reviewer may receive access only when the source has explicitly authorized that recipient
and that use.

The canonical grant contract is `vt.cti_audience_grant` (migration 0009, CAP-17-03). It records:

- the collection
- the audience principal
- the requester and the decider
- a state

It does not record either of these:

- which source authorization the grant relies on
- the permitted use (for example "independent activation review")

Neither can be added to a grant row without a schema change. A RED grant approved by a custodian would therefore
rest only on a reviewer role and tenant membership, which the policy says never authorize RED access.

Current behaviour on the Cloud branch, recorded in `docs/evidence/CLOUD_PHASES/P27`:

- Requesting a grant on a TLP:RED collection returns 409 with reason `TLP_RED_SOURCE_AUTHORIZATION_CONTRACT_ABSENT`,
  audited with domain outcome BLOCKED.
- The visibility rule ignores any ACTIVE grant row on a TLP:RED collection, including a row that is valid under the
  schema.
- Activating a TLP:RED version returns 409 with reason `TLP_RED_NO_INDEPENDENTLY_AUTHORIZED_REVIEWER`, audited with
  domain outcome BLOCKED. The object detail shows
  `activation: {"outcome": "BLOCKED", "reason": "TLP_RED_NO_INDEPENDENTLY_AUTHORIZED_REVIEWER"}`.
- The classification is never downgraded.

## Proposed contract (next free migration number, assigned by the integration owner, after 0014)

```sql
ALTER TABLE vt.cti_audience_grant
  ADD COLUMN permitted_use text CHECK (permitted_use IN ('READ','INDEPENDENT_ACTIVATION_REVIEW','MATCH_TRIAGE')),
  ADD COLUMN source_authorization_ref text,     -- identifier of the source's written authorization
  ADD COLUMN source_authorization_digest text CHECK (source_authorization_digest ~ '^sha256:[0-9a-f]{64}$'),
  ADD COLUMN source_authorized_recipient text,  -- recipient as named by the source; must equal audience_id
  ADD CONSTRAINT red_grant_needs_source_authorization CHECK (
    state <> 'ACTIVE' OR source_authorization_ref IS NULL OR
    (source_authorization_digest IS NOT NULL AND permitted_use IS NOT NULL
     AND source_authorized_recipient = audience_id));
```

## Rules to adopt before any RED grant can become ACTIVE

1. **Classification check.** The collection classification is TLP:RED.
2. **Source authorization.** `source_authorization_ref` and `source_authorization_digest` point at the
   authorization artefact.
   - The artefact is stored as private evidence, never in a public projection.
   - It names this recipient and this `permitted_use`.
3. **Distinct approver.** `decided_by` differs from `requested_by` and from `audience_id`. Self-approval stays
   prohibited.
4. **Use check.** Activation by the grantee requires `permitted_use = 'INDEPENDENT_ACTIVATION_REVIEW'`. Match
   visibility requires `READ` or `MATCH_TRIAGE`.
5. **Projection filtering.** Derived results apply the same rule, per recipient. This covers matches, alerts,
   dashboards, exports and audit projections.
6. **No automatic downgrade.** A change of classification is a separate, audited source decision.

## Decision requested from the integration owner

Decide one of the following:

- **Adopt** the contract (or an amended version) and assign the migration number. Cloud will then implement rules 1–5
  against it, with before/after evidence.
- **Reject** the contract. TLP:RED activation stays BLOCKED as implemented, and the blocked outcome is the accepted
  behaviour.

Until a decision is made, PRB-CL-18 has the status `CORRECTED_BLOCKED_OUTCOME_CONTRACT_DECISION_OPEN`.

## Related finding: two meanings of `audience_id`

`vt.cti_audience_grant.audience_id` is free text. The library `veritrace_soc.bcbcti.ShareService` uses it for
**upstream BCBCTI share audiences**: `_granted` admits ACTIVE grants as recipients of an SM-11 share intent. The
Cloud product path (PRB-CL-17) uses it for **internal principal visibility**, with the principal UUID as text.
No product code prepares share intents today, so the two uses do not meet at runtime.

Once share intents are wired, however, an internal visibility grant would also count as an approved share audience.
To keep the two meanings apart, add `audience_kind text NOT NULL DEFAULT 'BCBCTI_AUDIENCE' CHECK (audience_kind IN
('PRINCIPAL','BCBCTI_AUDIENCE'))` in the same migration. Product visibility would then read only `PRINCIPAL` rows,
and share intents would read only `BCBCTI_AUDIENCE` rows.
