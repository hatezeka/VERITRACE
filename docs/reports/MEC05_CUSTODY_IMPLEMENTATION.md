# MEC05 chain of custody implementation (P21, M11)

**Scope.** US-M11-001 (CAP-11-01) through IF-13 and SM-07, plus the custody part of US-M23-001 (CAP-23-01).

- **Code:** `product/src/veritrace/custody.py`
- **Verifier:** `product/src/veritrace_verify/custody.py`
- **Tests:** `test_mec05_custody.py` (21), `test_mec05_database.py`, `test_mec05_verifier.py` (12), mutation tests C1–C5

**US-M11-002 is BLOCKED.** Receipt attestation separate from transfer for external disclosure depends on **PD-02**,
which is unresolved. No disclosure or receipt policy was invented.

## SM-07 as implemented

| Transition | Who | Guards | Side effects |
|---|---|---|---|
| propose → `PROPOSED` | current holder with CAP-11-01 `request` (no holder yet for `ESTABLISH`) | exact evidence version and digest; `expected_predecessor_id` equals the head; chain not closed; eligible recipient in the tenant; `Idempotency-Key` with request digest | action row; audit |
| `PROPOSED → AUTHORIZED / REJECTED` | custodian with `approve`, **not** the requester or recipient | one decision per action, bound to the request digest; optional `valid_until` given by the approver (no default) | ENT-APPROVAL row; audit |
| `AUTHORIZED → RECORDED` | the named executor (recipient for TRANSFER, EXAMINATION_HANDOVER and RETURN; otherwise the requester) | under the item's head row lock: approval matches the exact intent and is not expired; predecessor still the head; chain not closed; **stored original re-hashed and equal to the action's digest** | head advances by one revision; holder, location and closure updated; CUSTODY_ACTION node and `custody_successor` edge; audit |
| `AUTHORIZED → DISPUTED` | recorder (refused recording) or recipient (decline) | stale predecessor, closed chain, integrity failure, or recipient refusal with a reason | conflict record (`CUSTODY_*`), committed even though the recording is refused (`409`) |
| `RECORDED → DISPUTED` | custodian with `approve`, not a party to the action | reason and supporting references | conflict; recorded facts and head unchanged |
| `DISPUTED → PROPOSED [successor]` | holder | `CORRECTION` references the disputed action; appended after the current head | the old action remains |

The receipt rule is enforced: receipt is never inferred from sending. A handover is recorded only by its recipient.

Two further cases:

- An **expired approval** holds the action (`409`, still `AUTHORIZED`). A fresh authorization is needed.
- **Rejection is terminal** for that action. The head never moves.

## Integrity of the transaction

- **Atomicity.** The action, approval, head, provenance and audit are written in one transaction. An injected failure
  after the head update rolls back everything (test).
- **Serialization.** `SELECT … FOR UPDATE` on `vt.custody_chain` serializes recordings per item. The database adds
  further guards:
  - a unique index allows **one recorded successor per predecessor** and one recorded establishment;
  - the head trigger accepts only a recorded successor of the previous head, one revision at a time;
  - the SM-07 trigger rejects any other state change and any change to recorded facts.
- **Concurrency results:**

  | Test | Outcome |
  |---|---|
  | 8 approved competing successors recorded simultaneously | exactly 1 `RECORDED` and 7 `DISPUTED` (`STALE_PREDECESSOR`), with no error (test) |
  | 4 simultaneous recordings of the same action | 1 recorded and 3 idempotent replays, one audit SUCCESS |
  | Performance run: 5 rounds × 8 | 5 `RECORDED`, 35 `CONFLICT`, 0 `ERROR` |

- **Replay and idempotency.**
  - The same key with the same request returns the same action (`replayed`).
  - A key reused with a different request returns `409`, audited `CONFLICT`.
  - A repeated identical decision returns `replayed`; a different second decision returns `409`.
- **Separation of assurance.** Custody and evidence integrity are separate dimensions. The integrity gate prevents a
  recording but never declares the evidence authentic. The timeline states that external receipt attestation is
  blocked (PD-02).
- **Denied attempts.** These are durable: they are committed as `DENIED` or `CONFLICT` audit entries in a separate
  transaction.

## Reconstruction and verification

`GET /api/v1/evidence/{id}/custody` returns `veritrace.custody-timeline/v1`:

- every action, including rejected, refused and disputed ones, with requester, approver, recorder, digests and times;
- the recorded chain walked from the head;
- holders over time;
- the head;
- `CUSTODY_*` conflicts;
- a status of `NOT_ESTABLISHED`, `CONSISTENT` or `DISPUTED`.

`veritrace_verify custody-check` does not import the product. It re-derives:

- every request digest (JCS);
- approval binding and separation of duties;
- named executors;
- SM-07 consistency;
- the linear chain and head;
- the single exact version, including the supplied original's SHA-256;
- order;
- retained disputes.

Nine single-field falsifications each produce `FAILED` with the named check. A consistent timeline is
`INCONCLUSIVE` (exit 2) with `authenticity: INDETERMINATE`: custody records are unsigned, and the attestation encoding
and PD-04 are open.

## Interpretations recorded as open decisions

| ID | Decision |
|---|---|
| OD-MEC05-02 | Action-kind labels `ESTABLISH`, `TRANSFER`, `EXAMINATION_HANDOVER`, `RETURN`, `STORAGE_ASSIGNMENT`, `CLOSE`, `CORRECTION`. They are labels, not approval rules: every kind follows SM-07 with a separate approver. |
| OD-MEC05-03 | Only the current holder proposes the next action; the recipient records a handover; `CLOSE` ends the chain. |
| OD-MEC05-04 | A correction is a successor of the current head that references a `DISPUTED` action. Disputed non-head actions remain recorded as conflicts without a correction path. |
| OD-MEC05-05 | Approval validity is optional and set by the approver. No default period is invented. |
