# MEC06 unresolved policy decisions

MEC06 does not decide any of these. Each is enforced as a fail-closed gate in `vt_mec06/policy.py`, and the tests show that the gated effect does not happen.

## Canonical product decisions (still OPEN)

| ID | Effect in MEC06 | Gate and evidence |
|---|---|---|
| **PD-03** Source protocol profiles | **Fixed here:** only the profile *schema* — sequence semantics `CONTIGUOUS`, `MONOTONIC` or `UNSUPPORTED`; heartbeat mode; clock policy; payload bound; initial sequence.<br>**Not decided:**<br>• which transports are supported (only the fixture transport `LAB_SIGNED_ENVELOPE_V1` is accepted; any other transport raises `PolicyDecisionRequired(PD-03)`);<br>• automatic acceptance of collector restarts (they wait for a separate principal);<br>• admission of late deliveries into an ENDED epoch (HELD).<br>Every profile carries `policy_status = PD-03_OPEN_LAB_FIXTURE` (database CHECK). | `test_profile_rejects_unapproved_transport_and_bad_fields`, `test_authenticated_restart_requires_separate_authorization` |
| **PD-02** Retention and controlled disclosure | No retention class, period, hold authority or disposal chain exists. HOLD, RELEASE_HOLD, DISPOSE and EXPIRE requests are recorded with outcome `HELD_POLICY_DECISION_REQUIRED`; the schema has no other outcome value. The vault has no delete path. Collector-side spool release after a matching receipt is collector buffer housekeeping, not evidence disposal. | `test_retention_disposal_and_hold_are_held_on_pd02` |
| **PD-04** Signature and trust distribution, key management | Encryption at rest is not applied. Every vault record and response states `NOT_APPLIED_PD04_OPEN`. F04 `EnvelopeCipher` is vendored only as part of the byte-identical `vault_guard` file and is not called. Collector keys are synthetic laboratory keys; production credential issuance, rotation policy and trust distribution are not implemented. M07 manifest signing is unchanged. | `test_exact_version_read_with_access_audit`, `test_policy_gates_do_not_invent_values` |
| **PD-01** Identity and service enrollment | Collectors use a product SERVICE principal with a laboratory password session. Token ages and revocation propagation are not decided. | INT-REQ-14 |
| **PD-05 / PD-08** Workload and timing targets | Benchmarks are laboratory observations only. No latency, throughput or gap-timing claim is made. | `docs/reports/MEC06_BENCHMARK_RESULTS.json` |

## MEC06 open decisions (laboratory readings that need approval)

| ID | Reading taken in the laboratory component | Why approval is needed |
|---|---|---|
| OD-MEC06-01 | Replay identity of a sequenced stream is (tenant, source, stream, epoch, kind, sequence). With an unsupported sequence it is (tenant, source, stream, epoch, kind, acquisition id). The same sequence and digest under another acquisition label is a DUPLICATE. | ENT-INTAKE names both forms. The choice per semantics is a product reading. |
| OD-MEC06-02 | Reusing an acquisition id with a *different* sequence is a CONFLICT recorded by MEC06. It never reaches product intake, so no product quarantine row exists for it. | The product quarantines only digest conflicts on the same replay key. |
| OD-MEC06-03 | The first epoch is established by the enrollment approver (`basis = ENROLLMENT_APPROVAL`). Later epochs need signed restart evidence plus a separate authorization. | There is no canonical ESTABLISH authority for epochs (compare MEC05 CC-2). |
| OD-MEC06-04 | A restart that claims a last sequence above the received high-water is accepted for review, with a `CLAIMED_NOT_DELIVERED` coverage note. A claim below the high-water is rejected. | Coverage semantics belong to M14 (gap estimation), which is not implemented. |
| OD-MEC06-05 | Laboratory safety bounds in `policy.LAB_BOUNDS`: envelope 16 KiB; payload 64 MiB, further capped by the profile and the product; spool 10,000 entries and 1 GiB; 12 retry attempts; backoff ≤ 300 s; gap record span ≤ 2^32; archive limits from F04 defaults; read bound 64 MiB. | These are bounds on processing, not product policy, but they shape behaviour. |
| OD-MEC06-06 | An alias overlapping another asset is stored as DISPUTED and returned as 409. A disputed alias has no resolution workflow (INT-REQ-12). | M04 says "explicit alias dispute" without a resolution owner. |
| OD-MEC06-07 | Partial-write recovery deletes a staging file only when identical bytes are already committed. Any other staging file older than the threshold is moved to `quarantine/`, never deleted. Objects with no owning row are reported, never removed. | SM-01 requires "safe review" before cleaning orphan staging. The review step is not defined. |
| OD-MEC06-08 | Derivatives get a separate physical namespace (`derived/`). Adoption by MEC05 is INT-REQ-07. | ENT-VAULT requires separate original and derived versions; MEC05 currently separates them logically only. |
