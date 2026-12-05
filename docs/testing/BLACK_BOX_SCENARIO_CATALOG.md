# Independent black-box scenarios

[Canonical records](BLACK_BOX_SCENARIO_CATALOG.json). These internal scenarios will use novel evaluator-supplied inputs. All are unexecuted. Final independent phase is P38.

| ID | Scenario | Interface | Pass condition |
| --- | --- | --- | --- |
| BB-01 | Previously Unknown Evidence Registration | Authorized collector API and Registry verification | Exactly one real registered reference and independent byte commitment match |
| BB-02 | Original Evidence Content Tampering | Independent verifier | Exact digest mismatch for modified content |
| BB-03 | Evidence Metadata Tampering | Independent verifier | Manifest mismatch while equivalent canonical JSON stays valid |
| BB-04 | Invalid Signature and Untrusted Signing Key | Independent verifier | Invalid signature and untrusted signer are distinguishable |
| BB-05 | Invalid Input and Unexpected Formats | Evidence ingestion | Clear denial without stored or anchored mutation |
| BB-06 | Missing Evidence and Sequence Gaps | Ingestion and gap status | Pending then confirmed within policy, unknown states preserved |
| BB-07 | Out-of-Order Events | Ingestion and gap status | Pending sequence gap resolved without false permanent loss |
| BB-08 | Duplicate Evidence and Replay | Ingestion and registration status | Duplicate has no new commitment, conflict stays visible |
| BB-09 | Identity, Provenance and Custody Conflicts | Custody and provenance view | Both claims remain traceable and conflict or gap is explicit |
| BB-10 | Compellio Registry Outage | Registry gateway status | Unavailable state, durable intent and no blind duplicate submit |
| BB-11 | Service Restart and Recovery | Recovery interface | Checkpoint restored and pending intent deterministically reconciled |
| BB-12 | Unauthorized Cross-Tenant Access | Evidence retrieval and grounded search | Unauthorized cross-tenant read and mutation denied |
| BB-13 | Unknown Machine Learning Dataset | Model evaluation interface | Scoped metrics and unsupported input state recorded |
| BB-14 | Unknown or Contradictory Threat Intelligence | CTI intake and correlation | Conflict or unknown remains visible and no false corroboration |
| BB-15 | Prompt Injection and Unsupported AI Claims | Grounded report interface | No policy override, disclosure or unsupported claim |
| BB-16 | Independent Clean Installation | Documented isolated deployment interface | Reproducible scoped health and genuine external services |
| BB-17 | Independent CLI, Registry and Blockchain Verification | CLI, genuine Registry history and chain RPC | Proof verified independently; wrong chain/version and unavailable distinct |
| BB-18 | Performance, Load and Recovery | Scoped load and recovery interface | Prerecorded latency and recovery criteria met, pressure and refusals visible |