# P04.02 reassessment of affected P03 criteria

The 36 original P03 criteria, their origins and exact acceptance evidence remain in the P04.01 register. The results below include only criteria affected by P04.02 evidence. [Original criteria](../P04.01/P03_ACCEPTANCE_REASSESSMENT.md)

| Criterion | Previous | P04.02 | Observed evidence and remaining scope |
|---|---|---|---|
| AC-P03-08 Current RAM and disk | PASS | PASS | Logged the required consolidated native checkpoint and guarded the optional Explorer render. [Preservation](EXECUTION_AND_PRESERVATION.json) |
| AC-P03-09 Resource floor evidence | PASS | PASS | Both monitored workloads met the approved 5 GiB RAM and 30 GiB free SSD floors. [Preservation](EXECUTION_AND_PRESERVATION.json) |
| AC-P03-10 Docker inventory | PASS | PASS | All 15 rows matched and original standalone start identities remained intact. [Preservation](EXECUTION_AND_PRESERVATION.json) |
| AC-P03-21 Chain identity | PASS | PASS | Native block 18 descends from the verified P04.01 block 17 under the same genesis. [Preservation](EXECUTION_AND_PRESERVATION.json) |
| AC-P03-23 Source/runtime comparison | PARTIAL | PARTIAL | CTI 202, 500 error and status-to-manifest divergences now have wire evidence. Remaining contract, error and selected-image scenarios are open. [Results](RESULTS.json) · [Negative collection](COLLECTION_NEGATIVE.json) |
| AC-P03-26 Authentic BCBCTI operational | PASS | PASS | The original verified BCBCTI build handled the submission and initiated a genuine Registry write. The later manifest failure is captured separately. [Checkpoint](RUNTIME_CHECKPOINT.json) · [Results](RESULTS.json) |
| AC-P03-27 BCBCTI Registry connectivity | PARTIAL | PASS | BCBCTI's process-owned socket to Registry, status receipt and successful chain transaction prove the native application path. The manifest and original Engine-backed validation remain open. [Results](RESULTS.json) · [RPC](RPC_EVIDENCE.jsonl) |
| AC-P03-28 Asset Explorer assessed | PASS | PASS | The previously audited app displayed the real CTI TAR receipt, context, checksum and version. CTI-specific rendering and historical display remain unverified. [Explorer](EXPLORER_EVIDENCE.json) |
| AC-P03-30 Persistence and restart readiness | PARTIAL | PARTIAL | Native Registry and chain state remained intact. BCBCTI manifest persistence failed. Same-state restart and recovery are unexecuted. [Results](RESULTS.json) · [Reconciliation](RECONCILIATION.json) |
| AC-P03-35 Approved scope | PASS | PASS | Canonical architecture hashes and existing requirement, capability and story counts were verified. [Preservation](EXECUTION_AND_PRESERVATION.json) |
| AC-P03-36 Authorized operations | PASS | PASS | One synthetic BCBCTI submit, read-only reconciliation, the authorized branch and preserved Docker states were recorded. [Preservation](EXECUTION_AND_PRESERVATION.json) |

P03 remains **NOT_PASSED**, with 25 PASS and 11 PARTIAL. The official guide supplies the upstream Compose path. The approved internal scope and P03 deployment decision require the literal Windows-host Engine, WSL, scoped standalone and integrated Compose, selected image, bind and publication, network, volume, transition and restart evidence. Compellio Registry, BCBCTI and Asset Explorer remain mandatory within the approved internal architecture. Docker recovery requires an independent encrypted destination with measured capacity, application-consistent backups, verified restores, all affected owners' approval and an approved CET maintenance window. [Origin and closure criteria](../P04.01/P03_ACCEPTANCE_REASSESSMENT.md) · [P03.05 recovery requirements](../../reports/P03.05_ENGINEERING_REPORT.md)
