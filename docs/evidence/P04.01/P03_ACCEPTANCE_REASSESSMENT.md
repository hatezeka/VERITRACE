# P04.01 reassessment of the 36 original P03 criteria

The wording comes from the original P03 directive and [P03.00 report](../../reports/P03.00_ENGINEERING_REPORT.md). The [P03.09 reassessment](../../reports/P03.09_ENGINEERING_REPORT.md#original-p03-acceptance) supplies prior native and container observations. Source C is the official competition flyer, G is the official integration guide, A is the approved architecture and isolation scope, and P03 is the earlier implementation and acceptance decision. The flyer requires real Registry integration. G supplies the upstream Compose deployment procedure. Docker Desktop, WSL and the detailed Engine, storage and network checks were adopted for the Windows deployment. Genuine BCBCTI and Asset Explorer remain approved internal obligations. [Source inventory](../../governance/SOURCE_REGISTER.md) · [Competition requirements](../../requirements/CHALLENGE_REQUIREMENTS.md) · [Guide requirements](../../requirements/TECHNICAL_CONSTRAINTS.md)

| Criterion | Origin | Result | Observed evidence or closure |
|---|---|---|---|
| AC-P03-01 Workspace and branch | A, P03 | PASS | Workspace and authorized branch verified. [Preservation](EXECUTION_AND_PRESERVATION.json) |
| AC-P03-02 P01 and P02 baselines | A, P03 | PASS | Source inventory, 63 requirements, 19 gaps and the approved protocols inspected. [Contract evidence](../../integrations/runtime/OPEN_CONTRACT_EVIDENCE.md) |
| AC-P03-03 Official hashes | A, P03 | PASS | All three original artifacts match the source register hashes. [Preservation](EXECUTION_AND_PRESERVATION.json) |
| AC-P03-04 Controlled dependency exception | A, P03 | PASS | Earlier approvals retained and separate P04.01 transaction authority recorded. [Run](RUN.json) |
| AC-P03-05 Docker Engine | G, P03 | PARTIAL | Read-only inventory responds. Restore approved storage and validate the Engine execution path. [P03.05](../../reports/P03.05_ENGINEERING_REPORT.md) |
| AC-P03-06 Engine-backed Compose | G, P03 | PARTIAL | Prior standalone Anvil evidence retained. Verify both approved Engine-backed profiles after recovery. [P03.09](../../reports/P03.09_ENGINEERING_REPORT.md) |
| AC-P03-07 WSL runtime | P03 | PARTIAL | Historical WSL runtime evidence retained. Verify healthy backend operation after approved recovery. [P03.05](../../reports/P03.05_ENGINEERING_REPORT.md) |
| AC-P03-08 Current RAM and disk | P03 | PASS | Both measured at checkpoint and through execution. [Resources](EXECUTION_AND_PRESERVATION.json) |
| AC-P03-09 Capacity gate evidence | P03 | PASS | All recorded experiment and browser samples met 5 GiB RAM and 30 GiB SSD floors. [Resources](EXECUTION_AND_PRESERVATION.json) |
| AC-P03-10 Existing Docker inventory | A, P03 | PASS | All 15 identities, images and observed states match. [Preservation](EXECUTION_AND_PRESERVATION.json) |
| AC-P03-11 Official deployment source pins | G, A, P03 | PASS | Previously verified commits and binaries retained. Registry ABI and implementation hashes checked for the experiment. [Results](RESULTS.json) |
| AC-P03-12 Container image identities | G, P03 | PARTIAL | Record matching identities for the BCBCTI image and genuine, security-patched Explorer container. [Provenance](../../integrations/runtime/IMAGE_PROVENANCE.md) |
| AC-P03-13 Provenance verified or classified | G, A, P03 | PASS | Existing provenance classifications describe the Windows artifacts and Linux image gaps. [P03.09](../../reports/P03.09_ENGINEERING_REPORT.md) |
| AC-P03-14 Effective port contracts | G, A, P03 | PARTIAL | Four native listeners verified. Verify approved Windows-to-container host publication and exact port isolation. [Checkpoint](RUNTIME_CHECKPOINT.json) |
| AC-P03-15 Project-specific networks | A, P03 | PARTIAL | Native loopback and prior standalone private bridge evidence retained. Verify the integrated Engine-backed network. [P03.09](../../reports/P03.09_ENGINEERING_REPORT.md) |
| AC-P03-16 Dedicated persistent volumes | A, P03 | PARTIAL | Native files contain real records and chain state. Verify persistent integrated container mounts and state. [Preservation](EXECUTION_AND_PRESERVATION.json) |
| AC-P03-17 Secret and wallet security | G, A, P03 | PASS | P03.08's isolated ephemeral signer handling and native configuration are backed by chain-31337 receipts and matching contract owners. [P03.08](../../reports/P03.08_ENGINEERING_REPORT.md) · [RPC](RPC_EVIDENCE.jsonl) |
| AC-P03-18 Standalone Compose validation | G, P03 | PASS | Prior standalone offline validation retained. [P03.00](../../reports/P03.00_ENGINEERING_REPORT.md) |
| AC-P03-19 Authentic Registry operational | C, G, A | PASS | Pinned native Registry served 15 genuine creations, two updates and actual data retrieval. [HTTP](HTTP_EVIDENCE.jsonl) |
| AC-P03-20 Local blockchain operational | G, A | PASS | Official native Anvil mined all 17 verified transactions. [RPC](RPC_EVIDENCE.jsonl) |
| AC-P03-21 Actual chain ID | G, A | PASS | Chain 31337 and the P03.08 genesis matched at blocks 0 and 17. [Checkpoint](RUNTIME_CHECKPOINT.json) · [Preservation](EXECUTION_AND_PRESERVATION.json) |
| AC-P03-22 Runtime Registry OpenAPI | G, A | PASS | The live document matches the previously captured hash. [Checkpoint](RUNTIME_CHECKPOINT.json) · [OpenAPI](../P03.08/NATIVE_OPENAPI.json) |
| AC-P03-23 Runtime and source API comparison | G, A, P03 | PARTIAL | Standalone wire, hashing and versions measured. CTI status, pagination, limits, fault and selected image evidence remain pending. [Contract evidence](../../integrations/runtime/OPEN_CONTRACT_EVIDENCE.md) |
| AC-P03-24 Standalone-to-integrated transition | G, A, P03 | PARTIAL | Native transition stayed operational through writing. Complete the Engine-backed transition with approved protection and verified service bindings. [P03.09](../../reports/P03.09_ENGINEERING_REPORT.md) |
| AC-P03-25 Integrated BCBCTI Compose validation | G, P03 | PASS | Prior integrated offline validation retained. [P03.00](../../reports/P03.00_ENGINEERING_REPORT.md) |
| AC-P03-26 Authentic BCBCTI operational | G, A | PASS | Pinned native TAXII discovery returned HTTP 200. [P03.09](../../reports/P03.09_ENGINEERING_REPORT.md) · [Checkpoint](RUNTIME_CHECKPOINT.json) |
| AC-P03-27 BCBCTI Registry connectivity | G, A | PARTIAL | Real BCBCTI client configuration and service availability verified. Complete a genuine BCBCTI-originated Registry write and binding. Native Registry-to-Anvil and Explorer-to-Registry paths already have direct evidence. [P03.09](../../reports/P03.09_ENGINEERING_REPORT.md) · [Results](RESULTS.json) |
| AC-P03-28 Asset Explorer assessed | G, A | PASS | The audited app rendered genuine current and historical TARs. Optional external metadata limitations recorded. [Explorer](EXPLORER_EVIDENCE.json) |
| AC-P03-29 Effective network bindings | A, P03 | PARTIAL | Process-owned native loopback and Registry-to-Anvil sockets verified. Verify the container bind, forwarding and topology. [Checkpoint](RUNTIME_CHECKPOINT.json) · [Results](RESULTS.json) |
| AC-P03-30 Persistence and restart readiness | A, P03 | PARTIAL | Genuine historical reads and nonempty native data files verified. Exercise approved same-state restart and integrated recovery. [Preservation](EXECUTION_AND_PRESERVATION.json) |
| AC-P03-31 Checksum experiment prepared | G, A, P03 | PASS | Original protocol retained and executed with a documented compatibility failure. [Outcomes](EXPERIMENT_OUTCOMES.md) |
| AC-P03-32 Version binding experiment prepared | G, A, P03 | PASS | Original V01 retained and executed against three versions. [Outcomes](EXPERIMENT_OUTCOMES.md) |
| AC-P03-33 BCBCTI experiments prepared | G, A, P03 | PASS | Original T01 and T02 designs retained. [Protocol](../../integrations/runtime/P04_EXPERIMENT_PROTOCOL.md) |
| AC-P03-34 Shared concurrency experiment prepared | G, A, P03 | PASS | Original W01 design retained. [Protocol](../../integrations/runtime/P04_EXPERIMENT_PROTOCOL.md) |
| AC-P03-35 Approved scope preserved | A | PASS | Canonical architecture hashes and requirement, capability, story and scenario counts verified. [Preservation](EXECUTION_AND_PRESERVATION.json) |
| AC-P03-36 Authorized operations only | A, P03 | PASS | Synthetic local writes and read-only Docker commands recorded on the authorized branch with an unborn HEAD. [Run](RUN.json) · [Preservation](EXECUTION_AND_PRESERVATION.json) |

**P03 remains NOT_PASSED.** The original criteria now have 24 PASS and 12 PARTIAL results.
