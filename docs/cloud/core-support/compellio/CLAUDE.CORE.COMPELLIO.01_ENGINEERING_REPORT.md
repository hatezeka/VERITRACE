# CLAUDE.CORE.COMPELLIO.01 engineering report

Isolated cloud Compellio laboratory and foundation blocker resolution · 7 December 2026 · Master Architecture V3.0 · **support record, non-canonical**. Codex remains lead integration engineer and acceptance owner.

**Result: CLOUD LAB OPERATIONAL. Genuine integration verified on the exact locked images. No phase completion claimed.**
- The digest-locked Registry, Anvil and BCBCTI images ran together on an isolated internal network with no mocks and an ephemeral signer.
- Bounded synthetic checks ran under new C01 experiment IDs, and a second instance in a separate Compose project on the same cloud host repeated every measured outcome (not independent-machine or independent-reviewer validation).
- Source-to-image equivalence for the Registry and BCBCTI images was established by independent rebuilds.
- The Registry checksum discrepancy is explained, and the explanation was reproduced on the selected image.
- The selected BCBCTI image is **unpatched upstream**, and several native CTI results came from a local compatibility patch. On the selected image those CTI paths fail, sometimes more severely than native.
- P02, P03 and P04 are **not** complete. P09 and P10 remain blocked. V0.0 is not declared complete. No production backend work was started.

## Final report fields

| Field | Value |
|---|---|
| CLOUD_LAB_STATUS | OPERATIONAL and validated. Now shut down safely (`lab.sh down`), with volumes kept |
| ACTIVE_BRANCH | `claude/gifted-faraday-x2pid0` (session-assigned; `research/veritrace-compellio-cloud-lab` not created) |
| BASELINE_COMMIT | `5341e4263063cb3617e75e8834b0bcf73cc3b72b` (HEAD: the P06.01 publication on top of `28968c9e…`) |
| ACTUAL_RESOURCE_AVAILABILITY | 4 vCPU; 15.7 GiB RAM (about 15.0 GiB available at preflight); about 60 GB free Docker storage. Peak lab limits total 2.8 GiB |
| DOCKER_DAEMON_STATUS | Session-local Docker Engine 29.9.3 (overlayfs, cgroup v1) started for this task. Compose 5.7.1. BuildKit secrets verified |
| CONTAINER_EXECUTION_STATUS | VERIFIED. Three Compose projects: the evidence instance, a separate-project re-run, and a throwaway port probe (removed) |
| REQUIRED_NETWORK_PERMISSIONS | One host added with user approval: `pkg-containers.githubusercontent.com` (GHCR blobs). Already reachable: ghcr.io, docker.io, mcr.microsoft.com, api.nuget.org, github.com. The lab has no egress (verified) and publishes no host ports |
| APPROVED_ARTIFACT_PROVENANCE | All three locked digests pulled exactly. Both SLSA statements match the lock. Registry rebuild: 65/65 files byte-identical. BCBCTI rebuild from rc.3: 16/16. BCBCTI from the P02 pin: 15/16 (only `appsettings.json` differs; same DLL). Both rebuilds reproduced from fresh clones. Unsigned (no cosign or referrers). [Provenance](COMPELLIO_ARTIFACT_PROVENANCE.json) |
| REGISTRY_STATUS | Genuine image `3784b77c` operational. Create, read, update and binding verified. R09 error matrix, 30,000,000-byte limit, R04 sizing and pre-request chain-outage mapping characterized |
| ANVIL_STATUS | Foundry `aff5d1fa` (anvil 1.5.1), chain 31337 only. State persisted across restart: same block hash and state root at height 76 |
| BCBCTI_STATUS | Genuine unpatched image `8c486b99` (rc.3, code-identical to pin `0670c345`), in Production with `RegistryApi__Mock=false`. Ingestion and binding work. Validation, version admission, status, paging, object routes and error envelope are defective |
| ASSET_EXPLORER_STATUS | BLOCKED: no official image (GHCR 403 per lock). Not substituted with a local build |
| GENUINE_INTEGRATION_STATUS | VERIFIED in the cloud lab. 9/9 BCBCTI-originated TAR versions bind: TAXII receipt → Registry TAR → on-chain checksum. The lab signer owns them. Stored artifact bytes equal the TAR digests. Scope: linux/amd64, synthetic data |
| P02_NEW_CONTRACT_EVIDENCE | Selected-image evidence for all 9 open occurrences. Recommended: REG01.1, REG01.2 and REG06.1 resolved on the selected image; REG03.1 open (narrowed); CTI01.1, CTI01.2, CTI02.1, CTI03.1 and CTI04.1 open, with evidence complete and defects confirmed. The ten native resolutions are preserved; CTI08.1 differs on the selected image. AC-P02-18 is a PASS candidate, and AC-P02-23 stays PARTIAL. [P02 reassessment](P02_CONTRACT_EVIDENCE_REASSESSMENT.json) |
| REGISTRY_CHECKSUM_RECONCILIATION | EXPLAINED. Commitment = SHA-256 of the lexical root text with only outer whitespace trimmed. 17/17 replayed fixtures equal the native digests, and 2/17 equal RFC 8785. The `configuration-change` mismatch comes from trimmed outer whitespace. The disagreement with Guide v1.1 stays open for a publisher or Codex disposition. [Report](REGISTRY_CHECKSUM_REPRESENTATION_REPORT.md) |
| P03_NEW_ACCEPTANCE_EVIDENCE | Cloud evidence mapped to all 11 PARTIAL criteria. PASS candidates: 15, 16, 23, 24 and 30, if Codex accepts cloud Engine scope (23 does not depend on that scope). 05, 06, 07, 12, 14 and 29 remain PARTIAL. New finding: the canonical compose loopback publication on internal networks is not created. [Matrix](P03_CLOUD_ACCEPTANCE_MATRIX.json) |
| P04_NEW_ACCEPTANCE_EVIDENCE | 20 new C01 experiments ([results](P04_CLOUD_INTEGRATION_RESULTS.json)): 7 PASS (R01, J17, CTI-DISC, CTI-BIND, NET, RST, REPRO); 1 PARTIAL (T01X); 6 FAIL (JCS-runtime, CTI-VER, CTI-NEG, CTI-STATUS, CTI-PAGE, CTI-OBJ); 5 characterized (R09, R04, R11, CTI-ENV, and CTI-ARTIFACT: digest binding PASS, retrieval FAIL); 1 finding (PORT) |
| HISTORICAL_FAILURE_PRESERVATION | PRESERVED. The canonical 16 cases stay 4 PASS / 10 FAIL / 1 PARTIAL / 1 unexecuted, and the original T01 historical FAIL is unchanged. The C01 in-run T01X FAIL verdict is also retained alongside its correction |
| T02_READINESS | Protocol ready, not executed, not authorized: C02-T02I, a deterministic interruption by pausing Anvil mining. [Protocol](P04_INTERRUPTION_AND_WRITER_PROPOSED_PROTOCOL.md) |
| W01_READINESS | Protocol ready, not executed, not authorized: C02-W01 serialized intents and an ambiguous-response case. Concurrent writes are excluded pending approval for destructive testing |
| X06_STATUS | OPEN. The selected image has no export, Get Object is unimplemented and artifact URLs return 404 |
| REMAINING_BLOCKERS | See [Remaining blockers](#remaining-blockers) |
| WINDOWS_SPECIFIC_OBLIGATIONS | Not waived: AC-P03-05 Engine storage recovery, 06 approved profiles, 07 WSL, 14 Windows-to-container publication, 29 forwarding. The Windows laboratory was not accessed. Native results remain the Windows evidence of record |
| RECOMMENDED_ACCEPTANCE_CHANGES | Recommendations only; Codex decides. P02: AC-P02-18 PASS candidate. P03: 23 a PASS candidate; 15, 16, 24 and 30 PASS candidates if cloud scope is accepted. Ledger: REG01.1, REG01.2 and REG06.1 to RESOLVED_SELECTED_IMAGE_CLOUD. P04: no change to canonical counts |
| CODEX_HANDOFF_STATUS | READY. [Handoff](COMPELLIO_CODEX_HANDOFF.md) |
| REPRODUCIBILITY_STATUS | REPEATED IN THE SAME CLOUD ENVIRONMENT. Separate-project instance `vt-cloudlab-c01r` (fresh signer, chain and volumes, full `run_c01.sh`): 28/28 outcome metrics identical (not independent-machine or independent-reviewer validation). Rebuild comparison repeated from fresh clones. Evidence hashes are in `evidence/C01/SHA256SUMS` |
| FILE_OWNERSHIP_STATUS | Only `infrastructure/cloud-compellio-lab/` and `docs/cloud/core-support/compellio/` were created. No canonical file was modified (hash check below). `infrastructure/compellio/` is untouched |
| PROTECTED_BRANCH_PRESERVATION | No commit, push, merge, branch creation or PR. `main` and the published P06 commit `5341e42` are unchanged |
| GIT_DIFF_SUMMARY | Untracked only: the 2 authorized directories (see [Files](#files)). There are no tracked-file changes (`git diff --stat` is empty) |
| NEXT_REQUIRED_ACTION | Codex: decide the cloud-scope question, the ledger and criterion recommendations, the BCBCTI runtime of record (SD-C01-02), the BCBCTI integrated exception and the compose publication design (SD-C01-03). Developer: authorize commit and publication of this package, and separately authorize C02-T02I/W01 if wanted |

## What was done

1. **Environment.** Started a session-local Docker Engine and verified execution, limits and internal networks. Added one GHCR blob host through the approval-gated environment edit, then pulled the three locked images by digest.
2. **Provenance.** Fetched the SLSA v1 statements (unsigned), which match the lock. Rebuilt DCAP.Web at `341ddd7a` and BCBCTI at `44f6ecc7` and `0670c345` with the SLSA-named base digests, then compared `/app` file by file. Packaged the comparison as `rebuild_compare.sh` and re-ran it from fresh clones.
3. **Lab.** `compose.yaml` creates one internal network, three dedicated volumes and no host ports. Services are hardened (`cap_drop ALL`, `no-new-privileges`, limits) and pinned by digest with `pull_policy: never`. `lab.sh` generates and funds an ephemeral signer offline, runs evaluators inside the network, and provides `chain-stop`/`chain-start`, `snapshot-cti`, `leak-scan`, `down` and `destroy --yes`.
4. **Registry checks.** C01-R01, C01-J17 (exact native-fixture replay), C01-JCS, C01-R09 with the declared-length limit, C01-R04 and C01-R11 (lab chain stopped before a request, then recovery).
5. **Integrated checks.** C01-CTI-DISC, C01-T01X, C01-CTI-VER (sequential, not T02), C01-CTI-NEG (N01–N11), C01-CTI-STATUS, C01-CTI-PAGE, C01-CTI-OBJ, C01-CTI-BIND (read-only, receipt-based), C01-CTI-ARTIFACT (read-only volume copy) and C01-CTI-ENV (Production vs Development, non-writing).
6. **Infrastructure checks.** C01-NET isolation, topology (container environments never read), C01-RST same-state restart, C01-PORT (canonical publication pattern) and C01-REPRO (full separate-project re-run, same cloud host).
7. **Analysis and records.** The nine required documents and an evidence directory with SHA-256 sums.

## Key findings

- **Registry commitment is lexical** (`TAR.cs:53-60`). Equivalent JSON commits differently. RFC 8785-invalid input (duplicate names, `1e400`) is accepted and committed. The canonicalized routes are identical to raw.
- **The two-layer integrated path:** BCBCTI stores STIX objects in RFC 8785 form with a Base64 SHA-256 digest (9/9 verified). The outer TAR commitment is lexical over BCBCTI's serialization (`+` escapes, placeholder `@context urn:tar:...`).
- **Unpatched BCBCTI on the selected image (SD-C01-02):**
  - `UseExceptionHandler` is disabled, so there is no TAXII error resource. Errors are empty 500s in Production and stack traces with internal paths in Development.
  - An absent collection returns 500, not 404. Get Object and Get Object Versions are unimplemented.
  - Artifact URLs are not served.
  - Paging issues no `next` cursor and cannot enumerate a collection by `added_after`.
  - Four invalid STIX objects, a conflicting same-version revision and an older revision were committed on chain.
- **Registry wire:** four error shapes (Problem Details, bare JSON string, empty body, text/plain stack trace). DELETE returns 204 but archives nothing. There is no authentication. `find` is unbounded, and every request reads the full index. Each write has a latency floor of about 4 s.
- **Chain outage:** a misleading "enough funds" 500 and an orphan payload file. Recovery is clean.
- **Canonical compose design (SD-C01-03):** a loopback publication for a service attached only to an `internal: true` network is silently not created on Engine 29.9.3.

## Validation

- **JSON:** all JSON deliverables parse.
- **Key leak:** the leak scan passed for both evidence directories and for the committed evidence copy.
- **Evidence hashes:** recorded in `evidence/C01/SHA256SUMS`.
- **Canonical files:** unchanged; see the table below.

Method: `git diff --quiet` reports no tracked-file change. Each file's git blob equals its `HEAD` blob. The 12 P06 canonical hashes recorded in the earlier task still verify.

| Canonical file (read-only) | SHA-256 (equal to `HEAD`) |
|---|---|
| infrastructure/compellio/config/image-lock.json | `e9146842eed2e26262fad45f95853ca8ab97452ba60cb601ead9fc232b11802c` |
| infrastructure/compellio/registry-lab/compose.yaml | `531fc1908756cea627ee868fb740ea46b8252308404c31f063102e09199a8a4e` |
| infrastructure/compellio/bcbcti-lab/compose.yaml | `2072679471164737a83f3ee0847920eeca4f55adfdd1982bb69dc7dca34d6465` |
| docs/integrations/runtime/OPEN_CONTRACT_EVIDENCE.md | `ab9b8c815ec442be7a611bbeedede67faa853f71990dc96e277a8fd9d52aa63c` |
| docs/integrations/runtime/P04_EXPERIMENT_PROTOCOL.md | `af84adf0bd7e36d392cb9c15ad1e5ebd1e4d81b1385b2900f7351ae22085c43b` |
| docs/integrations/runtime/P04_JCS_VECTORS.json | `7356e2af4834168378e9521a1676eba7da6ae534ae4b9cfcf7cca0201177f8e4` |
| docs/evidence/P04.01/RESULTS.json | `b4d20e69fe6588f770df1ddc88a7717e340de543d7ce078124a046ec5b09db19` |
| docs/evidence/P04.01/P03_ACCEPTANCE_REASSESSMENT.md | `80921cc7f03a551b472f8652dddf4732e574aae9415eaf11ff10bd8531e7dc2d` |
| docs/reports/P04.02.02_ENGINEERING_REPORT.md | `aec45fda8edf77c84e70ef92b64151a263aacd7de280035113bb68ecb86e2be2` |
| docs/governance/SOURCE_REGISTER.md | `7d2cc715b474a583f35cf86e5a5c57fe3d644f912b43d5ce95ff4f52b8e3a8d5` |
| docs/progress/PROGRESS.md | `4934909af05ac6ff61d04cd89695d1cb870179768df1285d63b1c4863450f857` |
| docs/progress/BLOCKERS.md | `49bd23e30357caed04437e740064dfa372c7bf8c676b77b650e393519e6d0981` |

## Remaining blockers

1. **CTI contract defects on the selected image:** CTI01.1, CTI01.2, CTI02.1, CTI03.1 and CTI04.1 need an upstream correction, an approved patch or a contract disposition. The native patch is not the selected image (SD-C01-02).
2. **RFC 8785 versus lexical Registry commitment (SD-C01-01):** needs a publisher statement or a contract disposition.
3. **REG03.1 in-flight and ambiguous outcomes, T02 interruption and W01:** protocol ready, authorization absent.
4. **X06:** no product export or retrievable artifact URL on the selected image.
5. **Asset Explorer:** no official image (AC-P03-12, REG05.1 on the selected image).
6. **BCBCTI integrated exception:** still pending in the lock (the evidence supports code identity with the pin).
7. **Compose publication design (SD-C01-03), and Windows-specific P03 obligations** (05, 06, 07, 14, 29).
8. **Carried forward unchanged:** Docker storage recovery on the Windows host, AC-P06-09, P09 and P10 blocked status, and release acceptance (which needs genuine integrations on the approved scope).

## Files

`infrastructure/cloud-compellio-lab/`: `README.md`, `compose.yaml`, `artifact-inventory.json`, `rebuild/registry.Dockerfile`, `rebuild/bcbcti.Dockerfile`, `fixtures/P04_JCS_VECTORS.json`, `fixtures/P04_01_CHECKSUM_REPLAY.json`, and `scripts/`: `lab.sh`, `run_c01.sh`, `rebuild_compare.sh`, `port_publication_probe.sh`, `vtlab.py`, `c01_registry.py`, `c01_bcbcti.py`, `c01_isolation.py`, `c01_restart.py`, `c01_cti_envmode.py`, `topology.py`, `verify_artifacts.py`, `compare_runs.py`.

`docs/cloud/core-support/compellio/`: this report, [CLOUD_LAB_ENVIRONMENT_RESULTS.json](CLOUD_LAB_ENVIRONMENT_RESULTS.json), [COMPELLIO_ARTIFACT_PROVENANCE.json](COMPELLIO_ARTIFACT_PROVENANCE.json), [P02_CONTRACT_EVIDENCE_REASSESSMENT.json](P02_CONTRACT_EVIDENCE_REASSESSMENT.json), [P03_CLOUD_ACCEPTANCE_MATRIX.json](P03_CLOUD_ACCEPTANCE_MATRIX.json), [P04_CLOUD_INTEGRATION_RESULTS.json](P04_CLOUD_INTEGRATION_RESULTS.json), [REGISTRY_CHECKSUM_REPRESENTATION_REPORT.md](REGISTRY_CHECKSUM_REPRESENTATION_REPORT.md), [P04_INTERRUPTION_AND_WRITER_PROPOSED_PROTOCOL.md](P04_INTERRUPTION_AND_WRITER_PROPOSED_PROTOCOL.md), [COMPELLIO_CODEX_HANDOFF.md](COMPELLIO_CODEX_HANDOFF.md), and `evidence/C01/` (results, HTTP and RPC JSONL, provenance lists, SHA256SUMS).

## Constraints honoured

- **Data:** synthetic data only, on local chain 31337 only. No production credentials, customer evidence or production keys, and no existing project databases.
- **Windows and infrastructure:** no Windows services, Windows laboratory or shared infrastructure touched.
- **Docker:** no Docker storage repair, no prune and no unrelated restarts.
- **Scope exclusions:** no external scans, no B03-EVAL-3 artifacts and no AI-candidate change. No mocks substituted, and no newer image used.
- **Exposure:** no unauthenticated service published, and no purchases.
- **Git:** no commit, push, merge or PR.
- **Destructive tests:** none run. The root-scalar test, T02, W01 and concurrent writes were not run.
