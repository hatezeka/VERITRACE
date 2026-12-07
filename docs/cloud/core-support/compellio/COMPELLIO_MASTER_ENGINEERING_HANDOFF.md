# Compellio cloud laboratory: Master Engineering integration handoff

CLAUDE.CORE.COMPELLIO.01 → Claude Cloud Master Engineering session · 7 December 2026 · **support package, non-canonical**

Use this to consume the C01 results without repeating them. Codex remains the acceptance owner for P02–P04, and the architecture owner decides production policy. Nothing here changes a canonical status.

## 1. Identity

| Item | Value |
|---|---|
| Repository | `hatezeka/VERITRACE` (private) |
| Branch | `claude/gifted-faraday-x2pid0` |
| Publication commit | The single commit that adds this file. Its parent is `5341e4263063cb3617e75e8834b0bcf73cc3b72b`. Resolve it with `git log -1 --format=%H -- docs/cloud/core-support/compellio/COMPELLIO_MASTER_ENGINEERING_HANDOFF.md` (a commit cannot record its own SHA) |
| Original architecture baseline | `28968c9e35f5a7b7231825e94e3bf8bea0950558` (`main`, `feature/veritrace-v0-foundation`). This is an ancestor of the parent, not the immediate parent |
| Paths | `infrastructure/cloud-compellio-lab/` (lab) and `docs/cloud/core-support/compellio/` (records and evidence). No other path changed |

**Do not merge this branch into the Master Engineering branch.** Read from it, or cherry-pick specific records after Codex accepts them.

## 2. Exact runtime and source identities (linux/amd64)

| Service | Image | Source and licence |
|---|---|---|
| Registry | `ghcr.io/compellio/dcap-web@sha256:3784b77cf3e416f0d289b357ecd01be08916c66d6479be13a7e87927ed2569b7` | DCAP.Web `341ddd7a9b171c89b0411ce63199cb0b41623379` (v0.0.9), GPL-3.0 |
| BCBCTI | `ghcr.io/compellio/bcbcti@sha256:8c486b99d43bd9d27e0ee69d47a02c1eb8b9a6c72e05387f488ae5fb5d00e03d` | `44f6ecc767deba471d34d3a71d273debb033c4b2` (v1.0.0-rc.3). The P02 pin is `0670c345a2ebb01cdeb5ce041bb587f8a0d63871`. Apache-2.0. **Unpatched** |
| Anvil | `ghcr.io/foundry-rs/foundry@sha256:aff5d1fa078d4b90f5b91f22f9476f3766da5e7a398abeefe35c0951b8bde067` | foundry `b0a9dd9ceda36f63e2326ce530c10e6916f4b8a2`, Anvil 1.5.1-stable, chain 31337 |
| Evaluator | `python@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e` | python 3.13.18-alpine (stdlib only) |

**Provenance** (byte-level agreement; **not** signed publisher provenance):

| Comparison | Result |
|---|---|
| Registry source → image | 65/65 `/app` files identical |
| BCBCTI rc.3 `44f6ecc7` → image | 16/16 identical |
| BCBCTI pin `0670c345` → image | **15/16**. `BCBCTI.dll` is identical (`09e7e7a362c79434036889655672bf361141cacc954451c348673250f28cec94`). `appsettings.json` differs: the image has `344c5361…88d2` and the pin rebuild has `37b83adf…3d15`, because the pin removes `"MaxConcurrentIngestions": 1`. The lab sets that value explicitly |

The SLSA v1 records of both images are unsigned. For the Registry image, a cosign or attestation tag lookup and an OCI referrers lookup both returned 404; that lookup is not recorded for BCBCTI. The supply chain is therefore not fully verified. Records are in [provenance](COMPELLIO_ARTIFACT_PROVENANCE.json) and `evidence/C01/provenance/`.

## 3. Lab configuration and reproduction

**Configuration:**
- `infrastructure/cloud-compellio-lab/compose.yaml`: project `vt-cloudlab-c01`, internal network `lab`, no host ports, `cap_drop: ALL`, `no-new-privileges`, memory, CPU and PID limits, `pull_policy: never`.
- Image and fixture inventory: `artifact-inventory.json`.
- Usage: [lab README](../../../../infrastructure/cloud-compellio-lab/README.md).

**Reproduction:**

```bash
export VT_LAB_STATE_DIR=/path/outside/the/repository
infrastructure/cloud-compellio-lab/scripts/run_c01.sh
```

```bash
infrastructure/cloud-compellio-lab/scripts/rebuild_compare.sh /work/dir
```

```bash
python3 -I infrastructure/cloud-compellio-lab/scripts/compare_runs.py <evidence-A> <evidence-B> out.json
```

Pull the four images by digest first. The lab generates its own ephemeral signer, and no key is in the repository. Use `VT_LAB_PROJECT=<name>` for a separate instance.

The recorded 28/28 repeat was a second Compose project **on the same cloud host**. It is not independent-machine or independent-reviewer validation.

## 4. Registry representation finding, and the proposed integrity separation

- **Observed:** the Registry commits `SHA-256(UTF-8 of the submitted JSON root text, outer whitespace trimmed)`.
  - 17/17 against that qualified representation.
  - 16/17 against exact submitted bytes. `configuration-change` had outer CR LF, space and tab.
  - 2/17 RFC 8785.
- **Accepted and committed:** duplicate member names (J10) and `1e400` (J11-1). `NaN` is rejected.
- **The `canonicalized` route equals `raw`.**
- See [checksum report](REGISTRY_CHECKSUM_REPRESENTATION_REPORT.md) and SD-C01-01.

**Proposed separation (requires architecture-owner approval; not adopted):**
1. **Internal canonical integrity:** VERITRACE's own RFC 8785 boundary, as already specified. Validate the input and reject duplicate names and non-finite numbers before any external submission.
2. **External Registry representation integrity:** verify `0x` + SHA-256 of the exact `GET /api/v1/TAR/version/raw/{id}:{v}` bytes equals `getChecksum(v−1)` on chain. Never re-serialize.

External Registry behavior does **not** define VERITRACE's internal canonicalization policy.

## 5. External dependency defects

All are defects of the pinned **external** images and none is a VERITRACE defect. Each has its runtime, experiment, expected and actual behavior, evidence, implications and limits in the [defect register](COMPELLIO_EXTERNAL_DEFECT_REGISTER.md).

**BCBCTI:**
- EXT-CTI-01: invalid input returns 500.
- EXT-CTI-02: invalid objects are committed.
- EXT-CTI-03: object and version retrieval return 500.
- EXT-CTI-04: artifact URLs return 404.
- EXT-CTI-05: a missing status returns 500.
- EXT-CTI-06: paging has no `next` and the walk does not terminate.
- EXT-CTI-07: conflicting and older versions are committed.

**Registry:**
- EXT-REG-01: DELETE returns 204 and does nothing.
- EXT-REG-02: find is unbounded.
- EXT-REG-03: a write during a chain outage gives a misleading "funds" 500 and leaves an orphan file.
- EXT-REG-04: duplicate keys are accepted.
- EXT-REG-05: `1e400` is accepted.
- EXT-REG-06: the commitment is lexical.
- EXT-REG-07: error media are inconsistent.
- EXT-REG-08: there is no authentication.

## 6. Experiment inventory (20 new, all C01-*)

| Outcome | Experiments |
|---|---|
| PASS (7) | CTI-DISC, R01, J17 (reproduction), CTI-BIND, NET, RST, REPRO |
| FAIL (5) | CTI-VER, CTI-NEG, CTI-STATUS, CTI-PAGE, CTI-OBJ |
| FAIL, qualified (1) | JCS: the runtime commitment fails the J assertions, while the reference implementation passes 15/15 |
| PARTIAL (1) | T01X: the in-run FAIL is preserved |
| Split (1) | CTI-ARTIFACT: digest binding PASS, retrieval FAIL |
| CHARACTERIZED (4) | R09 (0 chain side effects in 23 cases), R04, R11 (recovery PASS), CTI-ENV |
| FINDING (1) | PORT |

Details are in [P04 results](P04_CLOUD_INTEGRATION_RESULTS.json).

## 7. Acceptance recommendations (Codex decides)

**Canonical counts are unchanged:**
- P02: 28 PASS / 2 PARTIAL.
- P03: 25 PASS / 11 PARTIAL.
- P04: 4 PASS / 10 FAIL / 1 PARTIAL / 1 unexecuted.
- P06: 31 PASS / 1 PARTIAL.

**Candidates:**
- AC-P02-18 is a candidate. AC-P02-23 stays PARTIAL.
- AC-P03-23 is a candidate.
- AC-P03-15, 16, 24 and 30 are conditional on Codex accepting the cloud lab as scope (D1).

**Ledger:**
- Proposed for resolution (RESOLVED_SELECTED_IMAGE_CLOUD): REG01.1, REG01.2 (with "unsigned" recorded as a residual) and REG06.1.
- Stay open: REG03.1 (narrowed), CTI01.1, CTI01.2, CTI02.1, CTI03.1 and CTI04.1.

P02, P03, P04 and V0.0 are **not** complete.

## 8. Decisions required (D1–D10, full text in the [Codex handoff](COMPELLIO_CODEX_HANDOFF.md))

| # | Decision |
|---|---|
| D1 | Cloud-lab scope for non-Windows P03 criteria |
| D2 | AC-P03-23 |
| D3 | AC-P02-18 |
| D4 | REG01.1 and REG06.1 |
| D5 | REG01.2 without a publisher signature |
| D6 | BCBCTI runtime selection (SD-C01-02, below) |
| D7 | BCBCTI integrated exception (`OCI_LABEL_DIFFERS_FROM_P02_PIN`) |
| D8 | Compose publication design (SD-C01-03) |
| D9 | Publisher statement on RFC 8785 vs the lexical commitment (SD-C01-01) |
| D10 | Authorization of C02-T02I, T02K, W01 and W01C |

**Runtime-selection alternatives (D6):**

| Option | Consequence |
|---|---|
| A. Selected unpatched image `8c486b99…` | Matches the lock and needs no VERITRACE-owned modification. EXT-CTI-01…07 stand, so the CTI items cannot close |
| B. VERITRACE compatibility patch on `0670c345` (the native 928-line diff) | Restores the routes and error handling that native P04.02.0x relied on. It needs a patched-image build with its own provenance and an Apache-2.0 modification notice, and it re-runs the CTI checks on that image. VERITRACE then owns the patch |
| C. Future upstream fix | Wait for a publisher release, then re-pin, rebuild-compare and re-run. The timing is outside VERITRACE's control |

## 9. Remaining blockers and obligations

**Integration:**
- REG03.1, CTI01.1, CTI01.2, CTI02.1, CTI03.1, CTI04.1.
- Asset Explorer: there is no official image. The source is `02bebaa65129338f59dc2b3f29464188606c0636`; nothing was substituted.

**Provenance and runtime decisions:**
- Publisher signatures.
- Runtime selection (D6).

**Windows host:**
- Docker Desktop and WSL evidence.
- The Windows port-publication assessment.
- AC-P03-05, 06, 07, 14 and 29.

**Not yet run:**
- T02 interruption.
- W01 writer coordination.
- X06 independent export.
- Configured tenant-gateway coverage.

**Phases and disagreements:**
- P09 and P10 prerequisites.
- SD-C01-01, SD-C01-02 and SD-C01-03.

## 10. Do not duplicate

These are already measured on the exact selected images; reuse the evidence:
- The J17 replay of the 17 P04.01 fixtures.
- The RFC 8785 vector replay.
- The Registry rebuild comparison and both BCBCTI rebuild comparisons.
- The R09 negative and limit matrix, R04 sizing and the R11 chain-outage mapping.
- BCBCTI DISC, NEG, ENV, STATUS, PAGE, OBJ, VER, BIND and ARTIFACT.
- Network isolation, same-state restart, the port-publication probe and the 28-metric repeat.

Re-run them only if an image digest, source pin or Engine platform changes.

## 11. Separately authorized experiments (not run; do not run without explicit authorization)

| ID | What | Why authorization is needed |
|---|---|---|
| C02-T02I | Interruption by pausing mining ([protocol](P04_INTERRUPTION_AND_WRITER_PROPOSED_PROTOCOL.md)) | Canonical T02 scope |
| C02-T02K | Kill the Registry during a pending transaction | Process interruption |
| C02-W01 | Serialized shared-writer admission | Canonical W01 scope |
| C02-W01C | Truly concurrent writers | Destructive: can corrupt the lab index |
| Root-scalar Registry test | Submit `true`, `null` or a string as the JSON root | Destructive: may make the index unreadable |
| Registry Production-mode error bodies | Non-writing probes | New runtime execution |
| Unfunded-signer write | Distinct from the R11 outage case | New runtime execution |
| Windows-host checks | AC-P03-05/06/07/14/29, SD-C01-03 | Approved Windows laboratory only |
