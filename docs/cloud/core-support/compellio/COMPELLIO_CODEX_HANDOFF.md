# Compellio cloud laboratory: Codex handoff

CLAUDE.CORE.COMPELLIO.01 → Codex · 7 December 2026 · baseline `5341e4263063cb3617e75e8834b0bcf73cc3b72b` · branch `claude/gifted-faraday-x2pid0` (uncommitted when written; publication authorized separately and recorded in [the publication record](COMPELLIO_01_PUBLICATION_RECORD.md))

Codex remains lead integration engineer and acceptance owner. Everything here is a recommendation. No canonical record, count or ledger entry was changed.

## 1. Decisions requested

| # | Decision | Evidence | Claude recommendation |
|---|---|---|---|
| D1 | Is a session-local Docker Engine (linux/amd64, 29.9.3) running the **exact locked images** acceptable scope for non-Windows-specific P03 criteria? | [P03 matrix](P03_CLOUD_ACCEPTANCE_MATRIX.json) | Accept for AC-P03-15, 16, 24 and 30. Windows-specific criteria are not affected |
| D2 | AC-P03-23 (runtime vs source comparison) | CTI status, paging, limits, faults and selected-image evidence | PASS candidate (independent of D1) |
| D3 | AC-P02-18 (BCBCTI wire semantics) | [P02 reassessment](P02_CONTRACT_EVIDENCE_REASSESSMENT.json) | PASS candidate. Defects move to P04/P09 blockers |
| D4 | Ledger: REG01.1 and REG06.1 to RESOLVED_SELECTED_IMAGE_CLOUD | C01-R09, C01-R04, declared-length limit | Accept |
| D5 | Ledger: REG01.2. Does reproducible source-to-image equivalence (65/65 files, rebuilt twice) satisfy "authenticated source-to-build evidence" without a publisher signature? | [Provenance](COMPELLIO_ARTIFACT_PROVENANCE.json) | Accept, recording "unsigned" as a residual |
| D6 | **SD-C01-02:** the authoritative BCBCTI runtime for CTI acceptance: the selected unpatched image `8c486b99`, the native compatibility patch, or a future upstream fix | Native CTI results (including CTI08.1) depended on the 928-line patch. On the selected image, the exception handler is disabled, object routes are unimplemented, artifact URLs are unserved and paging fails | Decide before any further CTI acceptance work. Keep CTI01.1, CTI01.2, CTI02.1, CTI03.1 and CTI04.1 OPEN |
| D7 | BCBCTI integrated exception (lock: `OCI_LABEL_DIFFERS_FROM_P02_PIN`, pending) | rc.3 → pin changes only docs, config and LICENSE (no .cs or csproj changes). Rebuilds are DLL-identical, and only `appsettings.json` differs (the lab sets the removed value explicitly) | The evidence supports granting it for lab use. This package does not grant it |
| D8 | **SD-C01-03:** the canonical compose design publishes loopback ports for services attached only to `internal: true` networks | C01-PORT: silently not published on Engine 29.9.3 | Verify on the approved Windows host, or revise the canonical compose (Codex-owned files; not changed here) |
| D9 | **SD-C01-01:** Guide v1.1 RFC 8785 vs the lexical Registry commitment | [Checksum report](REGISTRY_CHECKSUM_REPRESENTATION_REPORT.md) | Request a version-specific publisher statement. Keep VERITRACE's RFC 8785 boundary separate |
| D10 | Authorize C02-T02I (and optionally T02K, W01, W01C) | [Protocol](P04_INTERRUPTION_AND_WRITER_PROPOSED_PROTOCOL.md) | Run T02I and W01 in a separate project. Authorize W01C only with explicit approval for destructive testing |

## 2. What to rely on, and its scope

- **Selected-image facts** (exact digests, linux/amd64): every C01 result in [P04 results](P04_CLOUD_INTEGRATION_RESULTS.json), repeated in a second, separate-project instance on the same cloud host (28/28; not independent-machine or independent-reviewer validation).
- **Not transferable to the Windows host:** Engine, WSL, host publication and forwarding (AC-P03-05, 06, 07, 14, 29).
- **Not transferable from native:** BCBCTI wire behavior under the native patch.
- **Canonical counts unchanged:**
  - P02: 28 PASS / 2 PARTIAL.
  - P03: 25 PASS / 11 PARTIAL.
  - P04: 4 PASS / 10 FAIL / 1 PARTIAL / 1 unexecuted.
  - P06: 31 PASS / 1 PARTIAL.
  - P09 and P10: blocked.

## 3. Candidate canonical updates (Codex-owned, at Codex's discretion)

1. `OPEN_CONTRACT_EVIDENCE.md`: add a C01 selected-image section with the dispositions per D4–D6, and an annotation that CTI08.1 differs on the selected image.
2. `SOURCE_REGISTER.md`: add SD-C01-02 and SD-C01-03. Update the P04.01 checksum entry with the trimmed-outer-whitespace explanation of `configuration-change`.
3. `image-lock.json`: per D5 and D7 (provenance classification and the integrated exception).
4. `P03_ACCEPTANCE_REASSESSMENT.md` and P02 criteria: per D1–D3.
5. `BLOCKERS.md`: add the selected-image CTI defects (D6), the compose publication design (D8) and X06 (still open).

## 4. How to reproduce

```bash
export VT_LAB_STATE_DIR=/path/outside/repo
infrastructure/cloud-compellio-lab/scripts/run_c01.sh                 # about 12 minutes
infrastructure/cloud-compellio-lab/scripts/rebuild_compare.sh /work   # provenance
python3 -I infrastructure/cloud-compellio-lab/scripts/compare_runs.py <evidence-A> <evidence-B> out.json
```

Images must be pulled by digest first (see the [lab README](../../../../infrastructure/cloud-compellio-lab/README.md)). Committed evidence: `evidence/C01/` with `SHA256SUMS`.

## 5. Known limits of this package

- **No Asset Explorer:** no official image, so none was substituted.
- **Not executed:** the root-scalar Registry hypothesis, T02 interruption, W01 and concurrent writes.
- **Environments:** the Registry ran only in Development, matching the canonical lab. Its Production error bodies were not measured.
- **Evaluator defect:** the in-run T01X Registry lookup was defective and was corrected read-only by C01-CTI-BIND. Both records are kept.
- **Scale:** sizing is bounded at 76 TARs, so production-scale performance is not characterized.

## 6. Validation block

- **Tracked files:** no change (`git diff --quiet` passes). Canonical blob hashes equal `HEAD` (listed in the [engineering report](CLAUDE.CORE.COMPELLIO.01_ENGINEERING_REPORT.md#validation)).
- **Paths written:** only `infrastructure/cloud-compellio-lab/` and `docs/cloud/core-support/compellio/`.
- **Key safety:** the leak scan is clean, and the signer is outside the repository (mode 600, session scratch). Container environments were never recorded.
- **Lab state:** both instances are down, with no containers or networks left. Volumes are kept and nothing was pruned.
- **Git:** no commit, push, merge or PR. **Publication of this package requires separate developer authorization.**
