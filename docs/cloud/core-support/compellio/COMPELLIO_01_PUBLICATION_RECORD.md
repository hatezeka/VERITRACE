# CLAUDE.CORE.COMPELLIO.01 publication record

CLAUDE.CORE.COMPELLIO.01.PUBLICATION · 7 December 2026 · written **before** the publication commit. Post-commit and post-push verification is not recorded here: it is reported in the publication result and can be checked against the remote branch.

## 1. Identity and authorization

| Item | Value |
|---|---|
| Repository | `hatezeka/VERITRACE`. Private visibility was confirmed through the GitHub API before publication (`private: true`) |
| Original architecture baseline | `28968c9e35f5a7b7231825e94e3bf8bea0950558`: `main` and `feature/veritrace-v0-foundation`, both unchanged. It is an **ancestor**, not the immediate parent |
| Publication parent (immediate) | `5341e4263063cb3617e75e8834b0bcf73cc3b72b`, the published P06/P06.01 support package. Local `HEAD` and remote `claude/gifted-faraday-x2pid0` both pointed to it when checked before publication |
| Authorized branch | `claude/gifted-faraday-x2pid0`, existing session branch. No force push, merge or pull request |
| Authorization | The developer's COMPELLIO.01.PUBLICATION directive: focused verification, one commit and a conditional non-force push. The lab was not regenerated and COMPELLIO.02 was not started |
| Commit message | `feat(infrastructure): publish isolated genuine Compellio cloud laboratory and integration evidence` |

## 2. Reviewed file inventory (62 files, all new; no tracked file modified)

| Path | Files | Content |
|---|---|---|
| `infrastructure/cloud-compellio-lab/` | 20 | `README.md`, `compose.yaml`, `artifact-inventory.json`, 2 rebuild Dockerfiles, 2 fixtures, 4 shell and 9 Python scripts (stdlib only) |
| `docs/cloud/core-support/compellio/` (records) | 12 | The 9 COMPELLIO.01 records (including `COMPELLIO_CODEX_HANDOFF.md`), plus 3 written during publication: `COMPELLIO_EXTERNAL_DEFECT_REGISTER.md`, `COMPELLIO_MASTER_ENGINEERING_HANDOFF.md` and this record |
| `docs/cloud/core-support/compellio/evidence/C01/` | 30 | 29 manifested evidence files and `SHA256SUMS` |

**Changes made during publication review.** No experiment result changed, and no evidence file under `evidence/C01/` changed:
- Abbreviated identities in `COMPELLIO_ARTIFACT_PROVENANCE.json` were expanded to full values: the DCAP.Web attestation descriptor `sha256:c27e430913d0c0c7e6d1993e46fe730fd830fb1b024a6841ce41ce40ec4f5f2d`, the native Windows assembly hash and the Asset Explorer source commit.
- The reproducibility wording was qualified in 7 records. The 28/28 repeat ran in a second Compose project on the **same cloud host**, so it is not independent-machine or independent-reviewer validation.
- The R11 orphan-file statement in 2 records was qualified: it was observed by a read-only volume inspection during the session and is not captured in a manifested evidence file.
- R11 is recorded as a write during a **chain outage**, not an unfunded write. The "funds" text is the Registry's misleading error message.
- The external defect register, the Master Engineering handoff and this record were added.

## 3. Security review (completed before staging, in separate commands from the commit)

| Check | Result |
|---|---|
| Lab signer keys | Both ephemeral keys (primary and repeat instance, mode 600, session scratch outside the repository) were compared byte-wise against all files: **0 hits** (59 files scanned before the 3 publication documents were added; the final scan covers all 62). The well-known Anvil development key #0 is also absent |
| Credentials, tokens, keys | No JWTs, URL credentials, GitHub, Anthropic, Slack or AWS token prefixes, PEM blocks or certificate bodies. Keyword hits are documentation of key handling, BuildKit secret-mount syntax, .NET `CancellationToken` frames in upstream stack traces, and upstream DLL file names in hash lists |
| Environment files and storage | No `.env`, `.pem`, `.key`, archive, `.dll`, `.pyc` or `__pycache__` files. No Docker volume contents, container storage, image archives or build directories. Provenance holds only SHA-256 file lists and the publisher's SLSA JSON |
| Personal and customer data | No customer evidence; all data is synthetic (TEST-NET-1 `192.0.2.10` and lab chain 31337). The only e-mail addresses are the upstream publisher's build metadata inside its own published SLSA statements. Internal addresses are only Docker bridge `172.18.0.x` and the egress-probe targets `1.1.1.1` and `8.8.8.8` |
| Host specifics | `rebuild_compare.sh` defaults `VT_PROXY_CA` to a CA bundle **path**. No proxy URL, credential or certificate content is stored. Container environments were never recorded (`topology.py`) |
| Binary content | None; every file is UTF-8 or ASCII text |

## 4. Licence and redistribution review

| Material | Licence | Assessment |
|---|---|---|
| Lab scripts, compose, README, records | VERITRACE-authored | The project-wide licence is still undecided (`docs/integrations/THIRD_PARTY_NOTICES.md`) |
| `rebuild/registry.Dockerfile` | Derived from the DCAP.Web Dockerfile (GPL-3.0) | The header names the upstream revision and the change (pinned bases, secret mount). Acceptable in a private repository. **Before any public distribution, decide the licence of this GPL-derived build file** |
| `rebuild/bcbcti.Dockerfile` | Derived from the bcbcti Dockerfile (Apache-2.0) | The header states the source revision and modifications, as Apache-2.0 §4(b) requires |
| Fixtures | VERITRACE canonical files (copy and derived transport bytes) | Hashes equal the canonical sources (`7356e2af…f8e4`, `b4d20e69…db19`) |
| HTTP evidence, stack-trace excerpts, SLSA statements, file-hash lists | Upstream responses and published metadata, unmodified | Factual test records. No upstream source files or binaries are redistributed. Canonical licence texts are retained under `docs/integrations/licenses/` |
| Runtime images | Not redistributed | Referenced by digest only |

## 5. Manifest and reproducibility verification (before commit)

- `evidence/C01/SHA256SUMS`: **29/29 entries verify**. The manifest set exactly equals the files on disk, with none unlisted and none missing.
- Parsing: 27 JSON files and 5 JSONL files (727 records) parse. All 41 relative Markdown links and anchors resolve. Every evidence and path reference in the JSON records (37) resolves. Bare file-name references in Markdown resolve to the evidence directory or to canonical files (`docs/evidence/P04.01/CHECKSUM_COMPARISON.json`, `docs/integrations/runtime/P04_JCS_VECTORS.json`).
- Canonical files: all 12 read-only file hashes listed in the engineering report equal both their `HEAD` blob and the working tree. `git diff --quiet` and `git diff --cached --quiet` pass.
- Shell syntax: `bash -n` passes on all 4 shell scripts.
  - `shellcheck` is not installed. Installing it was declined by the session's permission policy, so no shellcheck result is claimed.
  - All 9 Python scripts compile.
- Compose: `docker compose config` resolves (offline, with placeholder variables). Every one of the 4 services is pinned by a full 64-hex digest, uses `pull_policy: never`, publishes no ports, drops all capabilities, sets `no-new-privileges` and `restart: "no"`, and attaches only to network `lab` (`internal: true`). The memory, CPU and PID limits are intact:

  | Service | Memory | CPUs | PIDs |
  |---|---|---|---|
  | ethereum | 1 GiB | 1 | 256 |
  | registry-api | 768 MiB | 1 | 256 |
  | bcbcti | 768 MiB | 1 | 256 |
  | evaluator | 256 MiB | 0.5 | 64 |
- Reproducibility: the historical result is preserved: 28/28 outcome metrics identical between `vt-cloudlab-c01` and `vt-cloudlab-c01r` on the same cloud host (`C01_REPRODUCIBILITY_RUN_COMPARISON.json`). The lab was not re-run for publication.

## 6. Laboratory isolation and shutdown

- The Docker daemon is **not running**, so no lab container or network can be live. `/var/lib/docker/containers` is empty.
- The 6 project volumes are **retained**, as directed: `vt-cloudlab-c01_{chain,registry,bcbcti}-data` and `vt-cloudlab-c01r_{chain,registry,bcbcti}-data`.
- Nothing was pruned or deleted, and no other project was touched.
- The signer files stay in session scratch (mode 600) and are not published.

## 7. Historical experiment preservation

- **20 new C01 experiments**, individually:

  | Outcome | Experiments |
  |---|---|
  | PASS (7) | CTI-DISC, R01, J17 (reproduction), CTI-BIND, NET, RST, REPRO |
  | FAIL (5) | CTI-VER, CTI-NEG, CTI-STATUS, CTI-PAGE, CTI-OBJ |
  | FAIL, qualified (1) | JCS: runtime commitment vs the J assertions; reference implementation PASS 15/15 |
  | PARTIAL (1) | T01X: in-run FAIL preserved |
  | Split (1) | CTI-ARTIFACT: binding PASS, retrieval FAIL |
  | CHARACTERIZED (4) | R09, R04, R11 (recovery PASS), CTI-ENV |
  | FINDING (1) | PORT |

  The 13 non-PASS experiments are **not** uniformly FAIL.
- **Native and canonical evidence** (P02, P03, P04.01, P04.02.0x, P06) is untouched. The 10 native resolutions and all native failures are preserved.
- **Supporting counts:**
  - Registry-to-chain checksum comparisons: 9/9 for BCBCTI TARs.
  - Registry and checksum replay: 17/17 fixtures.
  - Rebuild comparisons: Registry 65/65, BCBCTI rc.3 16/16, BCBCTI pin 15/16. The pin's one difference is `appsettings.json`.
- **External defects:** EXT-CTI-01…07 and EXT-REG-01…08 are preserved in [the defect register](COMPELLIO_EXTERNAL_DEFECT_REGISTER.md). No upstream software was patched.

## 8. Acceptance recommendations (unchanged; Codex decides)

**Canonical counts:**
- P02: 28 PASS / 2 PARTIAL.
- P03: 25 PASS / 11 PARTIAL.
- P04: 4 PASS / 10 FAIL / 1 PARTIAL / 1 unexecuted.
- P06: 31 PASS / 1 PARTIAL.

**Candidates:**
- AC-P02-18 and AC-P03-23.
- AC-P03-15, 16, 24 and 30 are conditional on cloud-scope acceptance.

**Ledger:**
- Proposed resolution: REG01.1, REG01.2 (unsigned residual) and REG06.1.
- Stay open unless separately accepted by the canonical phase owner: REG03.1, CTI01.1, CTI01.2, CTI02.1, CTI03.1 and CTI04.1.

P02, P03, P04 and V0.0 are not complete.

## 9. Remaining blockers

**Integration:**
- REG03.1 and CTI01.1, CTI01.2, CTI02.1, CTI03.1, CTI04.1.
- Asset Explorer: no official image.

**Provenance and runtime decisions:**
- Publisher signatures.
- Runtime selection (SD-C01-02).
- The BCBCTI integrated exception.

**Windows host:**
- Docker Desktop and WSL evidence.
- The Windows port-publication assessment (SD-C01-03).

**Not run:**
- T02 interruption.
- W01 writer coordination.
- X06 independent export.
- Configured tenant-gateway coverage.

**Phases and disagreements:**
- P09 and P10 prerequisites.
- SD-C01-01 (RFC 8785 vs lexical commitment).

No T02, W01, destructive or index-damaging test was run during publication.

## 10. Coordination requirements

- **Master Engineering session:** consume [the Master Engineering handoff](COMPELLIO_MASTER_ENGINEERING_HANDOFF.md). Do not merge this branch into the Master Engineering branch. No contact with or interruption of that session took place.
- **Codex:** decisions D1–D10 in [the Codex handoff](COMPELLIO_CODEX_HANDOFF.md). Candidate canonical updates are Codex-owned and were not made.
- **Protected refs:** the remote ref snapshot taken before publication holds 12 refs (`HEAD` plus 11 branches). Only `claude/gifted-faraday-x2pid0` is authorized to move.
