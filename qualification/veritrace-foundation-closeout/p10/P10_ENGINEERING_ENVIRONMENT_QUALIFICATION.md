# P10 engineering-environment qualification (candidate)

**Status: PREPARED and partly executed. P10 remains PLANNED**; it depends on P09. No shared CI was changed: the repository has no `.github/workflows` on any branch, and the two candidates here are stored outside that path, so they are inert until adopted.

## What was executed (8 December 2026, Claude Cloud workspace)

| Check | Tool | Result | Record |
|---|---|---|---|
| Toolchain on a clean clone of `main@28968c9` | `tools/bootstrap_check.sh` | git 2.43.0, Python 3.13.18, pytest 9.1.1, Node 22.23.5, npm 10.9.9, PostgreSQL 16.15, Docker 29.10.1 PASS; .NET absent (WARN) | [results/BOOTSTRAP_TOOLCHAIN.json](results/BOOTSTRAP_TOOLCHAIN.json) |
| Foundation clean-checkout qualification of `main@28968c9` | `tools/qualify_foundation.py` | **31 PASS, 0 FAIL**, 1 INFO, 1 NOT_PRESENT. 293 tracked files (manifest `ae342f08…`); 104 JSON and 20 JSONL files parse; 21 canonical denominators match; all story, scenario, requirement, capability, workflow, gate, control, BB and EXP references resolve; dependency graph acyclic with the P09→P04 edge; 1,133 relative links resolve except 11 deliberately git-ignored targets; image digests and package-lock integrity fields present; zero secrets or Anvil development keys | [results/FOUNDATION_CLEAN_CHECKOUT_main_28968c9.json](results/FOUNDATION_CLEAN_CHECKOUT_main_28968c9.json) |
| Declared test entry points, pinned commits, offline | `tools/run_entry_points.py` + `entry_points.json` | 11 suites declared. **EP-09 product suite 502/502 PASS twice**, each on a fresh disposable PostgreSQL 16 cluster (TEST DOUBLE only). **EP-01 linux-lab commitment 15/15 PASS twice.** 9 suites PREREQUISITE_MISSING | [results/ENTRY_POINT_RESULTS.json](results/ENTRY_POINT_RESULTS.json) |

Both disposable clusters were stopped and deleted after the runs.

## Why 9 suites could not run offline

| Suite | Missing on the host | Declared provisioning |
|---|---|---|
| EP-02 mathematical engines | hypothesis, rfc8785 (host has cryptography 50.0.1; lock pins 51.0.1) | `requirements.txt` + `requirements-dev.txt`, hash-locked |
| EP-03 B01 ML | skops | `requirements-dev.lock`, hash-locked |
| EP-04 B02 NLP, EP-05 B03 LLM/RAG, EP-06 D01 | hypothesis | `requirements-dev.lock`, hash-locked |
| EP-07 D02 black-box | rfc8785 | `requirements.lock`, hash-locked |
| EP-08 D03 security/performance | rfc8785, hypothesis | `requirements.lock`, hash-locked |
| EP-10 frontend prototype, EP-11 product frontend | `node_modules` (lockfile present) | `npm ci` against the registry or an offline cache |

The runner refused to substitute packages. This is the main P10 finding: **every research and validation suite is reproducible only with package-index access or a prepared, hash-verified wheelhouse and npm cache.** The product suite ran because its lock (9 packages, versions only, no hashes) matched the host exactly.

## Findings that P10 acceptance must close

1. **Provisioning.** No wheelhouse or approved egress exists for the hash-locked suites (V0-16).
2. **No shared CI.** Candidates: [foundation-qualification.yml](ci-candidates/foundation-qualification.yml) (read-only, no installs) and [entry-points.yml](ci-candidates/entry-points.yml) (hash-locked installs, product suite on PostgreSQL 16). Third-party actions must be pinned to reviewed commit SHAs before adoption; tags are used in the candidates only because SHAs could not be verified offline.
3. **No integration line.** Product code exists on five divergent branches (MEC05, F02, F03, F04 and the MEC04 branch); there is no combined build to reproduce (V0-16).
4. **Dependency divergence.** Prototypes pin `cryptography==51.0.1` with hashes; the product lock pins `cryptography==50.0.1` without hashes (SD-QC-11). F04 also records a PostgreSQL 16.15 advisory (F04-DEP-01) affecting the laboratory clusters.
5. **Official artifacts out of band.** SRC-01 cannot run in any clean checkout until C, T and G are supplied to the runner (ER-02).
6. **Isolation note.** The linux-lab suite imports from its working directory, so its documented command cannot use Python's isolated mode; several suites read repository-root evidence and catalogs, so the runner extracts the whole commit tree.

## Reproducibility procedure

```bash
# 1. Clean clone and toolchain (no network needed after the clone)
git clone <repo> vt && cd vt && git checkout qualification/veritrace-foundation-closeout
bash qualification/veritrace-foundation-closeout/p10/tools/bootstrap_check.sh --json /tmp/toolchain.json

# 2. Foundation qualification of any commit (exclude this package from content checks)
python3 -I qualification/veritrace-foundation-closeout/p10/tools/qualify_foundation.py \
  --repo . --out /tmp/foundation.json --exclude-prefix qualification/

# 3. Entry points from their pinned commits (fetch the branches first; work dir outside the repo)
git fetch origin '+refs/heads/*:refs/remotes/origin/*'
VT_LAB_DIR=/var/tmp/veritrace-lab-$RANDOM python3 -I \
  qualification/veritrace-foundation-closeout/p10/tools/run_entry_points.py \
  --repo . --manifest qualification/veritrace-foundation-closeout/p10/entry_points.json \
  --work /tmp/vt-entry --out /tmp/entry.json
# EP-09 needs root (it runs PostgreSQL as the postgres OS user) and creates a disposable
# loopback cluster under VT_LAB_DIR; stop it afterwards with product/scripts/lab-postgres.sh stop.

# 4. Two-run check: repeat step 3 with a new VT_LAB_DIR and --work; compare status and test counts.
```

Acceptance of a reproduction: same commit and path tree hashes, same status per suite, same test counts. Log digests are recorded but are not expected to match (timings).
