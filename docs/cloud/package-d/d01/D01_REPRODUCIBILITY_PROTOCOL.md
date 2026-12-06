# D01 reproducibility protocol

## 1. What must reproduce

| Item | Expectation | Verified here |
|---|---|---|
| `resultDigest` per experiment | Bit-identical across repeated runs and Python versions, for the same configuration, source and dependency lock | Yes. Two runs per version. Python 3.12.3 and 3.13.18 give identical digests for all 12 (table below). |
| `verify-manifest` | Re-derives the digest, re-verifies the seal commitment and re-checks the PASS rule from the recorded runs | `OK` for all 12 on both versions |
| Test suite | 197 tests pass | 197 passed on 3.12.3 and on 3.13.18 |
| Mutation check | Unmutated baseline passes; 24/24 mutants killed | Yes on both versions (`runs/d01-evidence/mutation-py31{2,3}.json`) |

### Result digests (Python 3.12.3 = Python 3.13.18)

| Experiment | `resultDigest` prefix |
|---|---|
| EXP-01 | `6874f0a2debfef8d` |
| EXP-02 | `121803469a19b287` |
| EXP-03 | `41dd7600433a5cca` |
| EXP-04 | `3c815322fa0ed2b4` |
| EXP-05 | `db28a02ef210b95a` |
| EXP-06 | `ec356f4b1de5a22f` |
| EXP-07 | `2e3f3fed07a222a2` |
| EXP-08 | `8db02393b1d8229c` |
| EXP-09 | `e00f8036301495ef` |
| EXP-10 | `37d558b20507e9e6` |
| EXP-11 | `7cc3bda6454b7ae4` |
| EXP-12 | `ce1cb2372f6e5acf` |

The full digests are in `prototypes/validation/scientific/runs/d01-evidence/py31{2,3}/summary.json`. The SHA-256 of every retained evidence file is listed in `prototypes/validation/scientific/runs/d01-evidence.sha256`.

## 2. Manifest contents (per result)

Each manifest records the following:

- source commit and working-tree-dirty flag (`true` here, because the D01 files are uncommitted by directive);
- implementation digest (SHA-256 over the `src/` tree);
- configuration digest and seed;
- fixture input digest and expected-answer digest;
- the seal commitment and its salt, revealed after scoring;
- dataset identifier and kind (`SYNTHETIC`);
- reference-engine commit and extraction digest, where used;
- dependency versions;
- Python version, platform, CPU model and logical CPU count;
- limits.

## 3. What is excluded from the digest, and why

| Excluded | Reason |
|---|---|
| `startedAt`, `finishedAt` | wall-clock time |
| per-run `wallSeconds`, `maxRssKb`, processing-latency metrics | timing and memory noise |
| `fixtures.sealSalt`, `fixtures.sealCommitment` | random per run. They are still published, and `verify-manifest` re-checks that the commitment opens to the expected-answer digest. |
| `extraChecks[*].measurements` (EXP-12 benchmark) | timing values. Counts, failures and timeouts stay inside the digest. |
| `manifest` | it contains the digest inputs listed above. The digest-relevant parts (input, expected, implementation and config digests) are included through the stable body. |

## 4. Environment used

| Item | Value |
|---|---|
| Host | Linux 6.18 cloud container, Intel Xeon @ 2.10 GHz, 4 logical CPUs |
| Python | 3.12.3 and 3.13.18, in separate virtual environments |
| Dependencies | Hash-pinned lock reused from Package C (`requirements.lock`, `requirements-dev.lock`), installed with `--require-hashes --only-binary :all:`. Runtime: `cryptography` 51.0.1 (bundled OpenSSL 4.1.1), `cffi` 2.1.1, `pycparser` 3.12, `rfc8785` 0.1.4. Dev: `pytest` 9.2.0, `hypothesis` 6.170.28, `coverage` 7.18.0 and their pinned transitive packages. |
| Network | None used by the harness. A test runs EXP-09 with sockets disabled. |
| Package C engines | Commit `abc5b7a4b4e5594502e04742524b4d075ae79ffb`, extracted read-only with `git archive` into the gitignored `runs/scratch/` |

## 5. Procedure for a third party

1. Check out the published D01 commit (once publication is authorized), then `cd prototypes/validation/scientific`.
2. Create a Python 3.12 or 3.13 virtual environment. Install both lock files with `--require-hashes --only-binary :all:`.
3. Fetch the read-only reference refs:

   ```bash
   git fetch origin research/veritrace-mathematics research/veritrace-ml research/veritrace-nlp research/veritrace-llm feature/veritrace-frontend
   ```

   Do not check these refs out or merge them.
4. Run the harnesses and verify the manifests:

   ```bash
   PYTHONPATH=src python -m veritrace_d01 run-all --configs configs --out runs/repro
   ```

   ```bash
   PYTHONPATH=src python -m veritrace_d01 verify-manifest runs/repro/EXP-*.result.json
   ```
5. Compare each `resultDigest` in `runs/repro/summary.json` with the table above. A difference means at least one of the following changed:
   - the configuration;
   - the implementation (compare `implementationDigest`);
   - the dependency behaviour;
   - a reference commit.

   Investigate the difference. Do not overwrite the reference results.
6. Run the test suite and the mutation check:

   ```bash
   python -m pytest
   ```

   ```bash
   python tools/mutation_check.py
   ```

## 6. Known limits

- The digests are reproducible only against the same `implementationDigest`. Any source change, including a comment, changes the implementation digest but not necessarily the `resultDigest`.
- The benchmark timings (EXP-12) are environment-specific and not reproducible bit-for-bit. Only their structure and counts are reproducible.
- The Python versions tested are only 3.12 and 3.13, on Linux only. Windows and macOS were not tested: the worker limits use POSIX `resource`.
