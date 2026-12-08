# VERITRACE F05: independent integration, scientific, performance and black-box evaluation

Evaluator-owned harness for P34, P36, P37 and P38 under Master Architecture V3.0. It drives a frozen candidate
only through its published interfaces: the HTTP API, the independent verifier CLI run as a separate process,
and the candidate's math library run out of process for two-implementation comparisons. It never modifies or
tunes the evaluated product.

> **Independence class: separate-session AI evaluator.** This is not an independent human evaluation. P38's
> independent evaluator, and the two human adjudicators that EXP-09 and EXP-11 require (D01 independent evaluator
> guide §4.1), are still required. The harness cannot replace them.

## What it reuses

The harness reuses the published D01, D02 and D03 frameworks at pinned commits instead of rebuilding them. It
extracts them read-only with `git archive` (see `f05/reuse.py`).

| Framework | Pinned commit | Reused parts |
|---|---|---|
| D01 (scientific) | `d9cf9f6` | SHA-256, RFC 8785 JCS, RFC 9162 Merkle and Ed25519+trust oracles; transparency-dev, cyberphone and Wycheproof vectors from Package C `abc5b7a` |
| D02 (black-box) | `a5db5bd` | HMAC-keyed opaque generator `d02-gen-1`; `SealedReferences` |
| D03 (security and performance) | `3339d8b` | Nearest-rank percentiles |

## Run

You need Linux, PostgreSQL 16 binaries, Python 3.12 or later with the candidate's runtime packages, and root,
because the candidate's lab scripts use `su postgres`. Run this from `validation/f05/`:

```bash
python3 -m f05 run --repo ../.. \
  --candidate-commit <FROZEN_COMMIT> [--patch <published patch>] --label "<label>" \
  --expected-product-tree <TREE> \
  --out runs/<run-id> --private /var/tmp/f05-private/<run-id> \
  --f04-suite <export of security/f04 from feature/veritrace-security-hardening>
```

- **`--out`** receives only sanitized, publishable records:
  - the candidate freeze manifest;
  - `cases.jsonl`;
  - `summary.json`;
  - performance, recovery and security results;
  - `SHA256SUMS`.
- **`--private`** must be outside the repository (enforced). It holds the evaluator-only material, which is never published:
  - the fresh holdout seed;
  - backups;
  - scratch.

## Holdouts

Each run draws a **fresh 256-bit seed** from the OS CSPRNG after the candidate is frozen. Only its salted
commitment is published. Previously disclosed seeds can never be used:

- the D02 public development seed;
- the B03 EVAL-2 seeds 4417 and 5903;
- the B03 EVAL-2 decoding seed 1103.

Each case expectation is fixed before that case executes, and is chained into the published
`expectationChainHead`. All expectations are sealed with D02 `SealedReferences` and opened only after every
execution in the run has finished. A completed run consumes its holdout, so the final candidate needs a new run.

## Statuses

Only these statuses are used: `PASS`, `PARTIAL`, `FAIL`, `BLOCKED` and `NOT_VERIFIED`.

- A scenario with any failing case is `FAIL`.
- `BLOCKED` parts make an otherwise passing scenario `PARTIAL`.
- Measurements that have no approved criterion, such as latency or recovery time, are `NOT_VERIFIED` and are never judged.

Every case names its evidence class:

- `RUNTIME_OBSERVATION_PRODUCT_API_WITH_LABELLED_TEST_DOUBLE_UPSTREAM`
- `RUNTIME_OBSERVATION_PRODUCT_API_LOCAL_ONLY`
- `RUNTIME_OBSERVATION_INDEPENDENT_VERIFIER_CLI`
- `LAB_FIXTURE_LIBRARY_COMPARISON`

These classes are never pooled into one metric.

## Runtime boundaries

The harness runs only in the isolated loopback laboratory, against the candidate's labelled Registry/RPC TEST
DOUBLE. It creates no genuine Registry TAR, submits no STIX object and sends no chain transaction. Fault
injection, crash, restore and audit-tamper steps run only against evaluator-owned lab state.

## Self-tests and reports

- **Self-tests:** `python3 -m pytest -q tests` runs the harness self-tests, including a negative control. A deliberately wrong observation must score as FAIL.
- **Reports:** `python3 tools/fill_reports.py runs/<run> reports/*.md` regenerates every result table in `reports/` from the run files.

Start with [the release-candidate assessment](reports/F05_RELEASE_CANDIDATE_ASSESSMENT.md).
