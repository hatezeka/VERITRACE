# Reviewing VERITRACE (github.com/hatezeka/VERITRACE)

This guide is for BlockJump Challenge 3 reviewers who want to run VERITRACE (github.com/hatezeka/VERITRACE)
themselves.

**Code under review:** annotated tags on branch `integration/veritrace-total-remediation`.
- `veritrace-challenge3-submission-v6` is the current code: v5 plus NLP extraction and ML inference run by the
  product in the laboratory (section 1b). It changes no genuine-run path.
- `veritrace-challenge3-submission-v5` (commit `6ed1c4e`) is the build of the genuine runs. Over the first tag it
  adds three optional paths, each with a genuine run:
  - **A TAR Profile named in `@context`.** Its genuine run (AUTH-03, on v2) is recorded in
    `docs/evidence/COMPETITION_GENUINE_PROFILE/`.
  - **BCBCTI submission from the product.** The genuine run on v5 (AUTH-08) passed 10 steps with 0 failures. BCBCTI
    created one TAR and listed it in its manifest; VERITRACE read that TAR back from the Registry, found the
    object's digest in it and bound it to the chain: `VERIFIED`. See
    `docs/evidence/BCBCTI_PRODUCT_SUBMISSION_GENUINE_V5/`. Earlier runs: v3 (AUTH-05) partial, v4 (AUTH-06) 10/0
    with the TAR not yet verified.
  - **The Etherlink Shadownet testnet path.** The genuine run on v5 (AUTH-09) is complete: profile and manifest TAR
    on Shadownet, 38 steps with 0 failures, and the standalone verifier returned `VERIFIED` (3 confirmations,
    `PUBLIC_TESTNET_DEPTH`). See `docs/evidence/COMPETITION_TESTNET_V5/`. The Registry's chain URL pointed at a
    loopback relay that only delays a missing deployment receipt (see `docs/competition/PUBLIC_TESTNET_RUNBOOK.md`);
    in this run it held nothing. Earlier runs are partial:
    - v3 (AUTH-04) stopped on an unbounded log query, a product defect fixed in v4
      (`docs/evidence/COMPETITION_TESTNET/`);
    - v4 (AUTH-07) stopped because the genuine Registry answered HTTP 500 after creating the contract
      (`docs/evidence/COMPETITION_TESTNET_V4/`).
- `veritrace-challenge3-submission` (commit `c4bc920`) is the commit on which the genuine Registry run in
  `docs/evidence/COMPETITION_GENUINE/` was made. Tags v2 to v4 are intermediate builds.

Unless a tenant registers a TAR profile, every tag builds the same evidence-manifest payload.

The guide has two paths.

1. **Synthetic path (about five minutes).** Uses the bundled, labelled Registry TEST DOUBLE. No Compellio
   software is needed. Every commitment it produces is labelled `SIMULATED_COMMITMENT_TEST_DOUBLE`.
2. **Your own Registry path.** Uses a Compellio Registry and a local Anvil chain that you start yourself from the
   pinned image. VERITRACE observes them, records what it observed as labelled laboratory pins, and treats the
   Registry as genuine only if no TEST DOUBLE signal is observed.

Both paths run on one Linux x86-64 host, on loopback addresses only, with synthetic data. Requirements:

- PostgreSQL 16 server binaries in `/usr/lib/postgresql/16/bin` (for example the Debian or Ubuntu package
  `postgresql-16`) and root, because the lab script switches to the `postgres` user;
- CPython 3.12 with `venv`. The dependency locks are qualified for 3.12; other versions may lack a locked wheel;
- network access to PyPI once, for the hash-checked install below;
- for path 2 only: Docker and Foundry (`anvil`, `cast`).

Check out the code under review first:

```bash
git clone https://github.com/hatezeka/VERITRACE.git && cd VERITRACE
git checkout veritrace-challenge3-submission-v6        # v5 (6ed1c4e, genuine runs) plus NLP and ML in the product
```

Then install the locked dependencies once, from the repository root. Every package is hash-checked and only wheels
are accepted. Keep the environment active for both paths:

```bash
cd product
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes --only-binary :all: -r requirements.lock -r requirements-test.lock
cd ..
```

## 1. Synthetic path (TEST DOUBLE)

**One command.** `sudo product/scripts/reviewer-quickstart.sh --with-tests` does everything in this
section: install, lab, the 42-step workflow, the regression suite, a summary and the stop. It ends with
`REVIEWER QUICKSTART: PASSED` or says what failed. Without `--with-tests` it takes about two minutes after the install.
Expected suite result on tag v6: **748 passed** (743 on v5). Without Node.js and Go on `PATH` it is **745 passed, 3 skipped**: the
skipped tests are the optional independent oracles (two RFC 8785 checks against Node.js, one Keccak check against Go),
and a skip is not a failure. On v5 the clean install on Ubuntu 24.04 with CPython 3.12.3 gave 740 passed, 3 skipped.

The same steps, one by one:

```bash
cd product
export LAB_DIR="$(mktemp -d)"
scripts/lab-up.sh fresh --double
python3 scripts/e2e_workflow.py --credentials "$LAB_DIR/credentials.json" --trust "$LAB_DIR/trust.json" \
  --out "$LAB_DIR/e2e" --registry-control http://127.0.0.1:26061      # 42 checked steps, incl. tamper -> FAILED
PYTHONPATH=src python3 -m pytest -q tests                             # product regression against the lab
scripts/lab-up.sh stop                                               # stops the app and the TEST DOUBLE
scripts/lab-postgres.sh stop                                         # stops this lab's PostgreSQL (port 55432)
cd ..
```

Adding `--tar-profile` to the workflow (on a fresh lab) first registers the VERITRACE evidence-manifest TAR
profile. The manifest TAR then names that profile in `@context`, and the verifier checks the reference. That run
has 46 checked steps.

Readiness reports `UP_TEST_DOUBLE` and `genuine_compellio: false`. That is the expected result for this path.

### 1b. NLP extraction and ML inference in the product (from tag v6)

On the same laboratory, after `lab-up.sh fresh --double`:

```bash
python3 -m veritrace ai register-synthetic-model --tenant lab-alpha --submitted-by analyst   # ~1 min
python3 scripts/ai_lab_flow.py "$LAB_DIR/credentials.json" b01-synthetic 1
```

- **NLP** (`POST /api/v1/ai/nlp/evidence/{id}/extract`, `GET /api/v1/ai/nlp/jobs/{job}`): a forensic examiner asks
  for extraction on a sealed text evidence item, naming its exact version, SHA-256, purpose and case. The job goes
  through the shared admission queue; the worker re-reads the vault bytes, runs the rule-based B02 extractor in a
  resource-limited subprocess, and stores one IN-06 result. Findings are textual assertions with exact byte spans,
  never facts.
- **ML** (`GET /api/v1/ai/ml/models`, `POST /api/v1/ai/ml/models/{id}/{ver}/transitions`,
  `POST /api/v1/ai/ml/models/{id}/{ver}/infer`, `GET /api/v1/ai/results/{job}`): the CLI trains a B01 Random Forest
  on the **synthetic** generator and registers it as a CANDIDATE with its validation report. A second analyst
  validates it, and a SOC manager approves it; the submitter cannot approve, and the database refuses any state
  change without its lifecycle event. Inference loads the bundle only if every digest matches, and runs it on the
  exact vault unit. The result is advisory (`ADVISORY_ONLY`) and names `SYNTHETIC` as its training data.

Limits: the NLP limits are laboratory provisional; the model is trained on synthetic data only and says nothing
about real incidents; no LLM runs in the product (no authorized model); the console does not yet show these results.

## 2. Your own Registry path

### 2.1 Start a local chain and the pinned Registry

Use a fresh working directory. Nothing here needs network access beyond pulling the image once.

```bash
W="$(mktemp -d)"
# Local laboratory chain. On this path (the default --network lab) VERITRACE accepts chain 31337 only and
# refuses public networks. The Shadownet testnet is a separate, opt-in path (see Limitations).
anvil --host 127.0.0.1 --port 28545 --chain-id 31337 --config-out "$W/anvil-config.json" --silent & ANVIL_PID=$!
# Record the genesis hash now, as your provisioning record (Foundry's cast):
GENESIS="$(cast block 0 --field hash --rpc-url http://127.0.0.1:28545)"; echo "$GENESIS"

# Compellio Registry (compellio/DCAP.Web at 341ddd7a), the pinned image digest from
# infrastructure/compellio/config/image-lock.json. Configuration as in infrastructure/compellio/linux-lab/lablib.py.
mkdir -m 0777 "$W/registry-data"
export DCAP__PrivateKey="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["private_keys"][0])' \
  "$W/anvil-config.json")"     # an Anvil development key for the local chain only
docker run --rm -d --name vt-reviewer-registry --network host --read-only --tmpfs /tmp --cap-drop ALL \
  --security-opt no-new-privileges -v "$W/registry-data:/data" \
  -e ASPNETCORE_ENVIRONMENT=Production -e ASPNETCORE_URLS=http://127.0.0.1:26060 -e DCAP__StoragePath=/data/ \
  -e DCAP__BlockchainUrl=http://127.0.0.1:28545/ -e DCAP__BlockchainId=31337 \
  -e DCAP__UriPrefix=http://127.0.0.1:26060/ -e DCAP__PrivateKey \
  ghcr.io/compellio/dcap-web@sha256:3784b77cf3e416f0d289b357ecd01be08916c66d6479be13a7e87927ed2569b7
```

### 2.2 Bring VERITRACE up against it

```bash
cd product
export LAB_DIR="$(mktemp -d)"
scripts/lab-up.sh fresh --registry http://127.0.0.1:26060 --rpc http://127.0.0.1:28545 \
  --expect-genesis "$GENESIS" --single-tar
```

Before it touches the lab database, `lab-up.sh` runs a read-only observer. The observer:

- sends GET requests to the Registry and read-only JSON-RPC calls to the chain, and never writes to either;
- refuses non-loopback URLs, an unreachable upstream, a chain other than 31337, or a genesis hash that differs
  from `--expect-genesis`. When it refuses, nothing is written and the lab is not changed;
- writes `$LAB_DIR/upstream.env` and `$LAB_DIR/upstream-pins.json`, and prints a table titled
  `LABORATORY PINS`. Each value in the table carries its provenance:

| Pin | Provenance |
|---|---|
| `VERITRACE_CHAIN_ID` | `OBSERVED_AT_SETUP` |
| `VERITRACE_GENESIS_HASH` | `OBSERVED_AND_MATCHED_PROVISIONING_RECORD` with `--expect-genesis`, otherwise `OBSERVED_AT_SETUP_TRUST_ON_FIRST_USE` |
| `VERITRACE_EXPECTED_TAR_CODE_SHA256`, `VERITRACE_EXPECTED_CREATION_CODE_SHA256`, `VERITRACE_CREATION_CODE_LENGTH` | `REFERENCE_PIN_DCAP_WEB_341DDD7A` (runtime `20f41f90…`, creation `e3da2f68…`, length 8690), or `TEST_DOUBLE_SOURCE_CONSTANT` when the TEST DOUBLE is observed |
| `VERITRACE_UPSTREAM_KIND` | `GENUINE_LAB` only when no TEST DOUBLE signal was observed, otherwise `TEST_DOUBLE` |

A fresh Registry has no TAR yet, so setup cannot observe the contract code. The first commitment's verification
observes the runtime and creation code and compares them with these pins. If a TAR already exists, pass
`--reference-tar urn:tar:eip155.31337:0x…` and setup observes the code and refuses a mismatch.

`--single-tar` records the operator decision `VERITRACE_BATCH_ANCHORING=false`. Each evidence manifest then
produces one TAR and no Merkle-batch TARs.

Then check readiness:

```bash
curl -s -H 'Host: 127.0.0.1' http://127.0.0.1:8780/health/ready | python3 -m json.tool
```

`dependencies.registry.genuine_compellio` is `true` only if the configuration declares `GENUINE_LAB` and the
Registry does not identify as the TEST DOUBLE. Readiness re-checks this on every probe.
`dependencies.chain_trust.genesis_observed` should be `MATCHES_PIN`.

### 2.3 Run the workflow

```bash
python3 scripts/e2e_workflow.py --credentials "$LAB_DIR/credentials.json" --trust "$LAB_DIR/trust.json" \
  --out "$LAB_DIR/e2e-genuine" --require-genuine
scripts/lab-up.sh stop
scripts/lab-postgres.sh stop
docker stop vt-reviewer-registry; kill "$ANVIL_PID"     # your Registry and Anvil
```

`--require-genuine` stops before any write unless readiness reports the genuine Registry, a single TAR per
manifest, current migrations and a pinned chain. Fault-injection steps exist only for the TEST DOUBLE, so they
are not run on this path. The 42-step count applies to the synthetic path.

## Limitations

- Laboratory pins configure the isolated laboratory only. They are not production trust configuration.
- Setup records only that no TEST DOUBLE signal was observed. It does not prove that an endpoint is genuine
  Compellio software. The code pins of the qualified build are the identity check, at the first commitment's
  verification or with `--reference-tar`.
- Without `--expect-genesis`, the genesis hash is trusted on first use.
- The genuine runs use the local laboratory chain 31337 under the `LAB_ANVIL_INCLUSION` policy. That policy is not
  production finality.
- The Shadownet testnet path (`lab-up.sh fresh --testnet`, chain 127823) has one complete genuine run, on v5
  (`docs/evidence/COMPETITION_TESTNET_V5/`), and two earlier partial ones (`docs/evidence/COMPETITION_TESTNET/`,
  `docs/evidence/COMPETITION_TESTNET_V4/`). `PUBLIC_TESTNET_DEPTH` (3 confirmations) is a testnet policy, not
  finality. The v5 run's Registry used the loopback receipt relay; the defect it works around is in the pinned
  Registry, not in VERITRACE.
- A BCBCTI submission's TAR is bound for version 1 only; later TAR versions are reported `INDETERMINATE`.
- The maintainers' own genuine runs and their records are listed in [the README](README.md) and
  `docs/evidence/`. The commands in section 2 describe how to repeat such a run; they are not a record of one.
