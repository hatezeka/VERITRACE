# VERITRACE product (MEC03 competition-candidate track)

The first integrated, runnable VERITRACE product. It is part of the full Master Architecture V3.0, not a separate demo: every component here is meant to carry forward into the enterprise product (Track B).

> **Isolated-laboratory profile only.** Synthetic evidence, loopback binding, and laboratory signing keys (`LAB_ONLY_NOT_PD04`). Not approved for production, real customers or sensitive data. Results produced against `lab/registry_double.py` are **TEST DOUBLE** results. They are not genuine Compellio evidence, and every surface says so.

## What runs

| Area | Canonical scope | Implementation |
|---|---|---|
| Identity, tenancy, authorization | M01–M03, CAP-01-01, CAP-02-01, CAP-03-01 | Lab principals (scrypt), opaque hashed bearer sessions with expiry and revocation, server-side authorization derived from `ROLE_CAPABILITY_MATRIX.csv`, PostgreSQL FORCE RLS, uniform 404 |
| Evidence intake and vault | M06, M08, SM-01 | Streamed bounded intake, exact bytes, SHA-256, replay identity with conflict quarantine, transactional outbox, read-back-verified content-addressed store |
| Cryptography | M07, engines A, B, D, E, F | RFC 8785 manifest, Ed25519 over `VERITRACE/MANIFEST/v1`, per-epoch hash chain with signed checkpoint, deadline-bounded RFC 9162 Merkle batches |
| Registry gateway | M12, SM-04, SM-05, P04.03L rules 1–6 | Serialized writer, durable intent before dispatch, not-sent vs uncertain, independent chain reads, checksum-lookup binding, pinned contract code, read-only reconciliation, no blind replay |
| Packages and verification | M22, M23, SM-13, SM-02 | Deterministic signed ZIP package, separation-of-duties approval, independent CLI `veritrace_verify` |
| Audit and operations | M23, M24, SM-14 | Hash-chained append-only audit, fenced leases with recovery, live readiness, System Health |
| Forensics, provenance and custody | M09–M11 | Examination evidence filter, Engine G projection and per-evidence custody summary |
| Collectors and assets | M04, M05, M08 | Authenticated collector enrollment and intake, asset alias resolution and bounded evidence reads |
| SOC events | M13 | Tenant-scoped reads of stored event revisions with an audit record |
| Console | DASH-01 to DASH-16 | The server console and the separately built React console. The React dashboard labels each section's availability. |

## Quick start (Linux x86-64, PostgreSQL 16, CPython 3.12)

Use a new directory for the synthetic fixture. The runtime and test locks have been qualified using an offline, hash-checked wheel installation.

```bash
cd product
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes --only-binary :all: -r requirements.lock -r requirements-test.lock
export LAB_DIR="$(mktemp -d)"
scripts/lab-up.sh fresh --double        # cluster, DB, migrations, keys, two tenants, TEST DOUBLE, app on 127.0.0.1:8780
```

Generated credentials are written to `$LAB_DIR/credentials.json` (mode 0600). Open `http://127.0.0.1:8780/` and sign in to `lab-alpha` as `forensic` (submit), `custodian` (register, package, verify), `orgadmin` (approve) or `auditor` (audit, health).

```bash
python3 scripts/e2e_workflow.py --credentials "$LAB_DIR/credentials.json" \
  --trust "$LAB_DIR/trust.json" --out "$LAB_DIR/e2e" --registry-control http://127.0.0.1:26061
```

```bash
PYTHONPATH=src python3 -m pytest -q tests
node tests/ui/console_walkthrough.mjs "$LAB_DIR/credentials.json" "$LAB_DIR/ui"
```

The fresh fixture creates the restricted `veritrace_admission_worker` role used by migration 0010. An existing database needs that role provisioned by its operator before migration. The admission coordinator starts with empty quotas.

## Provenance queries

`GET /api/v1/provenance/nodes/{node_id}/graph` supports optional `receipt_from_ms` and `receipt_to_ms` parameters. Each accepts an inclusive Unix timestamp in milliseconds. The filter uses the receipt time of the current edge assertion and applies before path traversal. Responses include the requested bounds in `receipt_scope` and use one database snapshot for each projection. The optional bounds enter the projection digest. A `PARTIAL` projection still requires a separate continuation contract for paging across requests.

## Genuine Compellio laboratory

Start the pinned Registry `341ddd7a` and Anvil as documented in `infrastructure/compellio/` or in
[REVIEWERS.md](../REVIEWERS.md). The simplest route is
`scripts/lab-up.sh fresh --registry http://127.0.0.1:26060 --rpc http://127.0.0.1:28545 --expect-genesis <hash> --single-tar`.
It runs a read-only observer that writes `upstream.env` as labelled laboratory pins. Each value records its
provenance in `upstream-pins.json`, and the upstream kind is `GENUINE_LAB` only when no TEST DOUBLE signal is
observed. The manual alternative is to write `/var/tmp/veritrace-lab/upstream.env` yourself:

```bash
VERITRACE_REGISTRY_BASE_URL=http://127.0.0.1:26060
VERITRACE_RPC_URL=http://127.0.0.1:28545
VERITRACE_CHAIN_ID=31337
VERITRACE_UPSTREAM_KIND=GENUINE_LAB
```

Run `scripts/lab-up.sh start`, submit one evidence item and register it. Run `PYTHONPATH=src python3 -m veritrace registry pin-code --tar-id <TAR>`, review the code hash, and add `VERITRACE_EXPECTED_TAR_CODE_SHA256=<hash>` to `upstream.env`. Restart, then re-run `scripts/e2e_workflow.py --require-genuine` without `--registry-control`. Until the code hash is pinned, commitments stay in `MANUAL_REVIEW` (`INDETERMINATE:UNPINNED`), never `VERIFIED`.

## Independent verification

```bash
PYTHONPATH=src python3 -m veritrace_verify verify package.zip --trust trust.json [--offline] \
  [--profile anchored|simulated-anchor|local-integrity]
```

Exit codes: 0 VERIFIED, 1 FAILED (any required INVALID or UNTRUSTED), 2 INCONCLUSIVE (any required MISSING, UNAVAILABLE or INDETERMINATE), 3 trust configuration error, 4 VERIFIED_SIMULATED, 64 usage.

**Test-double boundary (PUB-01).** Every trust network declares `"kind": "GENUINE"` or `"TEST_DOUBLE"`. Under the default `anchored` profile, only a network declared `GENUINE` can anchor; a TEST_DOUBLE or undeclared network gives INCONCLUSIVE. `--profile simulated-anchor` accepts a TEST_DOUBLE network but returns `VERIFIED_SIMULATED` (exit 4, `genuine_anchoring: false`). An RPC that identifies itself as a test double behind a `GENUINE` declaration is UNTRUSTED. On the application side, `VERITRACE_UPSTREAM_KIND` is mandatory whenever a Registry is configured. `CONFIRMED_COMMITMENT` appears only for the declared genuine laboratory, and test-double results are `SIMULATED_COMMITMENT_TEST_DOUBLE`. These are laboratory codes; P24 owns the final ones. The verifier never imports the producer application and reads the chain itself.

## Known limitations

- Genuine Registry and Anvil were not available in this workspace (no Docker daemon, .NET or package network). Gateway behaviour is proven against the labelled double.
- No encryption at rest for vault objects. PD-04 key custody, rotation and revocation are unresolved.
- Checkpoint, package and report formats are `v0` laboratory formats.
- Substitutions for missing dependencies are DEV-MEC03-1 to DEV-MEC03-6 in `docs/governance/MEC03_SCOPED_DEVELOPMENT_EXCEPTION.md`.
- The [MEC03 entity inventory](docs/ENTITY_COVERAGE.md) records earlier implementation coverage. SOC intake and detection workers, incident and CTI execution, BCBCTI integration and AI job execution remain open.

[Provenance](PROVENANCE.md) · [MEC03 report](../docs/reports/MEC03_ENGINEERING_REPORT.md)
