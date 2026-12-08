# components/mec06: VERITRACE MEC06 collectors, asset context, evidence admission and vault (P14, P15, P18)

`MEC06.COLLECTORS-VAULT.01` · version 1.0.0 · architecture V3.0 · base MEC05 `ce489385`, F04 `8dd8114a`.

These are independently transferable components. **They are not activated in the product tree.** The product directory is byte-identical to the published MEC05 commit (`test_product_tree_identical_to_published_mec05`). Integration means four scoped patches, plus the candidate schema placed as the next migration. See `docs/handoff/MEC06_MASTER_ENGINEERING_HANDOFF.md`.

> **Laboratory profile only.** Every source is a synthetic fixture and every key is a synthetic Ed25519 key generated per test. MEC06 installs no host agent, reads no endpoint or credential material, makes no network call outside loopback, and writes nothing to any external service.

## Layout

| Path | Content |
|---|---|
| `src/vt_mec06/envelope.py` | Signed, bounded, canonical (RFC 8785) collector submission envelopes (DATA, HEARTBEAT, RESTART) |
| `src/vt_mec06/sequence.py` | Sequence, epoch and replay-boundary classification (pure) |
| `src/vt_mec06/spool.py` | Collector-side durable spool, safe retry classification, receipt matching, crash recovery |
| `src/vt_mec06/manifest.py` | Collection runs with deterministic identities, interrupted-run resume, signed collection manifests, source provenance projection |
| `src/vt_mec06/collectors.py` | Sources, immutable profile versions, versioned enrollment, revocation and rotation, epoch authorization, validated admission through the product `EvidenceService.accept` |
| `src/vt_mec06/assets.py`, `context.py` | Canonical asset identity, alias revisions, as-of and as-recorded resolution, source-to-asset attribution |
| `src/vt_mec06/vault_io.py` | Link-refusing (every path component), bounded, exclusive, no-overwrite vault filesystem primitives |
| `src/vt_mec06/vault.py` | Tenant-scoped exact-version retrieval with access audit, ENT-VAULT records, derived namespace, archive inspection (F04 `vault_guard`), PD-02-held retention requests, partial-write recovery |
| `src/vt_mec06/permissions.py` | MEC06 operations on the canonical role-capability matrix |
| `src/vt_mec06/policy.py` | PD-02, PD-03 and PD-04 gates, plus laboratory bounds |
| `src/vt_mec06/http.py` | IF-04, IF-05, IF-06 and IF-08 routes in product conventions |
| `src/vt_mec06/_vendor/vault_guard.py` | F04 `vault_guard` 1.0.0, byte-identical (`593ef6db…d671`); digest checked at service start |
| `sql/MEC06_C01_collectors_vault.sql` | Candidate schema: 10 tables, FORCE RLS, guards, grants |
| `patches/` | MEC06-INT-01 to MEC06-INT-04 |
| `tests/` | 149 test cases (87 functions). They run against the published tree or an integrated candidate (`VT_PRODUCT_ROOT`, `VT_MEC06_SRC`). |
| `bench/` | Laboratory benchmark (`MEC06_BENCH_OUT`) |
| `tools/` | `stage_integration.py`, `mutate.py` (17 mutants), `build_traceability.py`, `build_manifest.py` |

## Run

```bash
export LAB_DIR=/var/tmp/veritrace-lab
product/scripts/lab-postgres.sh init                       # isolated loopback PostgreSQL 16 (once)
( cd components/mec06 && python3 -m pytest -q -p no:cacheprovider tests )                    # published tree
python3 components/mec06/tools/stage_integration.py --repo . --out /tmp/mec06-staged         # integrated candidate
( cd /tmp/mec06-staged/product && PYTHONPATH=src python3 -m pytest -q -p no:cacheprovider tests )
( cd /tmp/mec06-staged/components/mec06 && VT_PRODUCT_ROOT=/tmp/mec06-staged/product \
    VT_MEC06_SRC=/tmp/mec06-staged/product/src python3 -m pytest -q -p no:cacheprovider tests )
( cd components/mec06 && python3 tools/mutate.py --out /tmp/mec06_mutation.json )
( cd components/mec06 && MEC06_BENCH_OUT=/tmp/mec06_bench.json python3 -m pytest -q -p no:cacheprovider bench )
python3 components/mec06/tools/build_traceability.py
```

## Status

The implementation is tested in the laboratory. **No canonical phase, story or scenario is accepted:** P14, P15 and P18 remain PLANNED.

**Blocked items:**

- PD-02: retention, holds and disposal;
- PD-03: transport approval, automatic restart acceptance and late prior-epoch admission;
- PD-04: encryption at rest and production keys.

**Integration requirements:** `docs/reports/MEC06_INTEGRATION_REQUIREMENTS.md`.
