# security/f04: VERITRACE F04 security hardening (P35)

Licence: `LicenseRef-VERITRACE-Private`. Everything here is project-authored; no third-party code is vendored. The test fixtures that look like secrets (PEM block, JWT, AWS key, `hunter2…`) are synthetic and exist only to test redaction.

| Path | Content | Status |
|---|---|---|
| `patches/F04-INT-01_product_hardening.patch` | The only F04 change to product code (5 files). SHA-256 `ec9b6225c894660d95697f103476f2af850fcbb29d764ba9a6082da443db63b0` | Prepared; **not integrated** |
| `src/vt_f04/` | Reusable components `ai_guard`, `vault_guard` and `inventory` (versions and digests in `COMPONENTS.json`) | **Not activated** in any product module |
| `tests/` | 44 F04 tests. They run against any product tree through `VT_PRODUCT_ROOT` and reuse the product's real-PostgreSQL fixtures. | 44/44 on the candidate; 31 pass, 12 fail and 1 deselected on the baseline |
| `probes/` | Observation-only reachability probes and benchmarks (before/after evidence) | Evidence in `docs/evidence/F04/` |
| `tools/` | `mutate.py` (36 targeted mutants), `build_inventory.py` (inventory and CycloneDX SBOMs, byte-reproducible), `build_reports.py` and `build_registers.py` (deliverable JSONs from recorded evidence) | |
| `deploy/` | systemd unit, TLS reverse-proxy and PostgreSQL candidates | Candidates; **not deployed** |

Reports are in `docs/security/F04/`, and raw evidence and the evidence manifest are in `docs/evidence/F04/`. `docs/security/F04/SHA256SUMS` covers all three trees.

## Reproduce

```bash
export LAB_DIR=/var/tmp/veritrace-lab
product/scripts/lab-postgres.sh init                       # isolated loopback PostgreSQL 16 cluster
( cd security/f04 && VT_PRODUCT_ROOT=<product dir> python3 -m pytest -q -p no:cacheprovider tests )
( cd security/f04 && F04_PROBE_OUT=/tmp/p.json VT_PRODUCT_ROOT=<product dir> python3 -m pytest -q probes )
python3 security/f04/tools/build_inventory.py --repo . --baseline b70c1af0ba56bfada13df6faade7bfa9e3a850ef \
  --timestamp 2026-12-08T00:00:00Z --out-dir /tmp/inv      # byte-identical to docs/security/F04/ outputs
python3 security/f04/tools/mutate.py --product <patched product dir> --out /tmp/mut.json
sha256sum -c docs/security/F04/SHA256SUMS
```
