# security/f04_02: VERITRACE F04.02 dependency remediation and secure deployment (P35 corrective subphase)

Licence: `LicenseRef-VERITRACE-Private`. Everything here is project-authored; no third-party code is vendored.

The test fixtures that look like secrets are synthetic:

- TEST CA certificates labelled "NOT FOR PRODUCTION";
- the `hunter2-synthetic` redaction fixture;
- TEST key-provider keys.

**No product file, migration or frozen AI candidate is changed.**

| Path | Content | Status |
|---|---|---|
| `src/vt_deploy/tls_policy.py` | TLS server context: TLS 1.2 floor, ECDHE-AEAD only, no compression, renegotiation or tickets, optional mutual TLS, key and certificate checks | Runtime-qualified; **not activated** |
| `src/vt_deploy/preflight.py` | Fail-closed startup checks PF-ID-01 … PF-DB-02 (including PostgreSQL ≥ 16.16) | Runtime-qualified |
| `src/vt_deploy/privdrop.py` | Root → service account: bounding set cleared, no_new_privs, root-regain probe, RLIMITs | Runtime-qualified |
| `src/vt_deploy/deploy_audit.py` | Hash-chained, append-only deployment audit log | Runtime-qualified |
| `src/vt_deploy/launcher.py`, `bin/vt-launch` | Runs the unchanged `veritrace.api:create_app` with all of the above; bounded graceful shutdown | Runtime-qualified |
| `src/vt_deploy/backup.py` | pg_dump + vault tar + manifest; isolated restore verification (row counts, audit chains, content addresses) | Runtime-qualified; **unencrypted** (KMR-07) |
| `src/vt_deploy/keyprovider.py` | VTE2 encryption-at-rest mechanism: key states, purpose, wrap budget, rewrap | Unit-tested with TEST keys; **PD-04 open** |
| `deploy/veritrace-api.service` | systemd candidate. It replaces F04's ExecStart, which cannot import the product (DEPLOY-DEF-01). | STATIC only |
| `deploy/veritrace-egress.nft` | Per-uid egress restriction | Runtime-qualified in throw-away network namespaces only |
| `deploy/veritrace-backup.{service,timer}` | Backup schedule candidate | STATIC only |
| `locks/product-runtime.candidate.lock`, `locks/product-test.candidate.lock` | Hash-pinned lock candidates copied verbatim from in-repository hash-pinned locks. PyJWT and python-multipart are removed. | **Not installed** |
| `tools/build_candidate_lock.py`, `tools/build_candidate_sbom.py` | Byte-reproducible lock and SBOM builders | |
| `tools/osv_offline_match.py` | Offline OSV range matcher over the F04 inventory | Unit-tested on synthetic records only |
| `tools/regress_candidate_lock.sh` | Install and regression harness for the lock candidate | **Not executed** (no package network) |
| `tools/mutate.py` | 20 targeted mutants | 19 KILLED, 1 SURVIVED |
| `tests/` | 53 tests: runtime tests against the lab PostgreSQL and the real product, plus unit tests | |

Reports are in `docs/security/F04.02/` and raw evidence is in `docs/evidence/F04.02/`. `docs/security/F04.02/SHA256SUMS` covers both trees and this directory.

## Reproduce (as root, isolated laboratory only)

```bash
export LAB_DIR=/var/tmp/veritrace-lab
product/scripts/lab-postgres.sh init                       # isolated loopback cluster; never a shared database
useradd --system --no-create-home --shell /usr/sbin/nologin veritrace   # service account (workspace only)
( cd security/f04_02 && VT_PRODUCT_ROOT=<product dir> python3 -m pytest -q -p no:cacheprovider tests )
( cd security/f04_02 && VT_F0402_RECORD=1 VT_PRODUCT_ROOT=<product dir> python3 -m pytest -q -p no:cacheprovider tests )  # rewrite evidence
python3 security/f04_02/tools/mutate.py --repo . --product <product dir> --out /tmp/mut.json
python3 security/f04_02/tools/build_candidate_lock.py --out-runtime /tmp/rt.lock --out-test /tmp/ts.lock
sha256sum -c docs/security/F04.02/SHA256SUMS
```

The runtime tests do the following:

- recreate only the laboratory's disposable `veritrace` database;
- create `/var/lib/vt-f0402`, `/etc/vt-f0402`, `/var/log/vt-f0402` and `/var/backups/vt-f0402`;
- use a scratch restore database (`veritrace_restore_check`) that is dropped afterwards.

The cloud laboratory server is 16.15. The tests therefore pass an explicit, audited waiver (`VT_DEPLOY_PG_WAIVER`) in every case except the one that proves the gate refuses to start without it.
