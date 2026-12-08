# security/f04_01: VERITRACE F04.01 shared resource admission (R7 / RL-08)

Licence: `LicenseRef-VERITRACE-Private`. Everything here is project-authored, and no third-party code is vendored. At runtime it needs only the Python standard library and the product's own `veritrace.db.pgwire` driver (tests only).

| Path | Content |
|---|---|
| `src/vt_admission/` | 0.1.0: fail-closed client (`client.py`) and same-host termination-proving supervisor (`supervisor.py`). **Not activated in the product.** |
| `../../docs/security/F04.01/F04.01_SCHEMA_REQUIREMENTS.sql` | The database proposal (placeholders). The tests apply exactly this file. **Not a product migration.** |
| `tests/` | `test_adm_functional.py` (19, single process), `test_adm_multiprocess.py` (10, independent OS processes), `test_adm_zz_outage.py` (1, stops and starts the dedicated cluster), plus `admlab.py` (lab roles and DB) and `conftest.py` (process spawner) |
| `probes/adm_proc.py` | The independent application process used by every distributed test |
| `tools/` | `adm_cluster.sh` (disposable PostgreSQL 16 cluster), `mutate_adm.py` (27 mutants), `measure_adm.py` (laboratory measurements), `build_reports.py` and `build_manifest.py` (deliverables from evidence) |

Lab role passwords are generated at random into `$ADM_DIR/roles.json` (0600, outside the repository). They are never committed.

```bash
security/f04_01/tools/adm_cluster.sh init
cd security/f04_01 && python3 -m pytest -q -p no:cacheprovider tests
```
