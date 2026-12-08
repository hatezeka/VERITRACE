# F01 — Mathematical Engine Closeout

Branch `feature/veritrace-f01-mathematical-engine`, created from `research/veritrace-mathematics@abc5b7a4b4e5594502e04742524b4d075ae79ffb`.
Records: `docs/cloud/package-f/f01/`.

| Path | Content |
|---|---|
| `src/veritrace_math/{jcs,merkle,signature}.py` | Corrected Engines B, E and F (F01-NUM-01/03, F01-MRK-01..06, F01-CRY-01). The historical B behaviour remains available as admission profile `C01-LEGACY/0`. |
| `c03/src/veritrace_c03/verifier.py` | Engine K: opt-in policy fields for O1, O2 and F01-K-01. The defaults reproduce C03 exactly. |
| `f01/src/veritrace_f01/` | Independent references (`ed25519_ref`, `keccak_ref`), integration preparation (`h_soc`, `j_dryrun`, `k_obligations`), MEC05 hydration reproduction (`g_hydration`), OD-I-8 candidates (`od_i_8`), and the preserved unsuccessful experiment (`experiments/`). |
| `f01/tests/` | F01 differential, property, boundary, negative and qualification tests (stdlib `random`, fixed seeds). |
| `f01/tools/` | `run_qualification.py`, `mutation_f01.py`, and the labelled compatibility tools in `compat/`. |

## Reproduce

```bash
cd prototypes/mathematical-engines
# historical suites, each in its own interpreter (as published)
PYTHONPATH=f01/tools/compat:f01/tools/compat/rfc8785_substitute:src:c02/src:c03/src python3 -m pytest -q tests
PYTHONPATH=f01/tools/compat:f01/tools/compat/rfc8785_substitute:src:c02/src:c03/src python3 -m pytest -q c02/tests
PYTHONPATH=f01/tools/compat:f01/tools/compat/rfc8785_substitute:src:c02/src:c03/src python3 -m pytest -q c03/tests
# F01 suites (optionally VERITRACE_PRODUCT_SRC=<product checkout>/product/src for the Keccak 3-way differential)
python3 -m pytest -q f01/tests
python3 f01/tools/mutation_f01.py --out mutation.json
python3 f01/tools/run_qualification.py --baseline-dir <checkout of abc5b7a> --mutation mutation.json --out results.json
```

Put the compatibility directories on `PYTHONPATH` only when `hypothesis` or `rfc8785` is not installed.
`compat/hypothesis` is **not** Hypothesis: its draws are seeded and deterministic, and it does no shrinking.
`compat/rfc8785_substitute` is the product's MEC03 serializer, not `rfc8785==0.1.4`.
