# SOC-CTI.01 provenance and licences

All reused code is VERITRACE's own earlier work, copied byte-identical. The checks below re-run in `tests/soc/test_cross_cutting.py` and in the publication evidence (`evidence/VENDOR_IDENTITY.json`).

## Vendored, byte-identical

| Product path | Upstream | Git blob | SHA-256 |
|---|---|---|---|
| `product/src/veritrace_c02/__init__.py` | `research/veritrace-mathematics@abc5b7a` `prototypes/mathematical-engines/c02/src/veritrace_c02/__init__.py` (also MEC05 `ce48938`) | `b5116b6f58fbe64edd5808bd1c8c30edb36f428f` | `923ddd4d…abefe6b` |
| `product/src/veritrace_c02/common.py` | same (also MEC05) | `2aa5026b69ecd47103f29004ab12de0a71d3e4f3` | `1a786bd2…03e11336` |
| `product/src/veritrace_c02/gaps.py` (Engine H) | same | `ab396637d18e1855141bb7a69db3d2c90604517c` | `c278af70…1776c5fe3` |
| `product/src/veritrace_b02/__init__.py` | `research/veritrace-nlp@0326e45` and F02 `fa9b4ca` | `6bba22249ba0a89c08ca5bfbd3c934dc2d776067` | `dcadddb6…5795c2c8` |
| `product/src/veritrace_b02/indicators.py` | same | `e42c90007898d42cddb59c675f81ed90403b5ab3` | `0f6c535c…3fc2d3d0` |
| `product/src/veritrace_b02/intervals.py` | same | `755efe816a8041a3748a6f73c6cca40289ed2432` | `68c77f89…2b73f6` |
| `product/src/veritrace_b02/stix_export.py` | same | `2073256df225055366ec8211495acd4db3b7deea` | `e0ed07b2…abf6ab` |
| `product/src/veritrace_b02/resources/icann_tlds.json` | same | `c636fc8dae9a1a284952f81648c9932023261cba` | `55d958a5…2ee2ed67` |
| `product/tests/soc/engine_h/helpers.py` | C02 `tests/helpers.py` | `ea7ebe80fd6a6c033377b35b29f630c61fd675fe` | `541f5a91…8a635733` |
| `product/tests/soc/engine_h/oracles/sequence_oracle.py` | C02 `tests/oracles/sequence_oracle.py` | `93a70e236dcdc0fd7ea5d84dd6be51c19c504c64` | `6f19b67f…3ed0114` |
| `product/tests/soc/engine_h/test_gaps_upstream.py` | C02 `tests/test_gaps.py` lines 1–458 (blob `8c1fd270…`), unchanged | — | `5806d2b7…eb5a1b504` |

Because the B02 and C02 blobs equal the ones on F02 and MEC05, merging those branches with this one adds the same blobs. There is nothing to reconcile.

`veritrace_c02/graph.py` (Engine G) is not vendored here. MEC05 owns it. Engine H does not import it.

The upstream `test_gaps.py` lines 459+ and `test_sequence_oracle.py` need Hypothesis, which cannot be installed offline. `tests/soc/engine_h/test_engine_h_properties.py` runs both properties with seeded `random.Random` generators over the same input domains. It contains verbatim copies of the upstream `check`, `run_engine` and `per_sequence` functions, and it tests against the vendored independent oracle.

## Third-party material

| Item | Licence | Notice |
|---|---|---|
| `veritrace_b02/resources/icann_tlds.json` (ICANN-section TLD labels, Public Suffix List 1.1.2.20261205) | MPL-2.0 | Public Suffix List data, Mozilla Foundation and contributors. This file is the Covered Software in source form, unmodified (B02 `THIRD_PARTY_NOTICES.md`). https://mozilla.org/MPL/2.0/ |
| STIX 2.1 / TAXII 2.1 vocabularies (identifiers, property names, media type) | OASIS specifications, reference only | No specification text is copied. |

No new runtime or test dependency was added. The package uses the Python standard library plus the product's own `veritrace`, `veritrace_math`, `veritrace_c02` and `veritrace_b02`.

## Evidence reused, read-only

| Evidence | Use |
|---|---|
| `docs/evidence/P04.02.02/HTTP_EVIDENCE.jsonl` (332 genuine laboratory exchanges, 3 Dec 2026) | `RecordedGenuineReplay` serves the GET exchanges. Each body's SHA-256 is checked against the recorded `responseSha256` before it is served. The 18 POST bodies are used as local admission fixtures and are never sent anywhere. |
| `docs/evidence/P04.02.02/TAXII_READ_CONTRACT.json` | Genuine negative and paging observations: 404 with an empty body, 500 Internal error, `more: true` with `next: null`, and the repeated first page. |
| `docs/integrations/BCBCTI_API_CONTRACTS.md` (pinned `compellio/bcbcti@0670c345`) | Route and media-type contract, CTI01–CTI08. |
