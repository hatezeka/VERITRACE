# F02 third-party notices

This file accompanies the F02 publication. It covers the Package B code carried unchanged in `product/src/veritrace_b01/`, `product/src/veritrace_b02/` and `product/src/veritrace_b03/` (see `product/src/veritrace_ai/REFERENCE_PROVENANCE.json`). Paths beginning with `src/veritrace_b02/` in the reproduced notice below correspond to `product/src/veritrace_b02/` in this branch.

- **B01 and B03:** no third-party files are carried. Both research branches carry no notice file. B01 code downloads Loghub data at run time; no Loghub data is tracked here. B03 sources and the F02 fixture `product/tests/f02/fixtures/b03_synthetic_dev/` are project-generated synthetic material.
- **F02's own fixtures:** `nlp_assertion_dev.jsonl` and `nlp_assertion_heldout.jsonl` are project-authored. They use public CVE identifiers, fictional names and documentation-reserved addresses.
- **Unresolved licence findings,** preserved and not cleared here: SD-B01-01 (Loghub publication scope) and SD-B02-01 (CyNER sentence text).

---

Reproduced verbatim from `research/veritrace-nlp@0326e45d7c8f8890481ac0e22102191027b1074c:prototypes/artificial-intelligence/b02-nlp/THIRD_PARTY_NOTICES.md` (sha256 `e96f41aeaa9552005575440a9023a53e1f431972749a7a0cc80b92311d0c2400`):

# Third-party notices: B02 NLP prototype

This repository is **private**. The tracked files contain only the third-party material listed below. Raw datasets, the derived ATT&CK gazetteer, the trained model weights and generated run outputs are **not tracked**; `.gitignore` keeps them local.

## Public Suffix List (ICANN section TLD labels)
- File: `src/veritrace_b02/resources/icann_tlds.json` (1,446 top-level-domain labels).
- Source: publicsuffixlist 1.1.2.20261205 wheel, sha256 `b5e41050f73c517c5d15eefc154696e206dfcd865983295398e6c1f3e24e98b9`. The file records its own source URL and digest.
- Licence: Mozilla Public License 2.0. Public Suffix List data, Mozilla Foundation and contributors. The full licence text is at https://mozilla.org/MPL/2.0/. This file is the Covered Software in source form; only the ICANN-section labels were extracted.

## MITRE ATT&CK
- Tracked code refers to ATT&CK identifiers, names and URL patterns: the ambiguity alias list in `entities.py`, the link pattern in `corpora.py`, and the notice in `build_resources.py`. The gazetteer derived from ATT&CK Enterprise 20.1 is **not tracked**; `python -m veritrace_b02.build_resources` rebuilds it from the pinned, digest-verified bundle.
- Notice: © The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. ATT&CK® is a registered trademark of The MITRE Corporation.

## CyNER (aiforsec/CyNER, commit 37aff53bd7235605638320e0c06de2fb82847070)
- **No CyNER text, labels, unit-level derived data or model weights trained on CyNER are tracked.** Tracked files contain only adapter code and aggregate metrics: counts, P/R/F1 and confidence intervals.
- The repository is MIT-licensed. Redistribution rights for the underlying third-party sentence text are **unresolved** (SD-B02-01). This notice does not claim those rights are cleared.

## Synthetic material
`src/veritrace_b02/resources/demo_report.txt` and all test fixtures are synthetic. They use fictional names and documentation-reserved values (RFC 5737, RFC 3849 and RFC 2606).
