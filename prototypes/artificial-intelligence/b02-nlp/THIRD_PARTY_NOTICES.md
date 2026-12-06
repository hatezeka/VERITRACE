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
