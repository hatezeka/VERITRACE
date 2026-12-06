# Model card — `perceptron_ner.json` (B02 statistical NER prototype)

| Field | Value |
|---|---|
| Artifact | `prototypes/artificial-intelligence/b02-nlp/artifacts/perceptron_ner.json` (local, **untracked**) |
| SHA-256 | `d74e014d888456536400a36488c86a8624233c59a389a9d7271c414036683cdc` |
| Size / features | 1,407,273 bytes / 20,082 lexical + shape features |
| Format | JSON weights only (no pickle, no executable serialisation). The loader checks the SHA-256 before parsing and validates schema, label set and weight types |
| Algorithm | Averaged structured perceptron, first-order Viterbi decoding with BIO transition constraints, pure Python stdlib |
| Training data | CyNER `dataset/mitre/train.txt`, commit `37aff53b…`, sha256 `256b0f6d…` (2,811 sentences) |
| Model selection | Grid of epochs {4, 8, 12} × ATT&CK-gazetteer feature {off, on}, scored on `valid.txt` micro-F1. Selected: **8 epochs, gazetteer feature off** (valid micro-F1 0.681, macro 0.693) |
| Calibration | 5 quantile histogram bins over the span margin, fitted on `valid.txt`. Sealed-test ECE 0.019 over 639 predictions |
| Seed | 20261206. Retraining reproduced the same digest across two develop runs |
| Training cost | 25.23 s CPU, peak RSS 136,332 KiB (4 vCPU Xeon 2.1 GHz, no GPU) |
| Labels | CyNER Malware / System / Organization / Indicator / Vulnerability, mapped to the prototype taxonomy (B02-PD-01) |

## Intended use
This is a research comparator inside the B02 prototype. It proposes candidate entity spans, and each span carries method `STATISTICAL_SEQUENCE_MODEL` plus a calibrated confidence. Every output is an unadjudicated proposal. It is not intended for production, for attribution decisions, or for anything that would override a deterministic verification result.

## Sealed-test performance (CyNER test, 748 sentences, opened once)
- Exact span+type matching: micro-F1 **0.634** [95% bootstrap CI 0.596–0.668], P 0.781, R 0.533. Macro-F1 0.470 [0.419–0.636].
- Partial matching (same type, overlapping span): micro-F1 0.688, macro-F1 0.567.
- Recall on surfaces seen in training is 0.828 (n=319). On unseen surfaces it is **0.381** (n=617), so the model memorises heavily.
- Per type, exact F1: Indicator 0.849, System 0.626, Malware 0.496, Organization 0.226, Vulnerability 0.154 (only 10 gold spans, so very low support).

## Limitations
- The training corpus is narrow: mostly mobile-malware vendor blogs, and its annotation methodology is undocumented (SD-B02-01).
- Generalisation to unseen names is weak.
- Results come from CyNER and are **not** CEIB / EXP-11 results.
- The weights memorise corpus tokens. Redistribution rights for the underlying text are unverified, so the artifact stays untracked and must not be published until rights are reviewed.
- Adding the model to the combined pipeline **lowered** CyNER micro-F1 (0.597 against 0.634 for the model alone). This negative result is reported as measured; see the engineering report.
