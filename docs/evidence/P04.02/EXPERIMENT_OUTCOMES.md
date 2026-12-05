# P04.02 original experiment outcomes

The original P04 catalog and all P04.01 case results remain the baseline. T01 was the only canonical experiment executed in P04.02. [Original protocol](../../integrations/runtime/P04_EXPERIMENT_PROTOCOL.md) · [P04.01 outcomes](../P04.01/EXPERIMENT_OUTCOMES.md)

| Canonical ID | Result | Observed evidence |
|---|---|---|
| T01 | **FAIL** | HTTP 202, terminal success count 1, actual Registry TAR, mined transaction and independently verified canonical STIX artifact. The required manifest and collection object are absent after the native filesystem rejected the manifest filename. [Results](RESULTS.json) · [HTTP](HTTP_EVIDENCE.jsonl) · [RPC](RPC_EVIDENCE.jsonl) |
| T02 | **BLOCKED** | The required successful T01 baseline is missing. The controlled version update, conflicting version, invalid submission and historical CTI checks remain pending. Service interruption belongs to P04.03. |
| W01 | **NOT VERIFIED** | Shared producer coordination, concurrent admission and uncertain-outcome recovery remain pending. |

| Supporting ID | Result | Observed evidence |
|---|---|---|
| B01 | **PASS** | Discovery, API root and configured collection returned 200 within the existing loopback boundaries. The missing-collection error check has a separate failed result. [Profile](PROFILE.json) · [Checkpoint](RUNTIME_CHECKPOINT.json) · [Negative collection](COLLECTION_NEGATIVE.json) |
| B02 | **PASS** | A valid synthetic indicator yielded HTTP 202 and one status UUID with a pending receipt. [HTTP](HTTP_EVIDENCE.jsonl) |
| B03 | **PARTIAL** | Eight HTTP 200 status reads reported pending and the ninth reported complete with one success. The status is insufficient to attest final manifest persistence. [Results](RESULTS.json) |
| B04 | **FAIL** | HTTP 200 empty manifest and collection objects after terminal success. No manifest TAR ID, receipt or version extension was returned. [Results](RESULTS.json) |
| B05 | **PASS, permitted filesystem scope** | Independently canonicalized STIX matches the stored bytes, decoded artifact digest and content-addressed key. The advertised HTTP artifact URL returned 404. [Results](RESULTS.json) |
| B06 | **PASS** | Actual Registry wrapper bytes match the independent on-chain checksum at index 0 of the genuine version-1 TAR. [Results](RESULTS.json) · [RPC](RPC_EVIDENCE.jsonl) |
| B07 | **BLOCKED** | The T01 gate prevents the authorized same-ID version update. |
| B08 | **BLOCKED** | Invalid STIX or envelope, wrong media type, missing mandatory content, invalid object ID, unsupported type, duplicates and version conflicts require a passing T01 before submission. |
| B09 | **NOT VERIFIED** | Recovery and controlled dependency disruption belong to P04.03. |
| B10 | **PARTIAL** | Process-owned loopback and the dedicated filesystem were verified. Tenant-aware access and gateway enforcement remain pending. [Checkpoint](RUNTIME_CHECKPOINT.json) · [Profile](PROFILE.json) |

P04.02 exercised seven original supporting cases, with four PASS, one FAIL and two PARTIAL. The unknown-collection wire check failed independently. Both GETs returned HTTP 500 with Development diagnostics. The local tamper controls ran against the verified TAR and filesystem artifact. The Explorer retrieved the genuine version-1 receipt and showed generic TAR fields. [Negative check](COLLECTION_NEGATIVE.json) · [Integrity controls](CTI_TAMPER_CONTROLS.json) · [Explorer](EXPLORER_EVIDENCE.json)
