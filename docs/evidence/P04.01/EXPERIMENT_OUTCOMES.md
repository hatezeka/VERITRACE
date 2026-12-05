# P04.01 original experiments

The run used the [approved P04 protocol](../../integrations/runtime/P04_EXPERIMENT_PROTOCOL.md) and the [original integration test specification](../../integrations/INTEGRATION_TEST_SPECIFICATION.md). The [fixture manifest](SYNTHETIC_FIXTURES.json) preserves every UTF-8 input, the expected reference, the verified ECMAScript number cases and the local rejection results.

## P04 protocol

Four of the 13 executed cases passed. Nine failed the Registry RFC 8785 comparison. J10 and J11 ran at the local JCS input boundary. The [checksum comparison](CHECKSUM_COMPARISON.json) and [results](RESULTS.json) retain the digest comparison for every transmitted input.

| ID | Result | Observed |
|---|---|---|
| J01 | FAIL | Property order and inner whitespace variants produce one reference JCS digest and two distinct chain commitments. |
| J02 | FAIL | Recursive sorting changes the reference digest. The contract commits the submitted nested order. |
| J03 | FAIL | The reference sorts the object inside the array. The contract preserves the original order. |
| J04 | PASS | The already-canonical input matches the chain. Its changed array order differs from J03. |
| J05 | FAIL | UTF-16 property ordering and literal Unicode differ from the committed escaped representation. |
| J06 | FAIL | Escaped and literal Unicode share the JCS digest. The literal matches the chain and the escaped input produces a different commitment. |
| J07 | FAIL | The combining form stays distinct from J06. The escaped wire representation gives a different chain commitment from the JCS reference. |
| J08 | FAIL | The reference uses the prescribed control-character escaping. The contract commits the original escape spelling. |
| J09 | FAIL | Negative zero and exponents render differently in the JCS reference. The contract preserves the submitted number tokens. |
| J10 | PASS | The local JCS boundary rejected a duplicate member name. |
| J11 | PASS | The local JCS boundary rejected overflow to infinity and the invalid NaN token. |
| J12 | FAIL | The changed nested value is distinguishable from J03. Its own JCS digest differs from the contract commitment. |
| V01 | PASS | API versions 1, 2 and 3 matched contract indices 0, 1 and 2 at block 17. Selecting the wrong index yielded the other version's checksum. |
| T01 | NOT VERIFIED | Separately authorized STIX submission and asynchronous manifest/TAR binding are pending. |
| T02 | NOT VERIFIED | STIX versioning and the controlled dependency failure are pending. |
| W01 | NOT VERIFIED | Shared producer admission and ambiguous write reconciliation are pending. |

## Linked integration test specification

Eight of the 11 exercised cases passed and three were partial. R07's expected outcome includes detecting divergence. The compatibility failures remain recorded against the JCS protocol above.

| ID | Result | Observed evidence |
|---|---|---|
| R01 | PASS, reused | Prior native runtime and the required checkpoint agree on service availability and trusted Anvil identity. [P03.09](../P03.09/INTEGRATED_RUNTIME_EVIDENCE.json) · [Checkpoint](RUNTIME_CHECKPOINT.json) |
| R02 | PASS, reused | The captured OpenAPI hash matches the live checkpoint. [OpenAPI](../P03.08/NATIVE_OPENAPI.json) · [Checkpoint](RUNTIME_CHECKPOINT.json) |
| R03 | PASS | POST produced a TAR and version 1. The independent receipt identifies the deployed contract and successful block inclusion. [HTTP](HTTP_EVIDENCE.jsonl) · [RPC](RPC_EVIDENCE.jsonl) |
| R04 | PASS | Latest, receipt and gateway-receipt lookups agree. Literal and percent-encoded TAR IDs work. [HTTP](HTTP_EVIDENCE.jsonl) |
| R05 | PASS | Two successive PUT operations preserve TAR identity and commit distinct checksums in blocks 2 and 3. [Results](RESULTS.json) |
| R06 | PASS | All three versions were retrieved again after the updates and matched the original envelopes. [Results](RESULTS.json) |
| R07 | PASS | Independent SHA-256 tied the preserved JSON root representation to the stored, reported and on-chain bytes. The required JCS comparison detected divergence. [Comparison](CHECKSUM_COMPARISON.json) |
| R08 | PASS | The independent RPC read contract code, owner, version and checksum. All 17 verified receipts and Updated events link the contract to the submitted data. [RPC](RPC_EVIDENCE.jsonl) |
| R09 | PASS | Malformed JSON returned a validation problem with zero transactions. Invalid and absent identifiers and version parser boundaries produced the captured outcomes. [HTTP](HTTP_EVIDENCE.jsonl) · [Results](RESULTS.json) |
| R10, R11, R12, R13 | NOT VERIFIED | Durable shared admission, ambiguous write recovery, coordinated restart and outage behavior are pending. |
| R14 | PASS | Content, metadata and nested changes give mismatches. Incorrect checksum, reference and unavailable commitment have distinct observations. [Results](RESULTS.json) |
| B01 | PASS, reused | Read-only evidence covers discovery and collection metadata. The P04.01 checkpoint verified discovery availability. [P03.09](../P03.09/INTEGRATED_RUNTIME_EVIDENCE.json) |
| B02–B10 | NOT VERIFIED | The remaining TAXII submission, status, manifest linkage, history, validation, recovery and access experiments require their authorized inputs and environment. |
| X01 | NOT VERIFIED | Shared producer coordination is pending. |
| X02 | PARTIAL | A wrong expected genesis was distinguished from the trusted live fingerprint. The second-network precondition is pending. [Results](RESULTS.json) |
| X03 | PARTIAL | The wrong TAR version was detected. The BCBCTI version binding is pending. [Results](RESULTS.json) |
| X04 | NOT VERIFIED | The protected tenant gateway test is pending. |
| X05 | NOT VERIFIED | Coordinated Registry and CTI persistence across an approved restart is pending. |
| X06 | PARTIAL | An incomplete local proof was classified as indeterminate. Standalone export validation and its broader evidence checks are pending. [Results](RESULTS.json) |
