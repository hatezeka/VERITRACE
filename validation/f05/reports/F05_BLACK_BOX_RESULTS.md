# F05 independent black-box results (BB-01 to BB-18)

| | |
|---|---|
| Candidate | MEC05 qualified tree. Commit `8b6b5c1a954a167aba0dce967a119eb0f5e4fccf`, product tree `8e0b1d30f4c337f2517955dfb2d3954c28a2ac37` |
| Candidate class | **Pre-freeze component candidate. It is not the final integrated candidate.** |
| Run | `runs/A3-mec05-8b6b5c1` (final). Runs A and A2 are superseded by evaluator harness defects and kept with their failures. |
| Interface | Product HTTP API and the independent verifier CLI, run as a separate scrubbed process. The upstream is the candidate's **labelled TEST DOUBLE** Registry/RPC. |
| Evaluator | Separate-session AI evaluator. This is **not** an independent human evaluation. |

## Method

- **Fresh inputs.** Each case uses a new seed drawn from the CSPRNG after the candidate was frozen; the seed is
  private and only its commitment is published. D02's HMAC-keyed generator derives every value from it:
  - evidence bytes;
  - source identifiers;
  - idempotency keys;
  - Ed25519 evaluator keys;
  - mutation positions;
  - canary contents.

  None of these values existed before the run.
- **Sealed expectations.** Each case expectation was fixed before the case executed and chained into the
  published expectation-chain head. All expectations were sealed with D02 `SealedReferences` and opened only
  after every execution had finished.
- **Oracles.** Every oracle is independent of the product:
  - D01's SHA-256 and RFC 8785 oracles;
  - D02 sealing;
  - evaluator-side forging of packages, re-sealed with an evaluator-trusted package key;
  - observation of the TEST DOUBLE's write counters.
- **Verifier trust.** Where a scenario needs a trusted evaluator key, the evaluator supplies its own trust file.
  The verifier's trust is independent by design.

<!-- TABLE:seal -->
- Reference commitment: `55602ab7a4071557599e1a7b6298f4010d062bb00645774dae3a97af8a70153a`
- Expectation chain head: `118373f08731a8ce0920a15724338b16c792b6db6e4fd315d3a79a7b21b229bb`
- Holdout seed commitment: `5a851ea8abc415da5be3808218b9c833ff09044b2df11ca50088c800bdf76162` (seed not published)
- Cases: 1457 ({'PASS': 1426, 'BLOCKED': 14, 'FAIL': 16, 'NOT_VERIFIED': 1})
<!-- /TABLE:seal -->

## Results

<!-- TABLE:bb -->
| ID | Scenario | Status | Cases (PASS / FAIL / BLOCKED / NOT_VERIFIED) |
|---|---|---|---|
| BB-01 | Previously Unknown Evidence Registration | **PARTIAL** | 6 / 0 / 1 / 0 |
| BB-02 | Original Evidence Content Tampering | **PARTIAL** | 39 / 0 / 1 / 0 |
| BB-03 | Evidence Metadata Tampering | **FAIL** | 16 / 6 / 0 / 0 |
| BB-04 | Invalid Signature and Untrusted Signing Key | **FAIL** | 16 / 4 / 0 / 0 |
| BB-05 | Invalid Input and Unexpected Formats | **FAIL** | 12 / 6 / 0 / 1 |
| BB-06 | Missing Evidence and Sequence Gaps | **BLOCKED** | 0 / 0 / 1 / 0 |
| BB-07 | Out-of-Order Events | **BLOCKED** | 0 / 0 / 1 / 0 |
| BB-08 | Duplicate Evidence and Replay | **PARTIAL** | 9 / 0 / 1 / 0 |
| BB-09 | Identity, Provenance and Custody Conflicts | **PASS** | 8 / 0 / 0 / 0 |
| BB-10 | Compellio Registry Outage | **PARTIAL** | 8 / 0 / 1 / 0 |
| BB-11 | Service Restart and Recovery | **PASS** | 3 / 0 / 0 / 0 |
| BB-12 | Unauthorized Cross-Tenant Access | **PARTIAL** | 76 / 0 / 1 / 0 |
| BB-13 | Unknown Machine Learning Dataset | **BLOCKED** | 0 / 0 / 1 / 0 |
| BB-14 | Unknown or Contradictory Threat Intelligence | **BLOCKED** | 0 / 0 / 1 / 0 |
| BB-15 | Prompt Injection and Unsupported AI Claims | **BLOCKED** | 0 / 0 / 1 / 0 |
| BB-16 | Independent Clean Installation | **PARTIAL** | 3 / 0 / 1 / 0 |
| BB-17 | Independent CLI, Registry and Blockchain Verification | **PARTIAL** | 12 / 0 / 1 / 0 |
| BB-18 | Performance, Load and Recovery | **NOT_VERIFIED** | 0 / 0 / 0 / 0 |
<!-- /TABLE:bb -->

## Every failed case

These failures are preserved exactly as observed.

<!-- TABLE:bb-fail -->
| Scenario | Category | Expected | Observed |
|---|---|---|---|
| BB-03 | `tiny/equivalent/reordered-indented` | disposition="VERIFIED_SIMULATED"; exit=4; manifest_integrity="VALID"; manifest_signature="VALID" | disposition="FAILED"; exit=1; manifest_integrity="INVALID"; manifest_signature="INVALID" |
| BB-03 | `tiny/equivalent/ascii-escaped` | disposition="VERIFIED_SIMULATED"; exit=4; manifest_integrity="VALID"; manifest_signature="VALID" | disposition="FAILED"; exit=1; manifest_integrity="INVALID"; manifest_signature="INVALID" |
| BB-03 | `tiny/equivalent/crlf-whitespace` | disposition="VERIFIED_SIMULATED"; exit=4; manifest_integrity="VALID"; manifest_signature="VALID" | disposition="FAILED"; exit=1; manifest_integrity="INVALID"; manifest_signature="INVALID" |
| BB-03 | `small/equivalent/reordered-indented` | disposition="VERIFIED_SIMULATED"; exit=4; manifest_integrity="VALID"; manifest_signature="VALID" | disposition="FAILED"; exit=1; manifest_integrity="INVALID"; manifest_signature="INVALID" |
| BB-03 | `small/equivalent/ascii-escaped` | disposition="VERIFIED_SIMULATED"; exit=4; manifest_integrity="VALID"; manifest_signature="VALID" | disposition="FAILED"; exit=1; manifest_integrity="INVALID"; manifest_signature="INVALID" |
| BB-03 | `small/equivalent/crlf-whitespace` | disposition="VERIFIED_SIMULATED"; exit=4; manifest_integrity="VALID"; manifest_signature="VALID" | disposition="FAILED"; exit=1; manifest_integrity="INVALID"; manifest_signature="INVALID" |
| BB-04 | `tiny/producer-key/non-hex-signature` | disposition={"in": ["FAILED", "INCONCLUSIVE"]}; exit={"in": [1, 2]}; manifest_signature={"not_in": ["VALID", null]} | disposition=null; exit=3; manifest_signature=null |
| BB-04 | `tiny/producer-key/odd-length-hex` | disposition={"in": ["FAILED", "INCONCLUSIVE"]}; exit={"in": [1, 2]}; manifest_signature={"not_in": ["VALID", null]} | disposition=null; exit=3; manifest_signature=null |
| BB-04 | `small/producer-key/non-hex-signature` | disposition={"in": ["FAILED", "INCONCLUSIVE"]}; exit={"in": [1, 2]}; manifest_signature={"not_in": ["VALID", null]} | disposition=null; exit=3; manifest_signature=null |
| BB-04 | `small/producer-key/odd-length-hex` | disposition={"in": ["FAILED", "INCONCLUSIVE"]}; exit={"in": [1, 2]}; manifest_signature={"not_in": ["VALID", null]} | disposition=null; exit=3; manifest_signature=null |
| BB-05 | `json/duplicate-key` | custody_actions_delta=0; status={"in": [400, 413, 415, 422]} | custody_actions_delta=1; status=201 |
| BB-05 | `json/nan-literal` | custody_actions_delta=0; status={"in": [400, 413, 415, 422]} | custody_actions_delta=1; status=201 |
| BB-05 | `json/lone-surrogate` | status={"in": [400, 413, 415, 422]} | status=500 |
| BB-05 | `json/deep-nesting` | custody_actions_delta=0; status={"in": [400, 413, 415, 422]} | custody_actions_delta=1; status=201 |
| BB-05 | `json/wrong-media-type` | custody_actions_delta=0; status={"in": [415, 400]} | custody_actions_delta=1; status=201 |
| BB-05 | `json/login-duplicate-username` | status={"in": [400, 422]} | status=200 |
<!-- /TABLE:bb-fail -->

### What the failures mean

- **BB-05: JSON admission (defects DEF-F05-01, DEF-F05-02 and DEF-F05-03).** On the custody route, four JSON
  bodies were accepted with 201 and each created a custody action:
  - a body with duplicate keys;
  - a `NaN` literal;
  - 5,000-level nesting;
  - a JSON body sent as `text/plain`.

  A login body with two `username` members authenticated as the second one (200). A lone surrogate returned an
  unhandled 500. These are F04-APP-04 and F04-APP-05. F04's patch corrects them on MEC04.02 (run B3). MEC05 does
  not contain that patch, and the patch does not apply to MEC05 cleanly.
- **BB-04: malformed signature encoding (DEF-F05-04).** A `signature_hex` that is not hex, or has odd length,
  makes the verifier exit with code 3, "trust configuration error", and produce no report. Tampered package
  content is reported as the operator's configuration fault, and no package verdict is given. A truncated but
  valid hex signature gives INCONCLUSIVE (INDETERMINATE). That is allowed by the catalog, but it is recorded
  as DEF-F05-05.
- **BB-03: JCS-equivalent renderings (DEF-F05-06).** The verifier rejects a manifest whose bytes are reordered,
  escaped or re-spaced but canonically equal (manifest_integrity INVALID, signature INVALID). It hashes the
  presented bytes rather than JCS(M). Nothing invalid is accepted, so this fails closed. It still contradicts
  the BB-03 objective that equivalent canonical JSON stays valid. Either the verifier canonicalizes before
  hashing, or an approved strict-bytes profile records the deviation.

## Parts that could not be executed

<!-- TABLE:bb-blocked -->
| Scenario | Part | Reason |
|---|---|---|
| BB-16 | `genuine-external-services` | Clean installation with genuine Registry/BCBCTI/Explorer artifacts requires the developer's native laboratory; Genuine Compellio Registry and chain evidence is required by the scenario; both genuine TAR allowances are exhausted and no further Registry, STIX or chain writes are authorized. |
| BB-01 | `genuine-registry-reference` | Genuine Compellio Registry and chain evidence is required by the scenario; both genuine TAR allowances are exhausted and no further Registry, STIX or chain writes are authorized. |
| BB-02 | `genuine-anchored-profile` | Genuine Compellio Registry and chain evidence is required by the scenario; both genuine TAR allowances are exhausted and no further Registry, STIX or chain writes are authorized. |
| BB-05 | `intake/zero-byte-evidence` | No approved source says zero-byte evidence is invalid; recorded only. |
| BB-08 | `genuine-registry-duplicate-suppression` | Genuine Compellio Registry and chain evidence is required by the scenario; both genuine TAR allowances are exhausted and no further Registry, STIX or chain writes are authorized. |
| BB-17 | `genuine-registry-history-and-chain` | Genuine Compellio Registry and chain evidence is required by the scenario; both genuine TAR allowances are exhausted and no further Registry, STIX or chain writes are authorized. |
| BB-06 | `sequence-gap-detection` | M05/M06/M14 gap detection (SM-06, P26) is not implemented in any published candidate: manifests declare sequence_status='UNSUPPORTED_BY_PROFILE'; gap/stream routes return {'/api/v1/streams': 404, '/api/v1/gaps': 404, '/api/v1/sources': 404, '/api/v1/missing-evidence': 404}. |
| BB-07 | `sequence-gap-detection` | M05/M06/M14 gap detection (SM-06, P26) is not implemented in any published candidate: manifests declare sequence_status='UNSUPPORTED_BY_PROFILE'; gap/stream routes return {'/api/v1/streams': 404, '/api/v1/gaps': 404, '/api/v1/sources': 404, '/api/v1/missing-evidence': 404}. |
| BB-12 | `grounded-search-cross-tenant` | No grounded search / RAG route exists in the candidate API (F02 is service-level only and not integrated); the AI half of BB-12 cannot be exercised black-box. |
| BB-13 | `unknown-ml-dataset` | No model evaluation interface in the candidate (probes {'/api/v1/ai/ml/models': 404, '/api/v1/ai/nlp/jobs': 404, '/api/v1/ai/rag/answers': 404, '/api/v1/cti/indicators': 404, '/api/v1/cti/objects': 404, '/api/v1/soc/alerts': 404}); F02 ML is not integrated and is qualified on synthetic data only. |
| BB-14 | `contradictory-cti` | No CTI intake/correlation interface (probes {'/api/v1/ai/ml/models': 404, '/api/v1/ai/nlp/jobs': 404, '/api/v1/ai/rag/answers': 404, '/api/v1/cti/indicators': 404, '/api/v1/cti/objects': 404, '/api/v1/soc/alerts': 404}); SOC-CTI.01 is unpublished and genuine BCBCTI STIX submission is not authorized. |
| BB-15 | `prompt-injection-grounded-report` | No grounded report interface (probes {'/api/v1/ai/ml/models': 404, '/api/v1/ai/nlp/jobs': 404, '/api/v1/ai/rag/answers': 404, '/api/v1/cti/indicators': 404, '/api/v1/cti/objects': 404, '/api/v1/soc/alerts': 404}); F02 RAG is not integrated and no genuine LLM is approved (PD-06/PD-07). |
| BB-10 | `genuine-registry-outage` | Requires an authorized isolated genuine Registry outage; Genuine Compellio Registry and chain evidence is required by the scenario; both genuine TAR allowances are exhausted and no further Registry, STIX or chain writes are authorized. |
<!-- /TABLE:bb-blocked -->

## What passed, and its limits

- **BB-01, BB-02, BB-08, BB-10, BB-17.** Against the TEST DOUBLE, every scenario invariant held:
  - exact-byte receipts;
  - one manifest intent and one dispatch per evidence item;
  - every content mutation rejected;
  - replay without new writes;
  - no blind re-dispatch after an RPC outage, a 500 after commit, a 25 s timeout after commit or a frozen
    upstream;
  - wrong chain, wrong version binding and path traversal refused.

  Each of these scenarios is **PARTIAL**, because its genuine-service half is BLOCKED.
- **BB-09.** Custody and provenance conflict invariants held. These cover:
  - self-approval denied;
  - competing successor DISPUTED;
  - non-holder refused;
  - challenge preserving the recorded facts;
  - provenance disputes visible;
  - `custody-check` never VERIFIED.

  Evidence provenance nodes exist only after custody or forensic activity has touched the evidence. This is
  observed behaviour and is not judged.
- **BB-11.** After a SIGKILL while a dispatch was outstanding, the API was ready again in under a second. The
  dead worker's fenced lease (60 s) then expired. The intent was resolved without a duplicate write, and
  reconciliation was deterministic.
- **BB-12.** Four second-tenant roles, eight object reads, nine list routes and six mutations: no foreign
  object was readable, mutable or listed. A refusal could not be told apart from an absent identifier. The
  grounded-search half is BLOCKED.
- **BB-16.** A clean install from `git archive` reached readiness with migrations current. Every listener was
  loopback-only, and the upstream was honestly labelled `UP_TEST_DOUBLE`.

## Threats to validity

- **Shared mechanics.** The package-signature and inventory formats used by the forger (`VERITRACE-LAB/PACKAGE/v0`,
  RFC 8785 inventory) are laboratory formats that are documented only in the producer's verifier, because P24
  is open. A forging defect would show up as a failed positive control: the `resealed-unmodified-control` and
  `trusted-in-scope-control` cases, which pass.
- **Upstream is a TEST DOUBLE.** It is the candidate's own code. Fault modes exercise the gateway's handling of
  modelled faults, not genuine Compellio behaviour.
- **One host, one session.** The run used a single host and session. It is not independent-machine
  reproduction.
- **Oracle corrections in the dry run.** Three oracle expectations were aligned with the catalog text in the
  dry run, before any official run:
  - for BB-03, a modified manifest only has to be reported as a mismatch, by any check;
  - for BB-04 and EXP-03, a malformed signature only has to be not accepted;
  - for EXP-04, the transparency-dev vectors are judged by the D01 strict-width posture.

  None of these corrections turned a product failure into a pass that the catalog did not allow. The
  exact-verdict disagreements stay in the record as DEF-F05-05.
- **Separate-session AI evaluator.** This is not P38's independent human evaluator.
