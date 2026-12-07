# Registry checksum representation report

CLAUDE.CORE.COMPELLIO.01 · 7 December 2026 · **support record, non-canonical** · selected image `ghcr.io/compellio/dcap-web@sha256:3784b77c…69b7` (DCAP.Web `341ddd7a`, v0.0.9), linux/amd64, isolated cloud lab, synthetic data only

## Result

The 17/17 versus 2/17 discrepancy is explained, and it reproduces on the exact selected image.

**The Registry commits SHA-256 over the UTF-8 bytes of the submitted JSON root value's lexical text.** Leading and trailing JSON whitespace is removed. Nothing else is normalized. The Registry does not apply RFC 8785. Its two `canonicalized` routes return the same bytes as the `raw` routes.

The two RFC 8785 matches occur only where the submitted text already happened to be in RFC 8785 form. This report recommends no change to the open source disagreement (Guide v1.1 p.1 versus the implementation). It removes the remaining technical ambiguity, so a publisher interpretation or contract disposition can now be requested against precise behavior.

## 1. Source mechanism (pinned source, `341ddd7a`)

| Location | Behaviour |
|---|---|
| `RestApi/Models/V1/TAR.cs:53-55` | `SHA256(Encoding.UTF8.GetBytes(tar.Data.RootElement.ToString()))`, hex with `0x` prefix (upper case in the TAR record, lower case on chain) |
| `RestApi/Models/V1/TAR.cs:60` | The same `RootElement.ToString()` text is written to `{StoragePath}{receipt}.json` **before** the chain transaction |
| `RestApi/Controllers/V1/TARController.cs:46` | `[FromBody] JsonDocument`: System.Text.Json parses the request body (duplicate member names and out-of-range numbers are accepted; `NaN` is rejected) |
| `TARController.cs:262-289`, `TARReceiptController.cs:97-109` | "canonicalized" routes return `tar.Data.RootElement.ToString()`, identical to "raw" |

For an object or array root, `JsonElement.ToString()` returns the element's original raw text (`GetRawText`). That text excludes whitespace outside the root value and keeps everything else as transmitted: member order, insignificant whitespace inside the value, string escapes such as `é`, and number spellings such as `-0`, `1e+0` and `1e400`. *Documented .NET behaviour; consistent with every observation below.*

## 2. Selected-image observations (C01-J17, C01-JCS)

### 2.1 Exact replay of the 17 P04.01 native fixtures (C01-J17)

The transport bytes were copied verbatim from `docs/evidence/P04.01/RESULTS.json` (SHA-256 `b4d20e69…db19`). The six v2/v3 updates were sent as PUT to the replayed v1 TAR.

| Candidate representation hashed | Matches the on-chain checksum |
|---|---|
| Native stored file (P04.01, Windows native build) | **17/17**, the same digests |
| Submitted text with leading and trailing JSON whitespace removed | **17/17** |
| Exact transport bytes | 16/17 (`configuration-change` differs) |
| `version/raw` route bytes | 17/17 |
| `version/canonicalized` route bytes | 17/17, byte-identical to raw |
| RFC 8785 (independent stdlib implementation) | **2/17**: `J04-1` and `J06-2`, whose inputs are already in JCS form |

Registry-reported checksums equal the independently read `getChecksum(version−1)` values in 17/17 cases. A second lab instance in a separate Compose project on the same cloud host (fresh signer, fresh chain and volumes; not independent-machine or independent-reviewer validation) produced the same 17 digests ([run comparison](evidence/C01/C01_REPRODUCIBILITY_RUN_COMPARISON.json)).

### 2.2 The `configuration-change` request mismatch is explained

The P04.01 transport for this fixture was `"\r\n {\n  \"experiment\": …\n} \t\n"`: the root object had a leading CR LF and space and a trailing space, tab and LF. The commitment and stored file hash `60e4504f…2170` covers the object text **without** that outer whitespace and with the inner pretty-printing intact. The "exactRequestMatches: false" result in `CHECKSUM_COMPARISON.json` is therefore expected behavior, not a transport anomaly. The same digest was reproduced on the selected image.

### 2.3 RFC 8785 vector inputs (C01-JCS)

| Input class | Selected-image behaviour |
|---|---|
| 12 RFC 8785-valid inputs (J01–J09, J12) | All 201. Commitment equals lexical text in 12/12. Equals the vector's expected JCS digest in 2/12 (J04, J06-2) |
| Equivalent pairs J01-1/J01-2 and J06-1/J06-2 | Same JCS digest, **different** on-chain commitments |
| J10 duplicate member names `{"x":1,"x":2}` | **Accepted** (201) and committed. RFC 8785 requires rejection |
| J11-1 `{"x":1e400}` (outside IEEE 754 range) | **Accepted** (201) and committed. RFC 8785 requires rejection |
| J11-2 `{"x":NaN}` | Rejected 400 Problem Details. No block produced |

The independent RFC 8785 implementation (`infrastructure/cloud-compellio-lab/scripts/vtlab.py`) reproduced all 12 vector JCS strings and digests and rejected J10, J11-1 and J11-2: 15/15 agreement with `P04_JCS_VECTORS.json`.

## 3. The two layers in the integrated path (C01-T01X, C01-CTI-ARTIFACT)

| Layer | Representation | Evidence |
|---|---|---|
| STIX object stored by BCBCTI | RFC 8785 bytes (9/9 stored objects are already canonical) | stored-file inspection through a read-only volume copy |
| Artifact digest inside the TAR payload | SHA-256 of those JCS bytes, **Base64** (not hex). The object key is the Base64url form of the same digest | 9/9 matches. For T01X it equals the independently computed JCS digest `017ed33d…21ba` |
| Outer TAR commitment | SHA-256 of BCBCTI's serialized TAR payload text as received by the Registry. That serialization escapes `+` as `+` in `application/stix+json`. `@context` is the source placeholder `urn:tar:...` and `@type` is `stixBundle` | 9/9 Registry checksums equal chain. 9/9 raw-route hashes equal chain |

The STIX layer therefore follows RFC 8785, and the outer commitment is lexical. A verifier must not re-serialize the outer payload. It must hash the exact `version/raw` bytes and separately recompute the STIX artifact digest with RFC 8785.

## 4. Behaviour distinctions

| Aspect | Documented (Guide v1.1 p.1) | Pinned source `341ddd7a` | Native Windows build (P04.01) | Selected image, cloud lab (C01) |
|---|---|---|---|---|
| Outer checksum basis | RFC 8785 | Lexical root text | Lexical root text, 17/17 | Lexical root text, 17/17 + 15 vector inputs + 9 CTI TARs |
| Canonicalized route | Implies canonical form | Same as raw | Same as raw | Same as raw, 17/17 |
| Invalid JCS inputs | Not stated | Parsed by `JsonDocument` | Not tested (J10/J11 not sent) | J10 and J11-1 accepted and committed; NaN rejected |

## 5. Verifier implications (no change made to canonical specifications)

1. **Commitment check:** `0x` + SHA-256(exact bytes of `GET /api/v1/TAR/version/raw/{id}:{v}`) must equal `getChecksum(v−1)`. Do not re-encode, re-indent or canonicalize.
2. **Content equivalence** cannot be inferred from Registry commitments: equivalent JSON yields different commitments. VERITRACE's own RFC 8785 boundary (CRYPTOGRAPHIC_VERIFICATION_SPECIFICATION) must stay separate, as the canonical record already states.
3. **Input validation:** a client that requires RFC 8785 validity must reject duplicate names and non-finite numbers itself. The Registry will commit them.
4. **Whitespace:** leading and trailing whitespace is not committed, and inner whitespace is.

## 6. Disagreement log (AGENTS.md)

| ID | Sources and versions | Location | Impact | Escalation |
|---|---|---|---|---|
| SD-C01-01 (continues the P02/P04.01 conflict, not a new interpretation) | Getting Started Guide v1.1 (SHA-256 `a19211ea…f742`) p.1 states RFC 8785. DCAP.Web `341ddd7a` and image `3784b77c` hash lexical root text | Guide p.1. `TAR.cs:53-60`. Selected image | CMP-05 and verifier representation selection. Equivalent inputs commit differently. Invalid JCS is accepted | Codex / developer: request a version-specific publisher statement or approve a contract disposition. No interpretation was selected here |

## 7. Limits

These are bounded synthetic fixtures on one image and one platform (linux/amd64 under Docker Engine 29.9.3). The native Windows build agrees for the 17 shared fixtures. The publisher's intended contract is still unknown. The root-scalar submission hypothesis (`true`, `null` or a string root producing non-JSON stored text that might break index reads) was **not executed**, because it could make the lab Registry index unreadable. It remains a source-level hypothesis for an authorized destructive test.

Evidence: [C01_REGISTRY_RESULTS.json](evidence/C01/C01_REGISTRY_RESULTS.json) (J17, JCS) · [C01_REGISTRY_HTTP.jsonl](evidence/C01/C01_REGISTRY_HTTP.jsonl) · [C01_BCBCTI_BIND.json](evidence/C01/C01_BCBCTI_BIND.json) · [C01_CTI_ARTIFACT.json](evidence/C01/C01_CTI_ARTIFACT.json)
