# D02 Unknown-Input Generation

## 1. Mechanism

- `generation.Gen(seed, scenario_id)` seeds a `random.Random` from `HMAC-SHA256(seed, "d02-gen-1|" + scenario_id)`.
  Each scenario has its own independent stream, so adding cases to one scenario does not shift another.
- The generator version `d02-gen-1` is recorded in every result and pinned in the holdout ledger.
- Case tokens are `HMAC(seed, counter)`, truncated to 24 hex characters. They carry no category.
- Identifiers have the form `prefix-<16 hex>`, tenants `tnt-…`. They come from the same keyed stream, so a target
  cannot precompute them without the seed.
- **Determinism:** the same seed and version give byte-identical public cases. This is tested across all 18
  scenarios. Full replays reproduce `resultDigest`, including BB-16 and BB-18.
- **Seed sensitivity:** a different seed gives different public cases for every scenario (tested).
- **Seed classes:** the public development seed `d02-public-development-seed-1` is published and must never be used
  as a holdout. An evaluator-private seed (≥ 256 bits, outside the repository) is used only through the holdout
  ledger. Results then disclose `seedSha256`, never the seed.

## 2. What is generated per scenario

| Scenario | Unknown inputs | Reference (sealed) produced by |
|---|---|---|
| BB-01 | Random binary, Unicode text in 4–5 encodings, empty-adjacent, ~70 KiB blobs, JSON-like | SHA-256 oracle (FIPS known answers) |
| BB-02 | Small/medium/large originals × {unmodified, single-byte, multi-byte, truncated, appended, same-length-different}; random prior dimensions | SHA-256 oracle + independent composition rule |
| BB-03 | Random manifests in canonical-equivalent forms (key order, whitespace, escapes, number forms), modifications, malformed forms, a > 2^53 integer | `rfc8785` (strict parse) |
| BB-04 | Lab Ed25519 keys from seed material; valid, modified content/signature, wrong/untrusted/revoked/missing key, unsupported encoding, wrong domain | OpenSSL Ed25519 + key-provenance rule |
| BB-05 | Invalid IDs, versions, encodings, oversize content, bad proofs, duplicate members, type confusion | Contract restatement |
| BB-06/07 | Event sequences with gaps, late arrivals within and beyond grace, epochs, permutations | `oracles/streams.py` (SM-06 fixture rules) |
| BB-08 | Duplicate, replay and conflicting submissions | Expected record and submission counts |
| BB-09 | Identity, provenance and custody graphs with conflicts and cycles | `oracles/provenance.py` |
| BB-10/11 | Registry modes, including timeout after commit and interrupted after commit; restarts | Expected SM-04/SM-05 states and external submission counts |
| BB-12 | Tenants, roles from the 350-row role–capability matrix, canaries | `oracles/authz.py` |
| BB-13 | Event units with unseen combinations, unsupported profiles, unseen-majority types, out-of-range features, missing/invalid fields, model unavailable/tampered | B01 state guards (allowed-state sets; no prediction required) |
| BB-14 | RFC 5737/3849 addresses, RFC 2606/6761 names, IPv6 non-canonical forms, defanging, malformed syntax, conflicting sources, missing attribution, STIX 2.0, unsupported relationships, enrichment modes | Expected normalized values and assessments |
| BB-15 | Structured facts rendered to evidence text; questions about the entity, a near entity, other attributes and other times; contradictions; injections; unauthorized and integrity-failed items | The structured fact table (never the target's reading of the text) |
| BB-16 | Instance IDs, probe payloads, the omitted config key | SHA-256 of the probe; descriptor rules |
| BB-17 | Packages: random content, manifests in canonical and non-canonical forms, lab keys, Merkle trees of size 2–33, trust inputs; mutations; > 256 KiB content | rfc8785 + OpenSSL + recursive RFC 9162 |
| BB-18 | Request IDs, payloads, workload sizes C+Q±k, deadline-exceeding costs | SHA-256 per request; capacity arithmetic |

## 3. Independence of references

- Oracles are independent of the fixture targets. Where an oracle uses a library (`rfc8785`, `cryptography`), the
  target uses a separately written implementation (`targets/jcs_impl.py`, `targets/merkle_impl.py`), or vice versa.
- Property-based tests check agreement between the two on random inputs: Hypothesis JSON values for JCS, and
  Merkle trees of size 1–70 with proof corruption.
- The Package C engines are compared as published reference engines, read-only at `abc5b7a`. They are not used as oracles.

## 4. Limits of "unknown"

- The fixture targets were written by the same author as the generators. "Unknown" means the specific inputs, not
  the input *distribution*, are unseen by the target code. Only a product evaluated with an evaluator-private seed
  under the holdout protocol satisfies the canonical unknown-input requirement.
- Generators cover the documented categories only. Categories not anticipated here are not covered.
