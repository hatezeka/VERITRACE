# Independent verifier specification

An authorized independent verifier runs a separately executable CLI with a pinned build, approved exact-version package and independently obtained trust configuration. It can check local material without a producer application session. External access requires separate authoritative Registry, RPC and where applicable BCBCTI permissions. Producer headlines, cached dashboards and Explorer visualizations may guide review and cannot establish any verdict. [P02 verifier contract](../integrations/INDEPENDENT_VERIFIER_CONTRACT.md) · [P05 research](../research/INDEPENDENT_VERIFICATION_RESEARCH.md)

## Versioned package and policy

| Component | Required scope |
| --- | --- |
| Inventory and manifest identification | Versioned package envelope and deterministic inventory with per-component type, size, digest, exact evidence revision, authorized omission scope and claimed method. Authenticate the package manifest under configured authority or independently trusted reference. Detect unsupported schema, duplicates, unsafe paths and bounds violations. |
| Raw evidence or reference | Exact original bytes or authorization-bound exact-version pointer, raw hash, source/collector, stream/epoch, source sequence or recorded unsupported state and source/receipt clocks. A redacted derivative is a new identity referencing a separately governed original. Withheld required checks are named. |
| Signature and key | Exact canonical unsigned manifest bytes, algorithm/version and detached Ed25519 envelope, expected trust scope, independent public key and historical transitions. A package-supplied key may be inspected, with trust based on independent configuration or authorized issuer. |
| Proof material | Hash-chain/checkpoint and version, Merkle root/count/index and ordered proof, custody assertions/prior links, reasoned scope and provenance. Attributed actions record authority, actor/time and receipt separately. |
| Registry and blockchain | Actual exact submitted projection and observed envelope/checksum as authorized, TAR ID/logical version, verified chain identity/address/index derivation and independently trusted checkpoint. Supply verifier selection policy and expected digest boundary. BCBCTI scope adds authorized STIX object/version, private digest, manifest/status and exact TAR association. |
| Authorization and trace | Tenant-safe disclosure, recipient/purpose, classification/disclosure limits, approved exact package revision and artifact integrity policy. Avoid credentials or globally reusable raw locators. Trace from package result to evidence or explicitly withheld inputs. |

Format declarations are functional and additive. P24 freezes supported manifest/archive and canonical wire schema and version negotiation within approved scope. Reject unsupported major formats explicitly. Validate before extraction/hydration and prohibit unintended file writes, path traversal and default network resolution. Resolve permitted references only after authorization, origin/location and version verification. Preserve independent key and chain configuration when packaging convenience offers hints. [Evidence lifecycle](EVIDENCE_LIFECYCLE_SPECIFICATION.md) · [Interface IF-28](INTERNAL_INTERFACE_SPECIFICATION.md#if-28-independently-executable-verifier)

## Deterministic verification sequence

1. Validate package shape, required components and scoped type/size/algorithm, inventory and expected version. Record all eligible checks, guard limits and deliberately withheld data.
2. Recompute raw SHA-256 and canonical manifest digest from exact eligible content. Verify detached signature and key identity, issuer/use, trust, authorization/time scope and historical revocation separately. Distinguish malformed or unsupported encoding from mismatch.
3. Check exact Merkle leaf/tree count/index/root and path. For applicable hash-chain verify scoped predecessor and signed checkpoint and qualify any missing sequence history. Verify custody statement references and predecessor/authority/receipt evidence available to the recipient. Missing disputed links remain visible.
4. For applicable genuine commitment proof, retrieve exact TAR version over authorized route using P04-verified wire policy. Validate expected logical version, chain/address and deployed index mapping. Independently read exact checksum from approved RPC and verify chain identity/checkpoint and version. Compare authorized submitted/retrieved representation and digest without conflating mathematical domains or substituting current TAR. If the required P04 contract is unverified, mark indeterminate. For scoped historical BCBCTI, compare private object's exact canonical digest separately from the outer TAR checksum, prove manifest/version mapping and policy, and preserve historic association.
5. Emit structured report including format/verifier versions and build reference, package/evidence version, policy/key source and chain checkpoint refs as disclosed, timestamp/status/reason per check, reproducibility inputs and explicitly omitted details. A scoped optional human-readable view carries same outcomes. A new run and checkpoint create linked observations. Authenticate the reviewer or obtain an independent signature where custody policy requires; the producer cannot write a reviewer result.

| Machine-readable check outcome | Meaning and example |
| --- | --- |
| VALID | Ran and matched required byte, signer trust, scope, path or version under named scope and trusted inputs. |
| INVALID | Deterministic check failed, including raw or metadata mismatch, invalid signature/proof or known wrong chain, digest or version. |
| UNTRUSTED | Cryptographic or attribution data were processed but required trust or actor authorization did not hold or trusted authority is rejected. |
| MISSING | A required item/reference/proof is absent from accessible intended scope, or is expressly withheld/expired. |
| UNAVAILABLE | A required dependency cannot be accessed or has timed out within the policy. Network failure conveys service state, with tamper evidence separately checked. |
| INDETERMINATE | Required upstream semantics, version mapping, unsupported format, trust history or conflicting observations cannot support a determinate result. |
| NOT_APPLICABLE | This selected check is outside the approved evidence profile, with a reason in the report. |

Report every check and required applicability independently. Use an invalid/untrusted failure disposition when those required checks fail, a distinct non-success disposition for unresolved required checks, and success only for the declared scope when all required applicable checks are valid; all inapplicable is indeterminate for required evidence. Retain specific reason codes for content mismatch, invalid signature, wrong chain, wrong version, revoked key, Registry/chain outage and missing custody/sources. Actual CLI invocation and numeric exit code allocation can be finalized in P24. Use no write path for verification, permit bounded approved reads only and avoid retry-dependent proof changes outside named checkpoints. [SM-02](STATE_MACHINE_SPECIFICATION.md#sm-02-independent-verification-run) · [P04 experiment resources](../integrations/runtime/P04_EXPERIMENT_PROTOCOL.md)

## Required independent evidence

Provide held-out packages and separately authorized known-answer vectors that demonstrate raw and metadata tampering, wrong signer/revocation, missing or invalid Merkle path, mixed unavailable/local results, wrong identity and version, authenticated chain/checkpoint scope and BCBCTI object versus outer TAR digest. Verify using actual Registry and authorized chain state where required, disclose local chain reset limits, then compare evaluator observed outcome to sealed oracle. EXP-01, EXP-02, EXP-03, EXP-04, EXP-06 and EXP-07 and BB-01–05, BB-09, BB-12 and BB-17 retain canonical definitions. No results are asserted in P07.
