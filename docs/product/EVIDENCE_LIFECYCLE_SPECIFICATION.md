# Evidence lifecycle specification

An evidence version identifies exact bytes acquired under a bounded source scope. Keep raw evidence separate from normalized events, forensic derivatives, CTI assertions and AI outputs. Capture at least a source identity, collector identity, stream, epoch, meaningful source sequence or authenticated acquisition identity, acquisition time and uncertainty, receipt/ingestion time, raw size, hash and media policy. A correct digest establishes byte consistency in its scope. A signature and trusted signer add authenticity of the attributable statement. Completeness is restricted to instrumented expectations. Factual correctness remains a conclusion requiring separate adjudication.

```mermaid
flowchart LR
    A[Authorized acquisition] --> B[Durable original and intake receipt]
    B --> C[Canonical manifest and signature]
    B --> D[Versioned normalized and derived artifacts]
    C --> E[Epoch chain and Merkle membership]
    C --> F[Encrypted vault and retention]
    D --> G[Provenance and custody records]
    E --> H[Guarded Registry intent and exact commitment]
    F --> J[Approved package and recipient scope]
    G --> J
    H --> J
    J --> K[Independent versioned verification]
```

## Record fields and ownership

| Data | Owner and immutability | Lifecycle and verification |
| --- | --- | --- |
| Original bytes, size and stored original content hash | M06 accepts and M08 preserves a separately addressed immutable version. M07 hashes exact acquisition bytes using SHA-256. | Copy without normalization/transcoding. A mismatch quarantines the representation and holds publication. Authorized correction is a new version or acquisition with explicit lineage. |
| Source identity, collector identity, stream, epoch and sequence | M05 owns authenticated source/collector and versioned stream profile. At intake scoped identity and supplied sequence are immutable for a capture. | Use version-specific attribution and authenticated epoch changes. Missing/unsupported sequencing is explicit. Replay identity binds the tenant, source, stream, epoch and sequence or an authenticated stable acquisition ID under the profile. |
| Acquisition and ingestion times | Acquisition claim and receipt/ingestion observations are immutable. Record timestamp authority, device or server clock and uncertainty separately. | Keep original event clock and accepted receipt clock with offsets and intervals. A corrected interpretation is appended. |
| Canonical manifest and detached signature | M07 stores validated unsigned JCS bytes, digest, schema and proof purpose, and a separate signature envelope and exact key/algorithm reference. | Check canonical shape and raw digest. Resolve signer issuer/scope and historical key trust independently. Keep older signatures and key status records as allowed by policy. |
| Hash-chain position and checkpoint | M07 binds immutable chain position, previous/head digest, manifest version and signed checkpoint to the expected tenant/stream/epoch. | Logical chain acceptance order differs from observed source time and may differ from source sequence. Retain gap/duplicate context separately. |
| Merkle batch membership and inclusion proof | M07 freezes each sealed batch's scope, ordered leaves, root, size, version and exact leaf indices. Proof versions are immutable. | Bound proof paths and match root, ordered sibling direction and count. Adaptive admission and delays remain separately attributable. M12 only marks genuine external state after verification. |
| Vault storage reference | M08 maintains the immutable evidence/object linkage and a versioned scoped storage locator with policy and key reference. | Verify durable staged bytes before publishing locator. Live access always needs current grant. Restore must reproduce verified bytes and record an authorized storage move. |
| Provenance relationships and custody actions | M10 and M11 append typed edges, actions, actor/time/authority, transfers and checkpoints against exact versions. | Bound visibility, preserve contradictions and retain earlier observations after corrections. Record sending and receiving separately, including uncertain receipt. |
| External commitment reference, TAR version and blockchain reference | M12 records versioned request journal and validated binding, including exact submitted projection, TAR ID/logical version, independently established index, chain ID, contract address and checkpoint/receipt. | Keep exact submitted and retrieved content boundaries separate. Verify native profile and digest/version against actual runtime evidence before enabling genuine proof. Off-chain storage and public proof have separate disclosure rules. |
| Verification history | M22 appends run and individual check records against exact subject, independently sourced trust policy, checked time and external observations. | New read, new checkpoint or new policy produces a linked run. Unavailable, unresolved, missing and denied inputs do not overwrite older valid observations. |
| Retention status and access grant | M08 records versioned class/retention/hold and authorized tombstone. M03 maintains current scoped permission, expiry and release. | Controlled disposal requires explicit authority and no applicable hold. Preserve minimum authorized digest/custody metadata where policy permits. Expiry may block retrieval while history remains observable. |

M06 durably stages complete bytes before committing accepted evidence and its outbox intent, so an acknowledged source retry can find the exact prior result. Failed or unlinked staged objects are checked against committed metadata and retention prior to cleanup. Evidence sinks apply tenant-scoped uniqueness. External calls occur after durable intent and do not share the database transaction; change status only upon a recorded observation or explicit recovery disposition. [Internal contracts](INTERNAL_INTERFACE_SPECIFICATION.md) · [Recovery](FAILURE_AND_RECOVERY_SPECIFICATION.md)

## Byte and proof contract

Use P05 SHA-256 on original raw bytes E, yielding H_E. Form unsigned manifest M under the approved strict I-JSON schema. H_M = SHA-256(JCS(M)). Pure Ed25519 signs the concatenation of the ASCII domain `VERITRACE/MANIFEST/v1`, byte 0x00, and the 32-byte binary H_M. The detached envelope records format, algorithm and key reference. A claimed source signature and the platform manifest signature are distinct trust statements. Hex strings present digests and do not replace binary inputs to this contract. Reject unsupported version/algorithm, duplicate properties, nonfinite values, and malformed or unauthorized metadata. Key authority, scope and signing-time revocation are separate from deterministic signature matching. [P05 cryptography](../research/CRYPTOGRAPHY_RESEARCH.md)

For an approved stream/epoch use C_0 = 32 zero bytes and C_i = SHA-256(C_(i−1) ∥ H_Mi). Bind the signed checkpoint to tenant, stream, epoch, position and head. For a Merkle batch use the P05 RFC 9162 topology with H(empty), leaf H(0x00 ∥ H_Mi) and interior H(0x01 ∥ left ∥ right). Tree shape splits at the largest power of two below the size. Check leaf index, tree size, path order, root and checkpoint, including absence of extra proof nodes. A proof is meaningful only for the specified ordering and tree scope. The published binding ties the exact root/version to the approved projection. [Adaptive model](../research/ADAPTIVE_MERKLE_BATCHING_MODEL.md)

The raw byte hash, manifest digest, Merkle root, STIX artifact digest, TAR wrapper digest, and on-chain checksum are different authorities and inputs. P02 found an unresolved difference between the official RFC 8785 guidance and the Registry's observed source representation. P04 must observe actual wire bytes, runtime payload, reported checksum and on-chain checksum, and prove historical index and chain/checkpoint binding. Until then an affected external check remains indeterminate or unavailable under its scope. [Registry cryptographic contract](../integrations/CRYPTOGRAPHIC_VERIFICATION_SPECIFICATION.md) · [External gaps](../integrations/runtime/OPEN_CONTRACT_EVIDENCE.md)

## Logical persistence and transactions

The [domain catalog](DOMAIN_ENTITY_CATALOG.json) records stable identities and conceptual namespaces as ownership groupings. The canonical design approves PostgreSQL primary persistence and tenant-aware data access. Physical schemas, table names, volume layouts and migrations are P11 and later module work. Use composite tenant-qualified identities and apply approved row-level controls to persisted relations. Support evidence and content encryption under current policies with authorized key handling separate from persisted metadata.

| Aggregate scope | Atomic responsibility | Adjacent effect and recovery |
| --- | --- | --- |
| Tenant, principal and authorization | Update membership/version and policy-scoped approval with tenant-bracketed constraints. Sensitive effective changes emit protected audit. | Authenticator and job caches recheck current scoped grants after revocation/policy change. |
| Accepted capture and durable intent | Commit the evidence identity, protected staging reference, deterministic replay identity and outbox in one database transaction following staged read-back. | Store, signer and downstream work are reconciled by stable references. No acceptance response before the durable pair. |
| Vault object and retention | Approve exact-version access and mutable policy in scoped transactions. Promotion or restore publishes only verified readable bytes. | Approve deletion separately and preserve authorized tombstone/checkpoint. Retry after reviewing possible external or storage effects. |
| Chain checkpoint and sealed batch | Serialize or version-guard chain head and batch seal per exact tenant scope. Persist leaf ordering, digest and registration intent. | External writer availability delays the immutable intent or leads to review. It cannot rewrite a sealed batch. |
| Provenance and custody | Validate type and tenant and prevent concurrent forbidden DAG/custody cycles. Commit new action and predecessor/audit references. | Preserve independent recipient receipt and corrective actions as appended observations. |
| Registry and CTI | Commit local attempt/outbox before provider effect. Store each observation and per-item exact version association. | Shared write coordination, qualified read observations and approved reconciliation bind or block the effect independent of the database status. |
| Incident, analytics and review | Version case, model/policy inputs and typed outputs. Keep independent proof context and review scope immutable for each output. | Failed external model or worker preserves previous observations and vault. Review/approval essential to consequential delivery. |
| Release and verification | Freeze package version, bytes/checkpoint scope and audience with approval. Keep delivery and independent verification per run. | New recipient, version, policy or check attempt produces a new version or explicit authorized result, with prior release protected. |

A declared hash, an anchor and a trusted signature serve different claims. Source compromise, unobserved telemetry, historical policy uncertainty and unavailable upstream services remain explicit to recipients. [State machines](STATE_MACHINE_SPECIFICATION.md) · [Independent verifier](INDEPENDENT_VERIFIER_SPECIFICATION.md)
