# VERITRACE integration design

ENGINEERING_INFERENCE. The Evidence Vault keeps raw bytes and manifests. The Cryptographic Engine seals typed commitments and the adaptive Merkle mechanism produces a root and independent proof. The transactional outbox ties internal durability to registration intent. The Registry gateway isolates serialization, routes, normalized states and provenance from domain logic. The BCBCTI gateway controls private STIX submission, status reconciliation and manifest linkage. The threat intelligence module consumes the verified object binding. The external verifier is independently executable. Audit and operations capture correlation, evidence references, state transitions and confidence.

```mermaid
flowchart LR
    A[Evidence Vault] --> C[Crypto and adaptive Merkle]
    C --> O[(Transactional outbox)]
    T[Threat Intelligence Engine] --> O
    O --> W[Coordinated writer]
    W --> R[Registry gateway]
    W --> B[BCBCTI gateway]
    B --> U[Private TAXII]
    U --> X[Authentic Registry]
    R --> X
    X --> L[Chain]
    V[Independent verifier] --> L
```

Tenant policy authorizes every boundary. Internal methods take explicitly versioned manifest, intent and receipt references. They expose durable status without promising upstream idempotency. Detect profile or checksum behavior changes across upstream upgrades. Keep genuine services and avoid forks. [Recovery](REGISTRY_CONCURRENCY_AND_RECOVERY.md) · [Verifier](INDEPENDENT_VERIFIER_CONTRACT.md)