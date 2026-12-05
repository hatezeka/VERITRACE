# External API specification

This specification covers the official Compellio Registry and BCBCTI revisions in the [upstream source inventory](UPSTREAM_SOURCE_REGISTER.json). It uses evidence states OFFICIALLY_DOCUMENTED, VERIFIED_IN_SOURCE, VERIFIED_IN_INTERFACE, VERIFIED_AT_RUNTIME, ENGINEERING_INFERENCE, UNRESOLVED and CONFLICTING_EVIDENCE. Each state denotes evidence scope. No exact-version runtime claim was established.

| Area | Specification | Critical unresolved issue |
|---|---|---|
| Registry | [Architecture](COMPELLIO_REGISTRY_ARCHITECTURE.md), [contracts](REGISTRY_API_CONTRACTS.md), [TAR model](TAR_DATA_MODEL.md) | Image provenance and checksum behavior |
| Proof | [Cryptography](CRYPTOGRAPHIC_VERIFICATION_SPECIFICATION.md), [chain interface](BLOCKCHAIN_CONTRACT_SPECIFICATION.md), [independent verifier](INDEPENDENT_VERIFIER_CONTRACT.md) | Logical and contract version binding |
| BCBCTI | [Architecture](BCBCTI_ARCHITECTURE.md), [API](BCBCTI_API_CONTRACTS.md), [verification](BCBCTI_VERIFICATION_SPECIFICATION.md) | Profile context and exact wire behavior |
| Deployment | [Compose](DOCKER_DEPLOYMENT_SPECIFICATION.md), [security](EXTERNAL_INTEGRATION_SECURITY.md), [recovery](REGISTRY_CONCURRENCY_AND_RECOVERY.md) | Resource headroom, immutable images and shared writer safety |
| VERITRACE design | [Profiles](VERITRACE_TAR_PROFILES.md), [integration architecture](EXTERNAL_INTEGRATION_ARCHITECTURE.md), [planned tests](INTEGRATION_TEST_SPECIFICATION.md) | Subsequent authorized validation |

The Asset Explorer repository is official and is a separate visualization client. Its Registry client consumes receipt-based lookup. Pinned Compose examples use Otterscan for the chain explorer. [Asset Explorer client](https://github.com/compellio/dcap-asset-explorer/blob/02bebaa65129338f59dc2b3f29464188606c0636/lib/api.ts#L351-L378)