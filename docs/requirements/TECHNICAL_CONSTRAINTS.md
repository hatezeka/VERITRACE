# Technical constraints and verification boundary

## Registry (G p.1 and p.3)

Local deployment uses the upstream Compose file and GHCR images. The guide uses Git Bash on Windows. Standalone defaults are Registry/API and Swagger at localhost:8080 and chain port 8545. The illustrated API exchanges use JSON POST /api/v1/TAR, with 201 and id, version, checksum and data. GET /api/v1/TAR/{id} retrieves latest. PUT on the same resource creates a new version, and GET /api/v1/TAR/version/{id}:1 illustrates history. The guide accepts arbitrary JSON and describes using a type-defining TAR Profile linked through the record @context. Enforce sequential registration at the boundary. Reachability and wallet funds are documented diagnostics for contract deployment failure.

Independent verification compares SHA-256 of the RFC 8785 canonicalized payload to the version-specific contract checksum. P02.00 must establish exact response/error and ID semantics, profile bootstrap, signing and serialization scope, canonical payload bytes, ABI, retries, nonce handling and idempotency. P03.00 must validate creation, retrieval, history, known vectors, independent on-chain readback, diagnostics and isolation against a pinned real deployment.

## BCBCTI (G p.2)

The integrated upstream Compose stack publishes BCBCTI 8080, Registry 6060, chain 8545 and Explorer 5100. Standalone defaults collide on 8080 and 8545. Use isolated VERITRACE project infrastructure and preserve unrelated stacks.

The guide illustrates STIX 2.1 objects sent through TAXII 2.1 to /api/collections/default/objects with application/taxii+json;version=2.1 as Content-Type and Accept. Capture the HTTP 202 status ID and monitor /api/status/{id}. Retrieve /api/collections/default/manifest and extract x_bcbcti_registry_tar_id, then retrieve its TAR from the integrated Registry. The diagram describes a URL and hash crossing the Registry boundary while private indicators stay in storage. The StixBundle profile, JCS/hash verification and same-ID updates with a new TAR version are documented. No integrated authentication is provided. Treat data exposure and network isolation as release checks.

P02.00 should resolve media/header rules, discovery, pagination, status schemas, terminal errors, exact CTI checksum input, StixBundle profile, STIX version identity and storage/disclosure boundaries. P04.00 should demonstrate the real asynchronous workflow, manifest and Registry linkage, versioning, independent verification and restricted service access.

## Blockchain (G pp.1–3)

A TAR combines an off-chain JSON record and its per-record contract with on-chain version checksums. The illustrated URN binds an EIP-155 chain ID and contract address. A local chain is resettable and sufficient for a PoC. Public testnet can add externally inspectable evidence, subject to correct chain/RPC, contract, version, access and network retention. Mainnet charges real fees and is distinct from challenge testing. Registration and update each consume gas. Guide configuration uses DCAP__PrivateKey, DCAP__BlockchainUrl and DCAP__BlockchainId, with Shadownet chain ID 127823 and https://node.shadownet.etherlink.com as examples. Use dedicated unfunded-with-real-assets test wallets, free test coins, and ignored secret configuration. The example local key is public and local-only.

The proposals in P02.00 require pinned upstream README, OpenAPI, Compose, code and contract interfaces. No endpoint behavior, live test or transaction has been validated in this phase. [Open questions and constraints](OFFICIAL_REQUIREMENTS_REGISTER.json)