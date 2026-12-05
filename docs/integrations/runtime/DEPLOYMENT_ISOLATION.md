# Controlled deployment isolation

P03.00 authorizes the experimental environment needed to investigate P02.00 uncertainties. The P02.00 gate remains open. The project uses separate Compose projects, one private network each and independent volumes for Registry and chain state. The integrated project adds a BCBCTI data volume and an Asset Explorer service slot. Images must be genuine and digest locked. The slot is gated on an authorized official distribution or a reviewed build from the official pinned source. This phase keeps the future application database private on internal port 5432 and does not deploy it.

| Service | Container TCP | Registry lab host TCP | BCBCTI lab host TCP | Internal connection |
|---|---:|---:|---:|---|
| Registry | 8080 | 16060 | 26060 | registry-api:8080 |
| Anvil | 8545 | 18545 | 28545 | ethereum:8545 |
| BCBCTI | 8080 | — | 18080 | bcbcti:8080 |
| Compellio Asset Explorer | 3000 proposed | — | 15100 | Private Registry via proxy |

Every publication binds IPv4 loopback. Registry and RPC bindings are for local OpenAPI and independent experiments. The pinned upstream samples overlap on 6060, 8545 and 5100. The Getting Started Guide instead gives standalone Registry 8080. The local assignments deliberately differ and must be rechecked against Windows IPv4/IPv6 exclusions and listeners before launch. Sequential lab startup controls host memory use even when port assignments are disjoint.

The TLS-disabled option in the pinned Explorer example is excluded. The pinned proxy has an upstream default when the application URL is unset. Before an Explorer build is admitted, validate the private Registry routing at the server and browser boundary, disable or contain external asset fetches, and confirm the build-time and runtime handling of NEXT_PUBLIC_API_BASE_URL. The proposed container port must be confirmed against that build. The local chain URL is optional UI configuration and does not establish chain browsing capability. [Pinned proxy](https://github.com/compellio/dcap-asset-explorer/blob/02bebaa65129338f59dc2b3f29464188606c0636/app/api/proxy/%5B...path%5D/route.ts) · [Compose source analysis](../DOCKER_DEPLOYMENT_SPECIFICATION.md)

Keep secret values outside the tracked configuration. Pass the local-only signer from the ignored environment file after checking image and chain selection. The stock Anvil development accounts are for this isolated lab only. Use sanitized extracts for evidence. Validate interface reachability and non-loopback rejection after startup, and confirm Compose project labels on all objects before making changes. An internal network declaration and loopback config are static controls whose behavior still requires host verification.