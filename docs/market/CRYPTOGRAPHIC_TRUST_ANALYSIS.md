# Cryptographic trust alternatives

| Alternative | Documented counterpart | Trust and comparison boundary |
|---|---|---|
| Sigstore/Rekor | Artifact signing, log commitments and inclusion verification | Trust identity issuer and log/checkpoint policy. Public log metadata can affect confidentiality. Compare portable proof and client ergonomics on artifact fixtures. |
| immudb | Verifiable database history | Verify clients, state/checkpoint and availability assumptions. May be preferable when verifiable state within one datastore is sufficient. |
| OpenTimestamps | Bitcoin timestamp proof | Commit bytes and verify the proof with independent chain data. Confirmation delay and public metadata are different requirements from custody. |
| Trillian | Merkle append-only log with proofs | Verify checkpoint source and log operator policy. No dependence on blockchain for the log itself. |
| Compellio Registry | Required versioned TAR and external proofs | Independently verify selected chain, version, canonical bytes and RPC. Historic index and JCS remain open. |

Evaluate exact byte boundary, proof size, inclusion and history semantics, verifier dependencies, available data, cost, latency, disclosed metadata and outage outcomes. Blockchain introduces its own trust and availability assumptions. Preserve raw evidence separately, model cryptographic integrity independently of completeness and truth. [P05 proof design](../research/CRYPTOGRAPHY_RESEARCH.md)