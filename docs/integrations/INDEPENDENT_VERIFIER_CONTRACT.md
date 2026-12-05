# Independent verifier contract

A separately executable toolkit takes an export, trusted policy and individually configured Registry/RPC access. It independently parses components, checks raw byte digests, signature and signer trust, Merkle membership, and custody metadata. It verifies TAR identity and version, reads the chain independently, verifies the chosen payload boundary, and checks STIX artifact linkage when applicable. It records exactly which checks were performed and the checkpoint used.

| Evidence group | Required when applicable |
|---|---|
| Original | Evidence bytes or permissioned reference, raw digest and algorithm |
| Manifest | Exact signed bytes, signature, trusted key reference, algorithms and domain |
| Merkle/custody | Leaf/root, proof, ordering and tree version, custody statements and references |
| TAR | Exact submission payload, Registry envelope/checksum, TAR ID, logical version, chain ID, contract address and explicit contract index |
| Trust | Provider provenance, chain/checkpoint, block reference, verification policy and selected profile |

Return distinct machine-readable outcomes for verified integrity, content mismatch, invalid signature, untrusted source, invalid Merkle proof, Registry mismatch, on-chain mismatch, wrong chain, wrong version, missing verification evidence, Registry unavailable, blockchain unavailable and indeterminate. A dependency outage does not establish tampering. Collect per-check results so downstream tools can distinguish multiple failures. Unsupported canonicalization or an unresolved version mapping yields indeterminate. The toolkit trusts configured keys and chain provenance independently of VERITRACE's reported status.