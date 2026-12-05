# Independent verification

Specify a verifier that accepts explicit authenticated evidence packages and independently configured signer trust and chain/RPC checkpoint. It does not use application-reported success. RFC 8032 and 9162 supply signature and proof primitives [H03, H04]; proven provenance data [F03] supplements custody interpretation. Export manifest ID/bytes, raw evidence or authorized reference, signature and key metadata, custody/provenance, leaf/index/size/proof/root, exact TAR payload, historical Registry version, chain ID, contract identity and pinned checkpoint.

1. Parse strict versioned formats and establish authorized evidence scope.
2. Recompute raw digest and JCS manifest digest, authenticate signer and check key trust and custody metadata.
3. Verify Merkle and optional consistency proof, select independently trusted chain and contract, and resolve exact historical TAR version to independently verified contract index. Compare canonical bytes and on-chain value only under validated contract behavior.
4. Return per-check outcomes and reasons. Preserve valid, content mismatch, invalid signature, untrusted key, missing proof, invalid Merkle proof, wrong chain, wrong version, unavailable, and indeterminate. Disentangle unknown key state and off-chain service denial from content mutation.

Use known vectors plus novel independently generated evidence, wrong chain, wrong index, partial packages and unavailable services. Verify that a separately supplied package can be checked without VERITRACE backend. Historical mapping and actual service selection are P04 tasks. [External verifier contract](../integrations/INDEPENDENT_VERIFIER_CONTRACT.md)