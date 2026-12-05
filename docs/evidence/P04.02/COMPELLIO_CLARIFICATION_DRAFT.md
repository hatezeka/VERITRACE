# Draft for developer review

**Subject** — Expected checksum input for Compellio Registry TAR verification

Hello Compellio maintainers,

Could you clarify the representation an independent verifier should hash for a TAR? Page 1 of the BlockJump Getting Started Guide v1.1 describes SHA-256 over JSON canonicalized with RFC 8785. The Registry implementation at `341ddd7a9b171c89b0411ce63199cb0b41623379` hashes the UTF-8 output of `JsonElement.ToString()`. We tested that source revision in an isolated Windows-native lab with .NET 8.0.34 and Foundry Anvil 1.5.1 on development chain 31337. [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html) · [Pinned Registry source](https://github.com/compellio/DCAP.Web/blob/341ddd7a9b171c89b0411ce63199cb0b41623379/RestApi/Models/V1/TAR.cs#L46-L60)

We compared 17 independently retrieved on-chain checksums across 15 synthetic creations and two updates. SHA-256 of the preserved JSON object text matched all 17. SHA-256 of independently canonicalized RFC 8785 JSON matched two.

To reproduce, send the following two exact UTF-8 bodies separately to `POST /api/v1/TAR` in a private development lab. Use `Content-Type: application/json` and omit a trailing newline. Retrieve the issued TAR and read its initial checksum through `getChecksum(0)` at the deployed contract.

| Body | Observed on-chain SHA-256, without 0x |
|---|---|
| `{"b":2,"a":1}` | `3fb75453225c732a76b7899ea2096dda1455189c89817239732182f73fe5a09f` |
| `{ "a" : 1, "b" : 2 }` | `f58febeb7b3c10e65745cdaaf0bd64fe9d4851e3c724f4b91f2169f2d059d87e` |

Both bodies canonicalize to `{"a":1,"b":2}`, whose SHA-256 is `43258cff783fe7036d8a43033f830adfc60ec037382473548ac742b888292777`. The two observed commitments instead match their respective stored payload bytes. [Sanitized comparison, cases J01-1 and J01-2](../P04.01/CHECKSUM_COMPARISON.json)

1. Which exact bytes should a verifier hash for this Registry revision? Is the object text returned by the version-specific raw route the supported byte source?
2. Do selected official container releases implement different checksum semantics? If so, which image digest or version identifies each behavior?
3. Which supported verification procedure should clients follow for historical TAR versions and for a BCBCTI-generated wrapper? Is there a versioned test vector that distinguishes the STIX artifact checksum from the outer TAR commitment?

Thank you.
