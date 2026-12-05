# TAR and evidence model

| Object | Boundary |
|---|---|
| Original evidence | Authorized original bytes, hashed byte-for-byte |
| Signed manifest | Internal canonical manifest and domain-separated signature, with detached signature and key reference |
| TAR payload | Independently versioned JSON projection submitted to Registry |
| Registry envelope | Id, Receipt, Data, Checksum, Version and _sdHashes in CLR model. Verify exact casing and nulls in P03. |
| Registry checksum | Prefixed hex of SHA-256 over this revision's UTF-8 RootElement.ToString() |
| On-chain checksum | 32-byte commitment indexed by contract version |
| Evidence export | Package with all relevant bindings, verification policy and proof metadata |

Creation composes `urn:tar:eip155.<chain>:<contract>` and starts the Registry envelope at version 1. Updates append an envelope with a new receipt and computed version. Lookup uses exact indexed ID and version. Contract indices have a separate origin. Validate address syntax and chain identity at the adapter, while retaining the exact identifier text for the Registry lookup. Neither an ID nor a checksum proves signer authority or factual accuracy. [Model and versioning](https://github.com/compellio/DCAP.Web/blob/341ddd7a9b171c89b0411ce63199cb0b41623379/RestApi/Models/V1/TAR.cs#L28-L108)

The guide and README describe TAR Profiles as Registry records defining record types and referenced via context. The README initialization examples cover root and DCAP profiles. Treat those examples as bootstrap references. No general profile validation is evident in the TAR write path. Verify concrete bootstrap, context resolution and profile evolution with the selected image. [Profiles](https://github.com/compellio/DCAP.Web/blob/341ddd7a9b171c89b0411ce63199cb0b41623379/README.md#L88-L203) · [Write path](https://github.com/compellio/DCAP.Web/blob/341ddd7a9b171c89b0411ce63199cb0b41623379/RestApi/Models/V1/TAR.cs#L46-L98)