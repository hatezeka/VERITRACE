# Proposed VERITRACE TAR profiles

ENGINEERING_INFERENCE. Internal profile names below require validation and registration in P03.00 or P04.00. All carry an internal schema version string, opaque record reference and explicit digest algorithm. Resolve upstream context only after bootstrap. Record the exact context binding and payload bytes for every TAR version. Govern incompatible changes with a new schema major and a separately identified profile binding. Keep legacy verification available.

| Profile | Required typed fields | Optional typed fields | Requirements / modules |
|---|---|---|---|
| Evidence Manifest | manifest digest (hex SHA-256), media type (string), size (nonnegative integer), signature reference (opaque string) | authorized retrieval reference (string) | OFF-02, CMP-06 / M07 M08 M12 |
| Merkle Evidence Batch | root (hex), leaf count (positive integer), tree algorithm/version (string) | sealed batch time (RFC 3339 string) | INN-05 / M07 M12 M22 |
| Chain of Custody Checkpoint | event digest (hex), sequence (nonnegative integer), custody policy version (string) | prior checkpoint digest (hex) | ARCH-03, CMP-06 / M10 M11 M12 |
| Incident Evidence Report | report commitment (hex), evidence manifest reference (opaque string), report schema version (string) | disclosure class (enum) | OFF-01, CMP-06 / M15 M23 |
| Verification Report | subject commitment (hex), verification-policy version (string), signed result reference (opaque string) | sanitized result category (enum) | INN-04 / M22 M23 |
| Threat Intelligence Reference | authorized artifact reference (opaque string), commitment (hex), selected version (string) | native BCBCTI TAR ID/version reference (object) | BCB-03, BCB-04 / M16 M17 M22 |

The payload digest covers the exact submitted projection. Raw bytes, signed manifests and Merkle roots retain separate domains. Exclude indicators, customer identities, credentials and private URLs from public metadata. The CTI reference remains VERITRACE metadata and coexists with the native StixBundle registration. [Native payload](https://github.com/compellio/bcbcti/blob/0670c345a2ebb01cdeb5ce041bb587f8a0d63871/Services/Ingestion/RegistrationPayloadFactory.cs#L14-L58)