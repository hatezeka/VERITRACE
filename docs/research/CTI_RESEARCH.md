# Cyber threat intelligence quality

STIX [T01] separates objects, relationships, time and assertions; TAXII [T02] specifies exchange, collections and manifests. NIST sharing guidance [T03] anchors provenance and dissemination boundaries. ATT&CK [O02] provides technique vocabulary. Track observed indicator (direct source event), reported indicator (attributed assertion), inferred relationship (derived hypothesis), and integrity proof (byte commitment). Model them as separately typed evidence. Conflicting reports remain separately attributable.

| Quality factor | Measurement proposal |
|---|---|
| Provenance and integrity | Verified source identity, exact STIX object/version, evidence and custody status |
| Freshness | Validate time window and expiry at evaluation time. Report age, clock quality and unknown times. |
| Corroboration | Count distinct evidence origins after dependency and duplicate analysis; syndicated assertions do not compound confidence. |
| Relevance | Match authorized tenant assets, environment and observable scope. Retain counterexamples. |
| Reliability and confidence | Track historical corroboration on time-ordered adjudicated data and preserve producer confidence separately. |

Represent factors as a vector with missing or conflict flags. Compare a simple exact indicator match with contextual decisions using precision-at-k, latency and adjudicated stale/duplicate rejection. Review cross-tenant distribution independently from parsing. Integrity does not establish correctness or relevance. BCBCTI profile, hashing, pagination and STIX-object-to-TAR version binding remain open under P02/P04. [BCBCTI API](../integrations/BCBCTI_API_CONTRACTS.md)