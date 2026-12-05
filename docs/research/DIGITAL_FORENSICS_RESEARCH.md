# Forensic lifecycle and custody

NIST preservation guidance [F01] draws attention to both objects and storage media. SP 800-86's integration scope [F02] motivates separate collection, examination, analysis and reporting. ISO 27037 [F04] was catalog-only. PROV-DM [F03] supplies typed relationships and attribution, while authenticity still depends on the collection process.

1. Enroll an identified collector and record authorized scope. Record acquisition tool/version, source identity, local and receipt times with uncertainty, acquisition errors and original bytes. Compute the raw hash before analysis.
2. Commit the manifest and signature to a restricted evidence vault. Retain metadata under policy, maintaining raw–derived boundaries and validation outcomes.
3. Model a custody action as (tenant, evidence ID, event ID, actor identity, actor role, action, object revision, prior action hash, observed and asserted timestamps, authorization decision, evidence reference). Sign or otherwise authenticate it; never overwrite original actions. Record transfer acceptance and disagreements as independent actions.
4. Differentiate original bytes, reproducible derived artifacts and analyst assertions. Derived records name input digests, method/version and authorization. Preserve an access/retention audit while fulfilling retention holds and authorized purge policy.
5. Report attribution and time quality, custody discontinuities, exact external commitments and verification outcomes. Independently validate original hash and signer trust before relying on a derived statement.

Evidence hash match guards identity across copies. It does not prove acquisition completeness, admissibility or source truth. Use clock uncertainty overlap as ambiguity, preserve control-path audits, and test mismatches, changes after acquisition and missing handoffs. [Provenance model](EVIDENCE_PROVENANCE_GRAPH_MODEL.md)