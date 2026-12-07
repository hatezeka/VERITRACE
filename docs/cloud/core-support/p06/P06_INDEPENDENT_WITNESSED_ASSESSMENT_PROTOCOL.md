# P06 independent witnessed assessment protocol (AC-P06-09)

CLAUDE.CORE.P06 · 6 December 2026 · **PROPOSED, not authorized, not executed**

Purpose: supply the AC-P06-09 behavior that documentation leaves open, in case authoritative Axon documentation remains unavailable. The [P06.01 reconciliation](../../../governance/P06.01_MARKET_EVIDENCE_RECONCILIATION.md) allows "an independently witnessed, authorized evaluation of a representative export". Execution requires separate developer authorization and the prerequisites below. Claude has not contacted Axon or any agency, created accounts, or purchased anything.

## 1. Prerequisites (all currently unmet)

| ID | Prerequisite | Requirement |
|---|---|---|
| WA-P1 | Product and edition | Axon Evidence cloud DEMS (CP10). Record the license tier (for example Basic/Pro), the release month and the tenant region. Not Evidence Local, Axon Justice or Axon Records. |
| WA-P2 | Authorized access | An existing, lawfully held tenant whose owner gives written approval for this test. Alternatively, an Axon-provided evaluation or sandbox tenant obtained by the developer through Axon's own channels. No impersonation and no account creation by Claude. |
| WA-P3 | Permissions | An operator role able to upload, run evidence and case audit trails, bulk-download and create a case-share download link. Record the exact role and permission names. |
| WA-P4 | Test-only evidence | Synthetic files created for the test (for example a generated MP4, JPEG and PDF) with SHA-256 recorded **before** upload. No customer, citizen or case evidence. |
| WA-P5 | Recipient environment | A separate machine and identity with no Axon account or session, and no access to the tenant. |
| WA-P6 | Witness | An independent reviewer (per the P07.00 owner rule) who is not the operator, has no Axon commercial interest, and attests to each step. |
| WA-P7 | Legal and contractual | The tenant owner confirms that testing and publication of structural results are permitted under their Axon agreement. Results stay confidential until cleared. |

## 2. Procedure

1. **Baseline.** Record the pre-upload SHA-256 of each test file (T0), the tool and version, the operator, witness, date and time in CET.
2. **Ingest.** Upload through a documented path. Record the Document Checksum shown on the Details page and its algorithm label.
3. **Derived file.** Create one derivative (for example a redaction or clip) to exercise the parent-checksum field (MS68).
4. **Custody events.** Perform view, download and share actions. Generate the evidence audit PDF and the case audit PDF.
5. **Export A, bulk.** ZIP download with audit trail and inventory options selected (MS51).
6. **Export B, case-share download link.** Include audit trails (lead L02). Deliver the link to the recipient environment (WA-P5).
7. **Recipient verification, off-platform.** The recipient, without Axon access:
   - recomputes SHA-256 of every received file and compares it with T0 and with any digest printed in the package;
   - inspects every PDF and archive for a digital signature (PDF signature dictionary, detached `.sig`/`.p7s`, signed manifest), a certificate chain, a timestamp token (RFC 3161) or any verification instruction;
   - records whether any signature validates against a trust anchor obtainable **independently** of the package, and its source;
   - performs a tamper test on a copy: alter one byte of a file and one audit PDF entry, then repeat the checks and record whether the alteration is detected and by what means.
8. **Recipient verification, on-platform (if offered).** Record any Axon-provided verification path, the account and licence it requires, and its result.
9. **Close.** Delete the test evidence according to the tenant owner's policy. Record the deletion audit event.

## 3. Expected observable outcomes (record whichever occurs; none is presumed)

| Property | Observable that settles it |
|---|---|
| Content integrity | The recipient SHA-256 matches or does not match T0 and the package digest. Algorithm labels recorded. |
| Origin authentication | A signature is present and validates against an independently obtained Axon or agency key. Otherwise "no recipient-verifiable origin signature observed". |
| Custody-history authentication | The audit PDF is signed or otherwise integrity-protected and detects the one-entry tamper. Otherwise "tamper not detectable off-platform". |
| Platform dependence | Verification succeeds only with Axon access, or also without it. |
| Licensing dependence | Any extra licence or service required, as stated by the product UI or contract. |

## 4. Evidence artifacts to retain

The T0 hash list, recipient hash outputs, screenshots of the Details/audit/share configuration, the received archive manifests, signature-inspection tool outputs (tool, version, command), tamper-test results, the witness attestation (signed and dated), tenant release notes or version, and the role and permission export. Store these under a separately authorized evidence path, not in `docs/cloud`. Redact tenant identifiers before sharing.

## 5. Limitations

A single tenant, tier, release and region cannot establish behaviour across all editions or across time. A sandbox may differ from production. The results are product behaviour, not legal admissibility. Absence of an observed feature in a correctly scoped test can support an **explicit observed boundary** for that edition. It is not proof that the feature is unavailable in other configurations. No VERITRACE comparison is valid until VERITRACE's own verifier (F28, M22) is implemented and tested under the same protocol.

---

## Addendum — CLAUDE.CORE.P06.01, 7 December 2026 (appended; the protocol above is unchanged)

Current Axon documentation refines these prerequisites and steps without altering them:
- **WA-P1:** the License Tier FAQ (Q16, revised 19 Aug 2026) lists Audit Trail and case sharing for Basic, Pro and Pro+. A Basic-tier role is therefore sufficient for steps 4–6. Record the tier actually used.
- **WA-P2/P3:** case share requires the Case Share and Case Sharing by Reference features to be enabled by an Axon representative, plus the share, share-externally and share-external-download-link permissions (Q01).
- **Step 6:** select the Audit Trails and Table of Contents attachments (Q02). The download link can be used by anyone who receives it (Q01).
- **Step 7:** also record the evidence and parent checksum from the audit header (Q08), and the hex digests (Q09), as the comparison values.
- **Optional step 8b:** if Advanced Sharing is enabled, record whether the "Sender Audit Trail" snapshot (Q15) gives the receiving organization any verification ability that a download-link recipient lacks.
