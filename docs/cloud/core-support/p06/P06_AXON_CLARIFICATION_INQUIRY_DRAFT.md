# Axon clarification inquiry — DRAFT, NOT SENT

CLAUDE.CORE.P06.01 · 7 December 2026 · **Draft for the developer's decision. Claude has not contacted Axon and will not submit this.**

Purpose: obtain an Axon-authored, edition-specific statement that can satisfy the AC-P06-09 closure condition (an authoritative recipient procedure, or an explicit statement of supported and excluded checks). If sent, it should go through the developer's own authorized channel. The developer decides whether to identify VERITRACE. The reply must be attributable and dated, and recording it must be permitted.

---

**Subject:** Technical question — recipient-side verification of Axon Evidence exports

Hello,

We are documenting how evidence exported from **Axon Evidence (cloud)** can be verified by a recipient outside the sending organization. Your published guides describe ZIP/ISO downloads, case-share download links with optional audit trails, the Document Checksum, and the evidence/parent checksum in the audit trail header. We could not find answers to the questions below. Please answer each one for the licence tiers concerned (Basic, Pro, Pro+) and the current release.

1. **Export signatures.** Are evidence files, the download package (ZIP/ISO), the Table of Contents, or the audit trail PDFs digitally signed or otherwise cryptographically integrity-protected when exported? If so, by what mechanism and format?
2. **Signing keys or certificates.** If signatures exist, how does a recipient obtain and validate the signing key or certificate chain independently of the package itself?
3. **Origin authentication.** Can a recipient with no Axon account confirm that a received file and audit report were issued by Axon Evidence for a specific organization? If yes, what is the documented procedure?
4. **Custody-history authentication.** Can that recipient detect modification of an exported audit trail PDF/CSV/JSON (for example, a removed or edited event) without access to Axon Evidence?
5. **Checksum details.** Which SHA variant is the Document Checksum, and is it the digest of the exact bytes delivered in a download?
6. **Verification outside Axon Evidence.** Is any verification of authenticity or custody supported only inside Axon Evidence (for example, through partner access or Advanced Sharing), and is that the intended verification path?
7. **Edition and licensing.** Do the answers differ by licence tier, region, or add-on? Is any additional licensed service required?
8. **Explicit boundary.** If recipient-side authentication of origin or custody history is not supported, may we cite a written statement from Axon to that effect?

Thank you. We will cite your answers only as you permit.

---

Handling notes (not part of the message): the message contains no credentials, tenant identifiers or customer evidence. Record the respondent's role, the reply date, the product version and any permission to cite. A reply recorded under SD-AC09-01 is a qualifying Axon-authored statement only if it is attributable and edition-specific.
