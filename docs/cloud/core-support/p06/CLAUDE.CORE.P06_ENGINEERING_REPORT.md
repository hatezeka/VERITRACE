# CLAUDE.CORE.P06 engineering report

Independent competitor evidence qualification for AC-P06-09 · 6 December 2026 · Master Architecture V3.0 · **support record, non-canonical**

**Result: PARTIAL_REMAINS.** The canonical AC-P06-09 condition was traced and the competitor properties were separated. No new primary source could be qualified, because egress to Axon and every other candidate host was refused in this cloud session. P06 stays 31 PASS / 1 PARTIAL, NOT_PASSED. Codex retains acceptance authority.

| Field | Value |
|---|---|
| P06_SUPPORT_STATUS | COMPLETE_FOR_AVAILABLE_ACCESS. Evidence qualification yielded no new qualified source |
| ACTIVE_BRANCH | `claude/gifted-faraday-x2pid0` (session-assigned; `research/veritrace-p06-closure` not created) |
| BASELINE_COMMIT | `28968c9e35f5a7b7231825e94e3bf8bea0950558` (= HEAD = `main` = `feature/veritrace-v0-foundation` on origin) |
| AC_P06_09_RECOMMENDED_STATUS | PARTIAL_REMAINS |
| P06_RECOMMENDED_ACCEPTANCE_COUNTS | 31 PASS / 1 PARTIAL / 0 FAIL / 0 BLOCKED |

## Scope and method

1. Read AGENTS.md, the P06.00/P06.01 reports, the P06.01 reconciliation, the P07.00 exception, the competitor, source and feature-evidence registers, the matrix rows CP08/CP10, strategic comparison evidence, the forensics analysis, the P39 roadmap entry, the blocked-stories record `AC_P06_09`, PROGRESS and BLOCKERS.
2. Extracted the criterion and the operative closure condition, and logged two disagreements (SD-AC09-01/02).
3. Separated 13 technical properties (brief §7) and mapped canonical sources MS10/50/51/68/69 and MS52/53 to them.
4. Attempted primary-source research on official Axon help, legal and release-note pages, an Axon white paper on its CDN, release-note PDFs, a UK G-Cloud listing and a public-records audit log. All direct access failed (proxy 403 / DNS ENOTFOUND). Not bypassed.
5. Used web search for discovery only. Fourteen leads were recorded as NOT_QUALIFIED.
6. Prepared the PASS routes and a witnessed assessment protocol.

## Findings

- **Competitor:** Axon Evidence (CP10, DIRECT_COMPETITOR), cloud DEMS edition. License tier per-feature availability unverified. Comparator: Autopsy 4.19.1 (CP08).
- **Export capability:** VERIFIED_CAPABILITY (documentary, MS51). ZIP/ISO bulk download with optional audit trails and inventory. A case-share download link is indicated by L02 but not qualified.
- **Origin authentication:** NOT_VERIFIED. No qualified source documents a signature, a trust anchor or a recipient procedure. Signing is NOT_DOCUMENTED, which is not absence.
- **Chain-of-custody authentication:** NOT_VERIFIED. The custody *record* and its PDF export are VERIFIED_CAPABILITY, and the audit header shows evidence and parent checksums (MS68). Authentication of the exported history is not documented.
- **Independent recipient verification:** NOT_VERIFIED. A recipient can compare file bytes with a digest printed in the same package. That tests package internal consistency, not issuer or custody authenticity. Digest viewing in the platform is permission-scoped (MS69).
- **Unsupported claims (rejected):** "Axon exports are unsigned"; "recipients cannot verify Axon exports"; "VERITRACE is superior or equivalent in portable verification"; transferring Evidence Local, Axon Justice or Axon Records behaviour to the cloud product; treating marketing fingerprints (MS10, L13) or a court-suitability statement (L06) as authentication.

## Validation

Canonical SHA-256 values were recorded before writing and re-checked after writing. All matched, and `git status` shows only the new `docs/cloud/` directory. The P06.00 report hash equals the value recorded in P06.01 (`5d1ce7de…ba38f`).

| File | SHA-256 (unchanged) |
|---|---|
| reports/P06.00_ENGINEERING_REPORT.md | `5d1ce7dec46e23ab15f4f53e882413c6f5459167e0f5be53bce49141500ba38f` |
| reports/P06.01_ENGINEERING_REPORT.md | `c78ed37caa0087909d99be551ed1c939994d99c736434d1c16cf5698253b9b65` |
| governance/P06.01_MARKET_EVIDENCE_RECONCILIATION.md | `b57c62b6a6db6babd2e17c3f2fa8a123117a9515755c5195598801fc098d76e4` |
| governance/P07.00_DEPENDENCY_EXCEPTION.md | `bd8af891ce63a3d40801b3b5a829b2987ff5159f6324c9e7c284e6cac982e08d` |
| market/MARKET_SOURCE_REGISTER.json | `7716e16e042b2c9e4a177d7479bdd168a55494070093c466f1eb781bad7ba1b8` |
| market/FEATURE_EVIDENCE_REGISTER.json | `0f7415a0a60abc7e2ffeb79b14374d84b8fdf43767554a374980d4447f76eed0` |
| market/COMPETITOR_FEATURE_MATRIX.csv | `6fa142bf0ec196b539017f8ca03da6259f2444de05e6f7d9d4aeebb12330489e` |
| market/COMPETITOR_REGISTER.json | `bb44f076b0f18a05f038cb0b736dd8568116d552c219f195baf4db52e3683ff5` |
| market/STRATEGIC_COMPARISON_EVIDENCE.md | `3ac38777732068152a390a46b00633d4d03c4d291bf7e144bee897a4a2a7524f` |
| progress/PROGRESS.md | `4934909af05ac6ff61d04cd89695d1cb870179768df1285d63b1c4863450f857` |
| progress/BLOCKERS.md | `49bd23e30357caed04437e740064dfa372c7bf8c676b77b650e393519e6d0981` |
| product/BLOCKED_STORIES_REGISTER.json | `787a435a590c8724d99ff85a375a9eb14a3cc0ab5b07377a356df23adfdf91d7` |

The evidence register JSON parses, and its mandatory-property summary was recomputed from the property list: 10 mandatory, of which 2 are VERIFIED_CAPABILITY, 3 PARTIALLY_SUPPORTED, 2 NOT_DOCUMENTED, 3 NOT_VERIFIED and 0 contradicted.

## Remaining blockers

1. Network: this environment's egress policy denies `www.axon.com`, `axon.cdn.prismic.io`, `cdn.mediavalet.com`, `ohioattorneygeneral.gov` and `www.applytosupply.digitalmarketplace.service.gov.uk`.
2. No qualified edition-specific recipient procedure or publisher boundary.
3. Witnessed route prerequisites WA-P1 to WA-P7 are unmet (lawful tenant access, test evidence, independent witness, contractual clearance).
4. SD-AC09-01/02 need a Codex decision.
5. All existing P02/P03/P04, Docker, Registry and 19-gap blockers carry forward unchanged.

## Deliverables

[Evidence register](P06_AC09_EVIDENCE_REGISTER.json) · [Source register](P06_AC09_SOURCE_REGISTER.md) · [Acceptance reassessment](P06_AC09_ACCEPTANCE_REASSESSMENT.md) · [Witnessed assessment protocol](P06_INDEPENDENT_WITNESSED_ASSESSMENT_PROTOCOL.md) · [Codex handoff](P06_CODEX_HANDOFF.md)

---

## CLAUDE.CORE.P06.01 follow-up — 7 December 2026 (appended; the report above is the unchanged historical record)

| Field | Value |
|---|---|
| PRIMARY_SOURCE_ACCESS_STATUS | `www.axon.com` allowlisted through the approval-gated environment edit (developer-authorized, single host). 18/18 pages returned HTTP 200 and were inspected. |
| NEW_QUALIFIED_EVIDENCE | 18 inspected sources (Q01–Q18), 15 with material content. None establishes recipient authentication of origin or custody, and none explicitly excludes it. |
| AC_P06_09_RECOMMENDATION | PARTIAL_REMAINS |
| Changed property status | PROP-13 (tier applicability): NOT_VERIFIED → PARTIALLY_SUPPORTED (Q16). All other mandatory statuses are unchanged and now rest on current pages. |
| New file | P06_AXON_CLARIFICATION_INQUIRY_DRAFT.md (draft only) |

Method: `curl` through the environment proxy, then stdlib HTML-to-text conversion in the session scratchpad. Raw pages are not committed. Each page's HTML SHA-256 is recorded in the publication record. Excerpts are quoted in short passages only. Searches covered signature, certificate, verification, integrity, tamper, checksum, hash and SHA terms. "Certificate" hits were classified as human attestation forms (Q14), and "digital signatures" hits as signatures by form respondents (Q11). Neither was treated as export signing.
