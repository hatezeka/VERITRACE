# Remaining external evidence and final-report dependencies

Prepared 8 December 2026. Deadline: **Sunday 13 December 2026, 23:59 CET** (SUB-07). Nothing has been submitted; no customer, vendor or organizer was contacted; repository permissions were not changed.

## A. Competition rules check

The official brief (C v1.2), template (T v1.2) and guide (G v1.1) are not stored in the repository; only their SHA-256 values and the P01.00 extraction are. The official challenge web page was not reachable from this cloud session.

| Rule | Source | Public corroboration (E01-S16) | Status |
|---|---|---|---|
| Report uses the Compellio template, exported to PDF, at most four pages | T body table 1, checklist, footer (SUB-02) | Not mentioned publicly | Verified from the hash-registered extraction; **recheck against the original file (D-06)** |
| Demo video at most two minutes and shows the working PoC | C p.1 "two minutes"; T "2 minutes or shorter" (SUB-05, CF02) | Not mentioned publicly | Same as above |
| Report, repository and video all required, with real Registry integration, or no score | C p.1 (SUB-01) | — | Same |
| Scoring 70% scope and functionality / 30% plan to adoption | C p.1 (EVAL-01/02) | — | Same |
| Deadline 13 Dec 2026, 23:59 CET | C p.1 (SUB-07) | Date 13 December confirmed; time zone only in C | Confirmed (date); time from C |
| Individuals or teams (2–5 preferred); prizes EUR 1,500 / 800 / 400 | C p.1 (ELG-02/05, OFF-06) | Confirmed | Confirmed |
| Private repository: grant Compellio access before the deadline | T row 5 and checklist (SUB-04) | — | From extraction |
| Template sections: identity table; §1 scope and features; §2 market potential; §3 innovation and impact; remove instruction box and grey prompts | T §§1–3 (SUB-03, SUB-06, COM-01..04) | — | From extraction; exact prompt wording to be read in the original template |

## B. Final-report dependencies (block submission readiness)

| ID | Dependency | Owner | Blocks |
|---|---|---|---|
| D-01 | Applicant or team name, eligible category, members and roles, one contact email; eligibility questions Q01/Q09 (residency, category, solo entry) | Developer | Report identity table |
| D-02 | Choose the evaluated submission branch or tag and verify its README run instructions on a clean clone. `main` holds documentation only; the product code is on `claude/hopeful-ramanujan-wxxgeb` (MEC04.02, the genuinely exercised path) and `feature/veritrace-mec05-forensics-provenance-custody` (lab-tested extension). Recommendation: evaluate the MEC04.02 genuine path and present MEC05 as lab-tested. | Developer | Report §1 "Run it", SUB-04 |
| D-03 | Grant Compellio read access to the private repository before the deadline; identify the recipient account (Q02). Not done here: repository permissions are outside this task. | Developer | SUB-04 |
| D-04 | Record, export (≤ 2:00) and upload the video; verify playback from the shared URL | Developer | SUB-05 |
| D-05 | Commit a sanitized Codex Local record of the genuine MEC04.02 run: intent IDs, TAR ID and version, transaction hash and block, raw-route content type and byte hash, `verify-commitment` output and exit code, requalification disposition, SHA256SUMS. Until then claim VC-G06 stays BLOCKED_UNTIL_EVIDENCE and the report must use the fallback wording. | Developer (Codex Local) | Report §1, video shots 4–5 |
| D-06 | Re-verify the SHA-256 of the three official files on the workstation and confirm page limit, video limit and template prompts against the originals | Developer | Rules check |
| D-07 | Confirm the official submission channel and any form fields (Q02) | Developer | Submission |
| D-08 | Authorization for any new genuine Registry write during recording, or use the read-only/recorded path | Developer | Video |
| D-09 | Final render in the official template and page count ≤ 4. Estimate: the draft body rendered to 3 pages in a neutral 11 pt Letter layout with 2 cm margins (this session); template header, logo and filled placeholders will add length. | Developer / engineering | SUB-02 |

## C. External evidence still missing (does not block submission; must not be claimed)

| Item | Current state | Closure |
|---|---|---|
| AC-P06-09 (Axon recipient verification) | PARTIAL; CP10-F28 NOT_VERIFIED | Attributable edition-specific Axon statement (inquiry draft questions 1–4 and 8, unsent) or an authorized, independently witnessed assessment |
| Customer demand and qualification | No interviews | Consented discovery per protocol (M2) |
| Willingness to pay, pricing | Cost-anchored hypotheses only | Discovery price questions; paid-pilot outcome |
| Quantitative market size | NOT_VERIFIED | Dated, deduplicated account lists per segment; KAS does not publish size-class SBS (E01-S10) |
| MSSP population in Kosovo/region | Not found | Industry association or registry data, or discovery-built list |
| Compellio production terms (Registry hosting, fees, support) | Unknown | Written terms through an authorized channel |
| Upstream fixes for D-REG-01..05 and BCBCTI defects | Contained, not fixed | Upstream releases or approved scoped patches, re-tested |
| Redistribution licence clearance (GPL-3.0 / Apache-2.0 / Elastic / Wazuh) | Review items only | Package-by-package review |
| Legal scoping (CRA, AI Act, GDPR DPIA, Kosovo data protection) | Map only | Qualified counsel |
| Cost inputs (salaries, hosting, assurance) | Assumptions | Payroll/quotes; time tracking in the first pilot |

## D. Modules that must not be described as genuinely integrated

MEC05 (forensics, provenance, custody), F02 (AI integration), F03 (React console), F04 (security hardening), Packages A–D, BCBCTI and Asset Explorer inside the product workflow. Their status is LAB_TESTED, REFERENCE_IMPLEMENTATION or PENDING_INTEGRATION in the claims register.
