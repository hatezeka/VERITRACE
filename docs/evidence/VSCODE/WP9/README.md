# WP9: Submission materials (documents only)

**Base:** `integration/veritrace-total-remediation` at `848832a`, after WP8. The materials refer to the tag
`veritrace-challenge3-submission` (commit `c4bc920`, product tree `0fab8fa`). WP9 changes no product file and adds
no migration.

## Materials

| Material | File | State |
|---|---|---|
| Report text | [content.py](../../../competition/report/content.py) | Updated. The genuine-run bullet comes from the record. Integrated-build figures: 681/681 with encryption off and on, 42/42 end-to-end. F05 run E: 1,457 cases, 1,442 pass. Repository: tag and branch. Next steps no longer list the genuine run. The owner-only fields are `[[OWNER: …]]` placeholders |
| Report document | [VERITRACE_PoC_Report.docx](../../../competition/report/VERITRACE_PoC_Report.docx) | Rebuilt with `build.py` from the official template (digest checked by `build.py`), with `F05_CASES=1,457` and `F05_PASS=1,442`. Five fields remain highlighted for the owner |
| Report PDF, at most 4 pages | none | **Not produced here; the owner exports it.** This host has no LibreOffice, Word or pandoc, and neither has the fixture distro. On 10 December the owner chose to export the PDF from Word or Google Docs after filling the OWNER fields, rather than have a renderer installed. If the export runs over 4 pages, `content.py` is trimmed and the docx rebuilt. See the page estimate below |
| Traceability | [TRACEABILITY.md](../../../competition/TRACEABILITY.md) | Each report statement mapped to its evidence path, claim ID and requirement IDs |
| Video script | [VIDEO_SCRIPT.md](../../../competition/VIDEO_SCRIPT.md) | 8 shots, 1:50 target, 184 narration words (about 85 s at 130 wpm). Genuine material is shown only as recorded evidence of 10 December; live shots are labelled TEST DOUBLE |
| Support-channel question | [SUPPORT_CHANNEL_QUESTION.md](../../../competition/SUPPORT_CHANNEL_QUESTION.md) | Draft covering Q11 (local chain enough?) and Q02 (access recipient, code reference, channel); Q01/Q09 optional |
| Compellio access note | [COMPELLIO_INVITATION.md](../../../competition/COMPELLIO_INVITATION.md) | Draft for the GitHub invitation or an email |
| Status | [SUBMISSION_STATUS.md](../../../competition/SUBMISSION_STATUS.md) | Deliverables table and D-05 updated; earlier history kept |

## Before and after

| Item | Before (`848832a`) | After |
|---|---|---|
| `content.py` sha256 | `1cf945d8…51eb` | `1ed6b408…1d9d` |
| `VERITRACE_PoC_Report.docx` sha256 | `6df0f188…89c3` | `9fed7919…e122` (the zip carries build-time timestamps, so it is not byte-reproducible) |
| Document text, from `word/document.xml` | 1,162 words, 7,945 characters, 48 paragraphs | 1,234 words, 8,544 characters, 48 paragraphs |
| Highlighted placeholders | 5 (old wording) | 5, all `[OWNER: …]` |

`build.py` reported the unfilled placeholders as exactly the five owner fields:
- team or applicant;
- members and roles;
- contact address;
- repository visibility and Compellio access date;
- video URL.

**Page estimate (unverified).** The previous build rendered to 3 pages in the official template (see the status
document). This build has 72 more words (about 7%) and the same paragraph count, so 4 pages or fewer is likely.
It is not verified until the document is rendered. The owner's final export, after the fields are filled,
settles it.

## Suites

No product file changed. The backend, F04, end-to-end, reference and frontend results for the tagged product tree
are those in [WP7](../WP7/README.md): backend 681/681 in both vault profiles.

## Owner-only actions (prepared, not performed)

- Eligibility.
- Contacting the organisers.
- Granting Compellio repository access.
- The repository default-branch setting.
- Recording the video.
- Final report approval and the PDF export.
- The submission.

Nothing has been sent, granted, recorded or submitted.
