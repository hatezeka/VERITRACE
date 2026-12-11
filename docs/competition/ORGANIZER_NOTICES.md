# Organizer notices received by the owner

The owner pasted these organizer messages into the working session on 12 December 2026, 00:13 CET. They are
summarized here, not quoted in full. The originals stay in the owner's mailbox.

| Date | From | Notice |
|---|---|---|
| 27 Nov 2026 | BlockJump Kosovo | Application for Challenge 3 · Cybersecurity received, addressed to "VERITRACE". Deadline Sunday 13 December 2026, 23:59 CET; Selection Day (online) Thursday 17 December; award ceremony Friday 18 December. Questions go to the organizers' Discord |
| 2 Dec 2026, 09:41 | Head of Operations | The Registry API update issue is fixed in `dcap-web` v0.0.8. Pull the latest image or pin v0.0.8 or later. From v0.0.9, images are multi-arch |
| 2 Dec 2026, 10:09 | Head of Operations | A private repository must be on GitHub. Add the GitHub user `oic2026-compellio` as a collaborator before the deadline. After the form is submitted, a confirmation and an email copy with an edit link follow |
| (undated, in Albanian) | Organizers | The submission form is a Google Form and needs a Google account. It takes three links: the PDF report (at most 4 pages, on the template), the code repository (public, or private on GitHub with Compellio access) and the demo video (at most 2 minutes, showing the project working). One submission per team; answers can be edited until the deadline |

## What each notice means for VERITRACE

| Notice | Status | Evidence |
|---|---|---|
| Registry image v0.0.8 or later | **Met.** The pinned image `ghcr.io/compellio/dcap-web@sha256:3784b77c…69b7` carries `org.opencontainers.image.version` `v0.0.9`, DCAP.Web `341ddd7a`, linux/amd64. Every genuine run used it | [image-record.json](../evidence/VSCODE/WP8/inputs/image-record.json), lines 67–70; [P02.00 report](../reports/P02.00_ENGINEERING_REPORT.md), line 25 |
| Private repository access | Owner action: add `oic2026-compellio` as a collaborator before 13 December, 23:59 CET, or make the repository public | Report field "Code repository" stays `[OWNER: …]` until the owner decides |
| Three links in the form | Owner action. The PDF has to be **a link** (for example a shared file anyone with the link can open), not an attachment. Open each link in a private window before submitting | — |
| Confirmation email | Owner check after submitting | — |

## Support-channel questions now answered

[SUPPORT_CHANNEL_QUESTION.md](SUPPORT_CHANNEL_QUESTION.md) asked four questions. Two are answered by the notices
above: question 2 (which GitHub account gets access: `oic2026-compellio`) and question 4 (the submission route:
the Google Form with three links). Questions 1 (local chain enough?) and 3 (tag on a named branch?) remain open.

## Found while checking: the repository's default branch

On 12 December 2026 the repository's default branch `main` points to `28968c9` ("initialize VERITRACE development
repository", 5 December). It holds no `product/` directory and its README describes the V0.0 foundation. Someone who
opens `github.com/hatezeka/VERITRACE` without following the tags sees that, not the submission. `main` is not an
ancestor of `integration/veritrace-total-remediation`, so it cannot be fast-forwarded. The owner can switch the
default branch to `integration/veritrace-total-remediation` in the repository settings (General → Default branch),
which changes no commit and can be switched back.

Checked with `git ls-remote --symref origin HEAD` and `git merge-base --is-ancestor 28968c9 <integration head>`
(exit 1).
