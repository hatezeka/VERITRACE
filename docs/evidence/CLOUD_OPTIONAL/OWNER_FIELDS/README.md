# Report owner fields: team, member, contact (12 December 2026)

**Before** (`8aa70ab`): `content.py` had 5 `[[OWNER: …]]` placeholders; the built report shows them highlighted.

**Change.** Filled from the owner's message of 12 December 2026, 00:10 CET (sole applicant):

| Field | Value |
|---|---|
| Team or applicant | VERITRACE (applicant: Hata Zeka) |
| Members and roles | Hata Zeka (sole member) |
| Contact email | hata.zeka@umib.net |

Still open, by the owner: repository visibility and the date Compellio was given access; the demo video URL.

**After.** `grep -c "\[\[OWNER" docs/competition/report/content.py` gives 2. A preview (the `8aa70ab` docx with the
same three values substituted and the workflow figure inserted with `figure.py`, rendered by LibreOffice in Cloud)
is 3 pages and shows only the two open fields highlighted. The official template is not in Cloud, so the docx in
the repository is not rebuilt here: VS Code rebuilds it with `build.py` after merging.
