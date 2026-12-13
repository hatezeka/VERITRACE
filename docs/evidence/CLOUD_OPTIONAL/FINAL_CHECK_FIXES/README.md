# FINAL_CHECK_FIXES: documentation fixes from the final read-only check of 13 December 2026

Source: the VS Code final read-only check (`FINDINGS.md`, verdict NOT FULLY VERIFIED only because its section 2 was
blocked by held lab ports; 0 P0, 0 P1, 3 P2, 7 P3). Cloud re-checked each finding below on `5ec45a2` before changing
anything. Documents and report properties only: no product code, no evidence record, no tag.

| Finding | Reproduced on 5ec45a2 | Fix |
|---|---|---|
| F-01 (P2) `REVIEWERS.md` inside tag v5 names v4 | yes (tag copy, lines 7 and 45) | Default-branch `REVIEWERS.md` now says to use this copy and to check out v5. The tag is not moved. |
| F-03 (P2) `intent.disposition.genuine: false` in the genuine records | yes: `false` in COMPETITION_GENUINE, _PROFILE and TESTNET_V5, with `genuine_anchor` and `genuine_label_supported` `true`; `gateway.py` `intent_detail` sets it to `latest_requalification == "REQUALIFIED_BOUND"` | Explained in `README.md` and `TRACEABILITY.md`. The records themselves are unchanged. |
| F-04 (P3) "Private repository" and open owner to-dos in `SUBMISSION_STATUS.md` | yes | Public since 13 December; PDF shared and form submitted (owner); video checked. |
| F-05 (P3) "Later commits add documents and evidence only" | yes: `video_demo.py`, its test and one `.gitignore` line also changed after the tag | Wording now names the demo-video presenter and states that `product/src` is unchanged. |
| F-06 (P3) report properties: title "PoC report template - …", author "Compellio" | yes (`before/report_pdfinfo.txt`) | `build.py` step 5c sets title "VERITRACE - PoC report (BlockJump Challenge 3)" and author Hata Zeka. `word/document.xml` is byte-identical to the submitted build and the PDF page text is identical; 4 pages (`after/`). |
| F-09 (P3) video length "owner-reported 1:52" | yes: YouTube reports 113 s | Now "113 s (1:53) on YouTube". |

Not changed: F-02 (external ESLint configuration; the report makes no lint claim), F-07 (three MEC04 manifests are
checked from the repository root; changing a manifest would change recorded evidence), F-08 (two old test logs not
in Git), F-10 (unsigned tag; the tag must not move).

`before/` holds the five documents as they were and the report's PDF properties; `after/` holds the counts of the
stale phrases (all 0), the new PDF properties and the page text. Section 2 of the final check (clean-clone quickstart)
is covered by IO5 (`INTEGRATION_V5/IO5_QUICKSTART_CLEAN_INSTALL.json`) and by Cloud's clean-clone run of 13 December
(`CLOUD_OPTIONAL/DOCS_V5_SYNC/clean_clone/`: fresh lab, 42/0, 744 passed).
