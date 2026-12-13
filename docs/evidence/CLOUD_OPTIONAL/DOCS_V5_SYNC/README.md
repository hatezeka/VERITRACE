# DOCS_V5_SYNC: reviewer-facing documents brought up to tag v5 and the video

Cloud, 13 December 2026. Documents only: no product code, no tag, no genuine write. Base: `3f80f68`
(`cloud/report-video`, on `9c2bc56`).

## Reproduction (before)

A read-only audit of a fresh clone of the default branch (`9c2bc56`) found four reviewer-facing documents behind
tag v5 and the recorded video. The originals are in `before/` (saved as `.md.txt`, so their relative links are not followed).

| Document | Before | After |
|---|---|---|
| `README.md` (GitHub landing page) | No v5, no genuine BCBCTI or Shadownet result, no video; "subject to release and submission approval"; "Run it" without the locked install step or the quickstart; development status from P04 | Tag v5 and commit; report, video, traceability and status links; table of genuine runs AUTH-02, -03, -08, -09; quickstart and the locked install; what is planned and not submitted |
| `docs/competition/TRACEABILITY.md` | Code under review up to v4; BCBCTI "TAR verification (M12) pending"; Shadownet "binding not completed"; integrated build v2; identity `[OWNER: …]`; video "OWNER records"; "Not claimed: … a testnet … anchor", which contradicts the report | v5 entry; AUTH-08 `VERIFIED` and AUTH-09 complete as the current rows, earlier runs kept; IO5 and F05-on-v5 figures; identity filled; video URL; "Not claimed" limited to production finality and mainnet |
| `docs/competition/COMPELLIO_INVITATION.md` | Code under review v4; BCBCTI "not yet verified"; Shadownet "both partial"; three `[OWNER: …]` fields | v5; AUTH-08 and AUTH-09; video URL; signature filled with the report's identity |
| `docs/competition/SUBMISSION_STATUS.md` | "One highlighted field remains: the demo video URL"; video "OWNER: record, export, upload"; "Nothing has been submitted"; "Plan to submit by midday" | Report rebuilt with the URL (`3f80f68`); video uploaded (owner-reported 1:52); submission is the owner's form step; collaborator acceptance is for the owner to confirm |

Counts (`before/` → after): `[OWNER` placeholders 4 → 0; stale "pending / not completed / not yet verified"
statements about the current runs 3 → 0 (the remaining mentions describe AUTH-06 as history); documents naming the
video URL 0 → 4. Relative Markdown links across all 255 `.md` files: 11 broken before, the same 11 after (the
official PDFs and Explorer screenshots are excluded from Git on purpose; two old `.log` files were never committed);
none added.

Every figure written comes from a recorded source: `COMPETITION_TESTNET_V5/README.md` and `RECORD.json` (TARs,
blocks 7,805,125 and 7,805,128, transaction, 3 confirmations), `BCBCTI_PRODUCT_SUBMISSION_GENUINE_V5/summary.json`
(`MANIFEST_PENDING`, manifest `COMPLETE`, binding `VERIFIED`), `VSCODE/AUTH09/README.md` (the relay held nothing),
`INTEGRATION_V5/` (IO5 figures), `CLOUD_OPTIONAL/CHECKLIST_V5` (F05 on v5) and `report/content.py` (identity).

## Clean-clone run used by the audit (`clean_clone/`)

Fresh clone from GitHub, default branch `9c2bc56` (product code = tag v5 plus the video presenter), new
`LAB_DIR`, ports checked free first, Cloud host with no other lab:

| Command | Exit | Result |
|---|---|---|
| `scripts/lab-up.sh fresh --double` | 0 | new PostgreSQL 16 cluster, migrations `CURRENT`, two tenants, keys and credentials generated locally |
| `scripts/e2e_workflow.py …` | 0 | 42 steps, 0 failures (verifier INCONCLUSIVE/2, VERIFIED_SIMULATED/4, FAILED/1 on tamper, INCONCLUSIVE/2 with no chain; tenant isolation 404; download before approval 409; self-approval refused) |
| `PYTHONPATH=src python3 -m pytest -q tests` | 0 | 744 passed (743 on v5 plus the presenter test) |
| `lab-up.sh stop`, `lab-postgres.sh stop` | 0 | ports released |

Limitation: Cloud has no package-index access, so this run used CPython 3.13 with the packages already installed,
not the hash-locked install; the locked clean install on v5 is IO5 (`INTEGRATION_V5/IO5_QUICKSTART_CLEAN_INSTALL.json`).
The frontend was not rebuilt here (no npm registry); its v5 gates are in `INTEGRATION_V5/IO5_FRONTEND/`.
Collaborator acceptance and the video could not be checked from Cloud.

Check with `sha256sum -c SHA256SUMS` from this directory.
