# Video kit: before and after (Cloud, 11 December 2026)

**Problem (reproduced).** The demo video (SUB-05) has to show the working PoC in at most 2:00, with a label on every
shot (VIDEO_SCRIPT recording rule 1). The only tools for the live shots were `e2e_workflow.py` and the verifier's text
output. Run against a fresh TEST DOUBLE laboratory on base `8aa70ab`:

| Output filmed as-is | Lines | Widest line | Lines over 110 columns | Scene labels on screen |
|---|---|---|---|---|
| `before/e2e_stdout.txt` (all 42 steps at once) | 45 | 413 | 7 | 0 |
| `before/verify_text.txt` (verifier, simulated-anchor) | 41 | 370 | 16 | 0 |
| `after/video_demo_stdout.txt` (presenter, scenes 1–6) | 91 | 110 | 0 | 6 |

Lines over 110 columns wrap or are cut on a 1080p screen at a readable font size. Nothing on base enforced recording
rule 3 (no genuine write while filming): `before/pytest_before.txt`, 6 of 6 new tests fail because the presenter does
not exist.

**Change.**
- `product/scripts/video_demo.py`: presenter. Six scenes against the real API and the real verifier, the scene label
  printed with each scene, values clipped to the terminal width by visible columns. It refuses a non-loopback API and
  any readiness that does not report a TEST DOUBLE Registry (exit 3, before any login or write). Scene 4 reads the
  committed genuine records and re-checks their SHA256SUMS.
- `product/tests/test_video_demo.py`: 6 tests. Genuine, mislabelled and missing Registry readiness are refused with
  only `GET /health/ready` seen by the stub; non-loopback refused; a changed recorded file is reported; clipping counts
  visible columns only.
- `docs/competition/video/cards.py` and `cards/`: title, limits and end cards and the five lower-third labels. The
  limits card names the public testnet only with `--testnet-recorded`.
- `docs/competition/video/README.md`: recording procedure.

**After.** `after/pytest_after.txt`: 6 passed. `after/video_demo_stdout.txt`: the full presenter run (colour codes
removed), exit 0, every check marked ✔: 201/PUBLISHED, 404 other tenant, 403 wrong role, 202 and VERIFIED with
`genuine_anchor=False`, 409/404/200 release, the AUTH-03 record 2/2 checksums OK, verifier exit 2, 4, 1 and 2.
`after/screen_metrics.txt` gives the table above. The output contains no token, password or host path (checked with
grep).

Not claimed: the presenter does not film anything, and the video is not recorded. That remains the owner's (D-04).
