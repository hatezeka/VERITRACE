# Video kit: presenter run on Windows/WSL (VS Code, 11 December 2026)

This is the VS Code re-run of the video kit's own evidence
([`../../CLOUD_OPTIONAL/VIDEO_KIT/README.md`](../../CLOUD_OPTIONAL/VIDEO_KIT/README.md)), as asked in step 3 of
`VSCODE_VIDEO_KIT_ADDENDUM.md`. It ran on the v3 candidate `a186498` (`product/` `4d2a7ba`), the merge of
`cloud/video-kit` `3da9309` and `cloud/optional-completion` `a095912` into `8aa70ab`.

**Result.** The presenter exited 0 and every checked row is marked ✔ (25 ✔, 0 ✘). `lab-up.sh stop` exited 0.
Everything in the transcript is a TEST DOUBLE laboratory run, except scene 4, which reads the committed AUTH-03
record (`../../COMPETITION_GENUINE_PROFILE/`) and re-checks its `SHA256SUMS` (2/2 OK). No genuine write was made.

## Where and how it ran

The run was outside the network-isolated fixture.
- **Distribution.** It ran in the WSL distribution `VERITRACE-MEC06-TEST`. The retained `VERITRACE-LAB` was not
  started; it was `Stopped` before and after.
- **Isolation.** `tools/video_run.py` uses the same fixture guard, tmpfs and pinned wheels as the regression runs.
  It runs inside `unshare --pid --fork --mount`, **without `--net`**.
- **Network.** The run therefore shares the WSL network namespace: the record lists the links `lo` and `eth0`.
- **Fixture changes.** `tools/outbound.py` replaces the fixture script's three loopback-only assertions by exact text
  substitution. Instead it records the visible links and the listeners that were already present (`10.255.255.254:53`,
  the WSL DNS proxy), and checks that no new listener remains at cleanup.
- **Egress.** An egress sampler recorded every established TCP connection of the run's own processes: 74 samples,
  none to a non-loopback peer.

The commands are exactly the addendum's, run from `product/`:

```
scripts/lab-up.sh fresh --double
python3 scripts/video_demo.py --credentials "$LAB_DIR/credentials.json" --trust "$LAB_DIR/trust.json" --out "$LAB_DIR/video" --auto 0
scripts/lab-up.sh stop
```

**Refusal of the genuine path.** It is not reachable from this run: no genuine laboratory was started for it, as the
addendum says. It is covered by the stub tests `test_refuses_anything_but_a_test_double[registry0]`, `[registry1]`
and `[registry2]` in `product/tests/test_video_demo.py`. In each, genuine, mislabelled or missing Registry readiness
is refused with only `GET /health/ready` seen. All three pass in `IO3_BACKEND_DEFAULT` and `IO3_BACKEND_ENCRYPTED`
([`../../INTEGRATION_OPTIONAL/`](../../INTEGRATION_OPTIONAL/README.md)), with `test_refuses_non_loopback_api`.

## Compared with the Cloud run

| | Cloud (`after/video_demo_stdout.txt`) | This run |
|---|---|---|
| Base | `8aa70ab` + kit | `a186498` (kit + `a095912`) |
| Exit, rows | 0, every check ✔ | 0, 25 ✔, 0 ✘ |
| Lines, widest | 91, 110 | 93, 102. Output went to a file, not a terminal, so the presenter's fallback width applied and the two verifier commands of scene 6 wrap onto a second line. |
| Scene 4 | AUTH-03 record, 2/2 checksums | the same, 2/2 |

## Files

| File | Content |
|---|---|
| `presenter_windows.txt` | The transcript: a header (commands, environment, counts), then the presenter's stdout with colour codes removed |
| `VIDEO_PRESENTER_WINDOWS.json` | The run record. It holds the raw stdout, the readiness, product and record digests, the WSL states before and after, resources and the egress samples count |
| `tools/video_run.py`, `tools/outbound.py` | The harness (`1e60beca`, `4939b08b`). It imports the regression harness `vscode_run.py` `2f3d0df7` (`../../INTEGRATION_OPTIONAL/harness/`). |
| `SHA256SUMS` | SHA-256 of every file in this folder |
