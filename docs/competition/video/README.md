# Demo video kit (SUB-05)

What to film is in [VIDEO_SCRIPT.md](../VIDEO_SCRIPT.md). This folder makes filming it a matter of pressing Enter:

| File | What it is |
|---|---|
| [`product/scripts/video_demo.py`](../../../product/scripts/video_demo.py) | Presenter. Runs the live shots one scene at a time against the running laboratory, with the scene label printed on screen |
| [`cards.py`](cards.py) and [`cards/`](cards/) | Title card (shot 1), limits card (shot 7), end card (shot 8) and transparent lower-third labels, 1920×1080 PNG |

## Scenes the presenter shows

| Scene | Script shot | Label on screen | What runs |
|---|---|---|---|
| 1 | 2. Intake and seal | `LABORATORY · TEST DOUBLE` | Real API: synthetic evidence submitted, SHA-256, PUBLISHED, audit chain, other tenant 404, wrong role 403 |
| 2 | 4 (live part) | `LABORATORY · TEST DOUBLE` | Real API: commitment through the gateway, TAR, block, transaction, receipt, 8 assurance dimensions, `genuine_anchor=False` |
| 3 | 3. Package and approval | `LABORATORY · TEST DOUBLE` | Real API: 409 before approval, self-approval refused, second administrator approves |
| 4 | 4, 4b. Registry commitment and TAR Profile | `RECORDED EVIDENCE · <date> · <record label>`, `· PARTIAL` when the run was partial | Reads every committed genuine run, oldest first: `COMPETITION_GENUINE` (AUTH-02), `COMPETITION_GENUINE_PROFILE` (AUTH-03), the public testnet run (`COMPETITION_TESTNET_V5`, else `_V4`, else `COMPETITION_TESTNET`) and the BCBCTI submission (`…_V5`, else `…_V4`, else the AUTH-05 one); a BCBCTI binding VERIFIED by the Registry-and-chain check (v5) is shown with its Registry / chain outcome. It understands the three record formats (`RECORD.json`, `summary.json`, `run-context/RUN_CONTEXT.json`) and re-checks every `SHA256SUMS`. `--records NAME …` limits it to some |
| 5 | 5. Independent verification | `LABORATORY · TEST DOUBLE` | Real standalone verifier: default profile INCONCLUSIVE (exit 2), simulated-anchor VERIFIED_SIMULATED (exit 4) |
| 6 | 6. Tamper and honesty | `LABORATORY · TEST DOUBLE` | Real verifier: one changed byte FAILED (exit 1), unreachable chain INCONCLUSIVE (exit 2) |

The presenter refuses to start unless the API is on loopback and readiness reports a TEST DOUBLE Registry
(`REFUSED_GENUINE_REGISTRY`, exit 3), so filming can never make a genuine write. It prints no token, password or host
path, and clips lines to the terminal width (at most 110 columns).

## Recording, step by step

1. **Laboratory, outside the network-isolated fixture.** The browser and screen recorder need to reach it, and the
   TEST DOUBLE laboratory needs no network:

   ```bash
   cd product
   export LAB_DIR="$(mktemp -d)"
   scripts/lab-up.sh fresh --double
   ```

2. **Rehearse once** without recording: `python3 scripts/video_demo.py --credentials "$LAB_DIR/credentials.json"
   --trust "$LAB_DIR/trust.json" --out "$LAB_DIR/video"`. Each Enter advances one step.
3. **Terminal:** full screen, font size about 20, width about 110 columns, a dark theme. Crop nothing else in.
4. **Record** the screen (Windows: Win+Alt+R in Xbox Game Bar, or OBS Studio). Run the presenter again and press
   Enter at the pace of the narration. `--scene N` shows only scene N (it runs the earlier scenes silently first), so
   a scene can be re-taken on its own.
5. **Edit** (Windows: Clipchamp). Order: `01_title.png` (10 s), scenes 1, 3, 2 and 4, then 5 and 6, then
   `07_limits.png` and `08_end.png`. Lay the matching `label_*.png` over each live or recorded scene for its whole
   length: `label_laboratory_test_double.png` on scenes 1–3, 5 and 6; the recorded label on scene 4.
6. **Export** 1080p MP4, check the length is at most 2:00, upload (YouTube *Unlisted* or a link anyone can open),
   open the link in a private window to test it, and put it in the report's "Demo video" field.
7. `scripts/lab-up.sh stop`.

The committed cards are for tag v5 with both runs recorded (AUTH-08, AUTH-09). To regenerate them:

```bash
python3 docs/competition/video/cards.py --out docs/competition/video/cards --contact hata.zeka@umib.net \
  --tag veritrace-challenge3-submission-v5 --testnet-recorded --bcbcti-recorded
```

Evidence for this kit: [docs/evidence/CLOUD_OPTIONAL/VIDEO_KIT](../../evidence/CLOUD_OPTIONAL/VIDEO_KIT/README.md).
