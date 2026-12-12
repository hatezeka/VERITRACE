# Demo video script, at most 2:00 (SUB-05)

**Status: script only. The owner records, exports and uploads the video (D-04); nothing has been recorded.** The
script updates the [storyboard](../commercialization/DEMO_STORYBOARD.md) for VERITRACE
(github.com/hatezeka/VERITRACE), tag `veritrace-challenge3-submission-v5`. It uses four recorded genuine runs: the
AUTH-02 run of 10 December 2026 on the first tag (`c4bc920`), the AUTH-03 TAR Profile run of 11 December 2026 on
v2, and on v5 the AUTH-08 BCBCTI submission and the AUTH-09 public Shadownet run of 12 December 2026. It targets
1:58. The narration is about 210 words, roughly 1:37 at 130 words per minute, which leaves room for pauses.

## What can be shown, and how it is labelled

| Material | Source | Lower-third label |
|---|---|---|
| Genuine product run: TAR, block, transaction, verifier VERIFIED | [COMPETITION_GENUINE](../evidence/COMPETITION_GENUINE/README.md), its [run context](../evidence/COMPETITION_GENUINE/run-context/README.md), and the verifier report in [WP8_GENUINE_RUN.json](../evidence/VSCODE/WP8/WP8_GENUINE_RUN.json) (`results.competitionLog`) | `RECORDED EVIDENCE · 10 DEC 2026 · GENUINE COMPELLIO REGISTRY · LOCAL LAB CHAIN` |
| Genuine TAR Profile run (v2): profile TAR, manifest TAR whose `@context` is the profile, verifier VERIFIED | [COMPETITION_GENUINE_PROFILE](../evidence/COMPETITION_GENUINE_PROFILE/README.md) and its [run context](../evidence/COMPETITION_GENUINE_PROFILE/run-context/README.md) | `RECORDED EVIDENCE · 11 DEC 2026 · GENUINE COMPELLIO REGISTRY · LOCAL LAB CHAIN` |
| Genuine runs on v5: BCBCTI submission bound to Registry and chain (VERIFIED); profile and manifest TAR on Shadownet, verifier VERIFIED | [BCBCTI_PRODUCT_SUBMISSION_GENUINE_V5](../evidence/BCBCTI_PRODUCT_SUBMISSION_GENUINE_V5/) and [COMPETITION_TESTNET_V5](../evidence/COMPETITION_TESTNET_V5/) | `RECORDED EVIDENCE · 12 DEC 2026 · GENUINE BCBCTI · LOCAL LAB CHAIN` and `RECORDED EVIDENCE · 12 DEC 2026 · GENUINE COMPELLIO REGISTRY · ETHERLINK SHADOWNET (PUBLIC TESTNET)` |
| Live product shots: intake, approval, verifier outcomes | The laboratory on the tag with the bundled TEST DOUBLE ([REVIEWERS.md](../../REVIEWERS.md), section 1) | `LABORATORY · TEST DOUBLE` |

The disposable genuine laboratories no longer exist; they ran on tmpfs and were stopped after each run. AUTH-02,
AUTH-03, AUTH-08 and AUTH-09 each allowed one genuine run, all used, and none covers a new write for filming. Genuine material is therefore shown only as recorded
evidence, and a live shot is never labelled genuine. A fresh genuine recording would need a new authorization from
the owner.

## Shot list

| Time | Shot | On screen | Narration | Label | Claims |
|---|---|---|---|---|---|
| 0:00–0:10 | 1. Problem | Title card. Diagram: producer → evidence package → recipient | "When a security team hands incident evidence to another organisation, the recipient has to trust the sender's export. VERITRACE lets the recipient check it independently." | none | none |
| 0:10–0:25 | 2. Intake and seal | Product console or terminal: a synthetic file is submitted; the record shows SHA-256, tenant and the sealed (PUBLISHED) state | "An analyst ingests evidence as exact bytes. It is hashed, signed and sealed per tenant, behind database row-level security and encryption at rest." | `LABORATORY · TEST DOUBLE` | VC-L01 |
| 0:25–0:37 | 3. Package and approval | Package prepared; download refused before approval (409); the requester cannot approve; a second administrator approves | "A second person must approve the release package. Self-approval is refused and audited." | `LABORATORY · TEST DOUBLE` | VC-L01 |
| 0:37–1:02 | 4. Registry commitment | `docs/evidence/COMPETITION_GENUINE/README.md`: TAR ID, version 1, block 1, transaction, receipt SUCCESS, verifier VERIFIED. Then `sha256sum -c SHA256SUMS` → OK. Then the run-context rows for the Registry image digest and the chain | "On our submission build, the product registered a commitment as a TAR through the genuine Compellio Registry, running from the pinned image on a local chain. It read the record back as exact bytes and bound it to the chain transaction. A 201 response alone is never accepted as proof." | `RECORDED EVIDENCE · 10 DEC 2026 · GENUINE COMPELLIO REGISTRY · LOCAL LAB CHAIN` | VC-G06, D-05 |
| 1:02–1:12 | 4b. Public testnet and BCBCTI | `python3 scripts/video_demo.py --scene 4 --records COMPETITION_TESTNET_V5 BCBCTI_PRODUCT_SUBMISSION_GENUINE_V5`: the Shadownet profile and manifest TARs with blocks 7,805,125 and 7,805,128 and verifier VERIFIED; then the BCBCTI row "manifest TAR binding VERIFIED" and "Registry / chain MATCH / BOUND" | "On version five, the same commitment ran on the public Shadownet testnet, and a shared indicator was verified against the Registry and the chain." | Each record under its own label from the material table (`RECORDED EVIDENCE · 12 DEC 2026 · …`) | AUTH-08, AUTH-09 |
| 1:12–1:28 | 5. Independent verification | (a) The recorded verifier report from the genuine run: `disposition: VERIFIED`, `exit_code: 0`, `genuine_anchoring: true`. (b) Live: `veritrace_verify` on a TEST DOUBLE package in a separate terminal → `VERIFIED_SIMULATED`, exit 4 | "The recipient runs our standalone verifier. It re-reads the Registry and the chain itself, and for the genuine run it returned VERIFIED. Against our test double it says VERIFIED_SIMULATED, never VERIFIED." | (a) `RECORDED EVIDENCE · 10 DEC 2026`; (b) `LABORATORY · TEST DOUBLE` | VC-L03, VC-G06 |
| 1:28–1:43 | 6. Tamper and honesty | Live: one changed byte → `FAILED`, exit 1. Chain unreachable → `INCONCLUSIVE`, exit 2 | "Change one byte and verification fails. If the chain cannot be reached, it says inconclusive instead of guessing." | `LABORATORY · TEST DOUBLE` | VC-L03 |
| 1:43–1:53 | 7. Limits and next steps | Card: "Laboratory build · local chain and public testnet only, no mainnet · laboratory keys · custody records unsigned · BCBCTI submission on the pinned BCBCTI image". Next: managed keys, BCBCTI and Explorer in the daily workflow, an MSSP pilot | "This is a laboratory build: a local chain and a public testnet, laboratory keys and unsigned custody records. Next come managed keys and an MSSP pilot." | `LABORATORY` | VC-P02, VC-P03 |
| 1:53–1:58 | 8. End card | VERITRACE (github.com/hatezeka/VERITRACE), tag `veritrace-challenge3-submission-v5`, `[OWNER: contact]` | none | none | none |

## Preparing the live shots

All live shots come from one laboratory on the v5 tag, following [REVIEWERS.md](../../REVIEWERS.md) section 1.

```bash
cd product
export LAB_DIR="$(mktemp -d)"
scripts/lab-up.sh fresh --double
python3 scripts/e2e_workflow.py --credentials "$LAB_DIR/credentials.json" --trust "$LAB_DIR/trust.json" \
  --out "$LAB_DIR/e2e" --registry-control http://127.0.0.1:26061
```

- **Verifier outputs.** The `$LAB_DIR/e2e` directory then holds the package and the verifier outputs for shots
  5(b) and 6: `verify_original.json`, `verify_tampered_evidence.json` and `verify_rpc_unavailable.json`. Rerun
  `veritrace_verify` on camera rather than only showing the files.
- **Console shots.** The product console is in `product/frontend`; see its README for running it against the
  laboratory.
- **Afterwards:** `scripts/lab-up.sh stop`, then `scripts/lab-postgres.sh stop` (the first leaves PostgreSQL running).

## Recording rules

1. Each label above stays on screen for the whole shot. Do not show TEST DOUBLE output under a genuine label.
2. Use synthetic data only. Keep credentials, tokens, keys, `.env` contents, `credentials.json` and host paths off
   screen, and crop terminals to the command and its result.
3. Do not run `--registry-control`, fault injection or the UI walkthrough against any genuine service. Make no
   genuine write.
4. Narration must match the report (EVAL-01). Every claim above is in
   [VERIFIED_CLAIMS_REGISTER.json](../commercialization/VERIFIED_CLAIMS_REGISTER.json) or the genuine record, and is
   traced in [TRACEABILITY.md](TRACEABILITY.md).
5. Measure the length after export; it must be at most 2:00. Test playback from the shared URL before submitting
   (D-04).
