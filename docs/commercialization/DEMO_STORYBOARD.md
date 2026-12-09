# Demonstration storyboard and script — 2:00 maximum

**Status: SCRIPT ONLY. Nothing recorded or uploaded.** Target 1:50 so the clip stays under the published limit (brief: two minutes; template: "2 minutes or shorter" — CF02). Narration budget ≈ 240 words at about 130 words per minute.

## Recording rules

1. **Genuine shots are recorded live** from the developer's genuine laboratory (pinned Registry, local Anvil chain 31337) with the MEC04.02 product candidate and `VERITRACE_BATCH_ANCHORING=false`, as in the Codex Local handoff. Do not reuse TEST DOUBLE output in a shot labelled genuine.
2. **Every screen carries a lower-third label**: `GENUINE COMPELLIO REGISTRY · LOCAL LAB CHAIN` or `LABORATORY · TEST DOUBLE` or `RECORDED EVIDENCE · <date>`.
3. **Synthetic data only.** No credentials, keys, tokens, `.env` contents or private paths on screen; crop terminals accordingly.
4. **No new genuine writes beyond the developer-authorized demonstration.** The MEC05 handoff says no further genuine writes are authorized; recording a fresh genuine TAR needs the developer's explicit authorization. If not authorized, use screen recordings of the already-completed genuine MEC04.02 run plus read-only verification (`verify-commitment` and raw-route GETs), labelled `RECORDED EVIDENCE`.
5. Do not run `--registry-control`, `recovery_demo.py` or the UI walkthrough against the genuine laboratory (MEC05 handoff §3).
6. Each shot's claim must exist in [VERIFIED_CLAIMS_REGISTER.json](VERIFIED_CLAIMS_REGISTER.json).

## Shot list

| Time | Shot | On screen | Narration (draft) | Claims | Label |
|---|---|---|---|---|---|
| 0:00–0:12 | 1. Problem | Title card; simple diagram: producer → package → recipient | "When a security team hands incident evidence to another organization, the recipient usually has to trust the sender's export. VERITRACE lets the recipient check it independently." | — | — |
| 0:12–0:30 | 2. Intake and seal | Product console: upload a synthetic evidence file; evidence detail shows SHA-256, size, tenant, sealed state | "An analyst ingests evidence as exact bytes. It is sealed and stored per tenant behind database row-level security." | VC-L01 | GENUINE lab session if recorded in the genuine run; otherwise `LABORATORY` |
| 0:30–0:42 | 3. Package and approval | Package created by custodian; approval by a second user; self-approval refused | "A second person must approve the package. Self-approval is refused and audited." | VC-L01 | same as shot 2 |
| 0:42–1:05 | 4. Registry commitment | Intent view: TAR ID, version, transaction hash, block; raw-route read shown as `text/plain`, exact bytes | "VERITRACE registers a minimal commitment as a TAR through the Compellio Registry API, then binds it to the chain transaction and event — it does not accept a 201 response as proof." | VC-G06, VC-G05 | `GENUINE COMPELLIO REGISTRY · LOCAL LAB CHAIN` — **only after D-05** |
| 1:05–1:25 | 5. Independent verification | Separate terminal, separate user: `veritrace_verify verify-commitment` → VERIFIED, exit 0 | "The recipient runs our standalone verifier. It re-reads the Registry and the chain itself and trusts nothing from our server." | VC-L03, VC-G06 | `GENUINE…` if run against genuine; else omit |
| 1:25–1:40 | 6. Tamper and honesty | Change one byte → FAILED; disconnect input → INCONCLUSIVE; test-double package → VERIFIED_SIMULATED, never VERIFIED | "Change one byte and verification fails. If something can't be checked, it says inconclusive — and simulated anchoring is never reported as verified." | VC-L03 | `LABORATORY` for the simulated case |
| 1:40–1:50 | 7. Custody and limits | Custody timeline with UNSIGNED label; end card listing next steps | "Custody and provenance are recorded with independent approval; signing comes next. Next: integrate, sign, and pilot with an MSSP." | VC-L04, VC-P03 | `LABORATORY` |
| 1:50–1:55 | 8. End card | Repository URL, contact | — | — | — |

## Optional replacement for shot 4–5 if D-05 stays open

Use `RECORDED EVIDENCE · 3 Dec 2026` frames from P04.01/P04.02.01: genuine Registry TAR creation (201), independent RPC receipt check and the genuine Asset Explorer showing versions 1–3 (VC-G01, VC-G02). Narration must then say: "In our laboratory runs against the genuine Compellio Registry…" and must not say the product workflow was shown live.

## Pre-recording checklist

- [ ] D-05 closed (or the optional replacement is used and the report §1 wording adjusted).
- [ ] Recording authorization for any new genuine write obtained from the developer, or read-only path chosen.
- [ ] Synthetic fixtures prepared; screen cropped; secrets scan of the recording frames.
- [ ] Total length measured ≤ 2:00 after export; playback tested from the shared URL (D-04).
- [ ] Narration words match the final report (EVAL-01: report must match the demo).
