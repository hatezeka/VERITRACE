# F03 demonstration readiness

2026-12-08 · Live console on MEC04.02 · Isolated laboratory

The demonstration shows only what the implementation supports. Every screen states where its data comes from: the **live laboratory API**, **recorded genuine evidence** (not available to F03), or the **controlled-fixture** reference console (synthetic, separate page). No transaction, receipt or verification result is fabricated.

## Flow

| # | Step | Ready | How to show it | What it must not claim |
|---|---|---|---|---|
| 1 | Authentication | **Yes** | Sign in as `custodian`; the header shows the tenant, display name and roles. Sign out; the old token is rejected (shown in the live tests). | — |
| 2 | Evidence ingestion | **Yes** | Evidence Vault → submit a file as `forensic`. Show the upload progress, the HTTP 201 receipt with the server SHA-256, then submit again to show the HTTP 200 replay. | Nothing about the file's content; it is never opened. |
| 3 | Cryptographic integrity | **Yes** | Evidence detail: raw SHA-256, canonical manifest SHA-256 (H_M), Ed25519 signature and key, chain position, Merkle root and leaf. | Signature validity and signer trust are the verifier's results, not this view's. Keys are laboratory keys (PD-04 unresolved). |
| 4 | Registry commitment | **Laboratory only** | Registry → intent detail: the attempts timeline, the per-dimension assurance and the chain bindings. | Against the TEST DOUBLE every result says **Simulated (TEST DOUBLE)**. Never present it as a genuine commitment. |
| 5 | Blockchain verification | **Laboratory only** | The same intent: chain, block, transaction, receipt, contract, genesis and confirmations, read independently by the gateway. | A genuine result appears only when the deployment declares `GENUINE_LAB`. The genuine block-2 run (Codex Local) is not published, so it cannot be shown here (BR-F03-09). |
| 6 | Independent verification | **Laboratory only** | Independent Verification: approve as `orgadmin` (a different principal), verify as `auditor`, and walk through every check. Download as `custodian`; the browser checks the SHA-256. Show the CLI reproduction command. | The in-console run is a producer-hosted diagnostic. Against the TEST DOUBLE the disposition is **Verified — simulated anchor**, with genuine anchoring **No**. |
| 6b | Original INVALID preserved | **Yes** | Registry → a requalified intent: the original INVALID observation is retained, with the requalification as a separate linked record. | Do not describe the requalification as replacing the failure. |
| 7 | Digital forensic examination | **No** | Not connected (MEC05 unpublished). If needed, the A02 reference view in the controlled-fixture console (`/fixture.html`), presented as synthetic. | Do not show fixture examinations as real. |
| 8 | Evidence provenance | **Partial** | Evidence Provenance: the integrity lineage from stored identifiers. | It is not the M10/Engine G graph. No relationship is inferred. |
| 9 | Chain of custody | **No** | The section states that no backend exists. Reference design only in the fixture console. | MEC05 custody records are unsigned and their check is INCONCLUSIVE. Attestation is blocked by PD-02. |
| 10 | Security intelligence (SOC) | **No** | Fixture console only, labelled synthetic. | Fixture events are not live attacks. |
| 11 | CTI | **No** | Fixture console only. | No STIX or BCBCTI submission occurs; none is authorized. |
| 12 | Evidence-grounded AI | **No** | Fixture console only. | No model output exists in the product. |

## Before a demo

1. `product/scripts/lab-up.sh fresh --double`, then `python3 product/scripts/e2e_workflow.py … --registry-control http://127.0.0.1:26061` to populate realistic laboratory data, including an INVALID observation with a linked requalification.
2. Build the console (`npm run build`, or the session build `node tools/session/build.mjs`) and start `npm run preview:live`, or mount it with BR-F03-02.
3. Run `npm run test:live` once. The run fails, rather than proceeding, if the backend declares a genuine upstream.
4. Screenshots of every step above, taken against the laboratory, are in `evidence/screenshots/`.

## Genuine external writes

None were made or requested. Both genuine TAR allowances are consumed. In the console, the "Request Registry commitment" action asks for confirmation and states that, against a genuine laboratory, it would create a genuine TAR and transaction requiring separate authorization. Do not use it against the genuine laboratory during a demonstration.
