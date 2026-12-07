# Source register

| ID | Artifact | Version | Coverage | SHA-256 |
|---|---|---|---|---|
| C | [BlockJump Challenge 3 Cybersecurity](../official/BlockJump_Challenge_3_-_Cybersecurity_v1.2.pdf) | 1.2 | p.1 text and rendered flyer | `9335B52C7209D7357728436B74673265B14B24B72EFA46BD1EE702198D0CF9DF` |
| T | [BlockJump PoC Report Template](../official/BlockJump_PoC_Report_Template_v1.2.docx) | 1.2 | OOXML body, two tables, section prompts, checklist, header/footer, footnotes/endnotes and visual logo | `E822DE6B834626A8777CE4C2F1080BAB5431A6F5772603F1F161E90708B21B54` |
| G | [BlockJump Getting Started Guide Registry API BCBCTI](../official/BlockJump_Getting_Started_Guide_Registry_API_BCBCTI_v1.1.pdf) | 1.1 | pp.1–3 text and rendered diagrams, callouts and examples | `A19211EADC1F849BBC82EB4E8507607C6B1D1A2A0907A6C718E8E7462925F742` |
| A | P01.00 developer brief, especially §§5, 8, 9 and 15 | Master Architecture V3.0 | Internal governance authority | — |

Use C for competition rules, T for report packaging and prompts, and G for documented integration behavior. Resolve real contracts against pinned official upstream specifications and implementation in P02.00, and record live results in P03.00 and P04.00. A defines internal scope. All official hashes matched before and after analysis. Template visual review covered the embedded Compellio logo and OOXML styling and table structure. Full rendered DOCX pagination remains a submission-stage check.

## Reconciliation log

- **CF01 (open)** — C p.1 heading and Who can apply. IT companies banner versus broad eligibility list including individuals and public-sector teams. Eligibility remains applicant-specific. Ask organizer; preserve both readings.
- **CF02 (alignment recorded)** — C p.1 What you submit / T Before you submit. Flyer says two minutes; template explicitly allows two minutes or shorter. Packaging ambiguity if a shorter clip is used. Target 2:00 without exceeding published limit; confirm if needed.
- **CF03 (alignment recorded)** — C p.1 The challenge / A §§5,9. Competition makes BCBCTI optional while approved internal scope requires complete integration. Separate applicability flags. Retain internal mandatory scope and optional competition classification.
- **CF04 (alignment recorded)** — G p.2 step 2 / A §20 and P00 isolation. Guide assumes control of the standalone stack when stopping it to avoid port collisions. Shared host has protected unrelated services. Model dedicated network and port bindings; lifecycle changes limited to authorized VERITRACE services.

## P02.00 upstream evidence

The [pinned upstream register](../integrations/UPSTREAM_SOURCE_REGISTER.json) records GitHub identities, source hashes and line references. [P02.00 decisions](P02.00_ARCHITECTURAL_DECISIONS.md) record conflicts against these sources and the local guide.

P04.01 reproduced the P02 checksum conflict. Guide v1.1 p.1 specifies RFC 8785. Registry commit `341ddd7a9b171c89b0411ce63199cb0b41623379` hashes its preserved JSON root representation in `RestApi/Models/V1/TAR.cs`. Independent native verification matched that implementation for all 17 commitments and matched JCS for two. This affects CMP-05 and the evidence verifier's representation selection. Engineering retains the discrepancy for authoritative upstream reconciliation and exact-image confirmation. [Evidence](../evidence/P04.01/CHECKSUM_COMPARISON.json) · [Cryptographic specification](../integrations/CRYPTOGRAPHIC_VERIFICATION_SPECIFICATION.md)

P04.02 recorded wire differences for pinned BCBCTI commit `0670c345a2ebb01cdeb5ce041bb587f8a0d63871`. The captured OpenAPI lists 200 for the Add Objects POST and the application returns 202. The native wrapper has the source placeholder context, lower-case `stixBundle` and Base64 artifact digest. The architecture example uses `StixBundle` and a hexadecimal digest. Native manifest persistence and unknown-collection error translation also require upstream or approved deployment reconciliation before the corresponding requirements can pass. [BCBCTI API reconciliation](../integrations/BCBCTI_API_CONTRACTS.md) · [P04.02 evidence](../evidence/P04.02/RESULTS.json)

P04.03L resolved the representation side of the checksum disagreement. **Version:** Guide v1.1 p.1 against Registry `341ddd7a`, both as source and as locked image `sha256:3784b77c…69b7`. **Location:** `RestApi/Models/V1/TAR.cs:53-55`. The `canonicalized` routes in `TARController.cs:262-290` and `TARReceiptController.cs:97-110` return the uncanonicalized text. **Finding:** the commitment is SHA-256 over the lexical root element as received, 19/19 on both the source build and the locked image, with RFC 8785 matching 2/12. The J01 values are byte-identical to the Windows P04.01 commitments. **Impact:** CMP-05 and every verifier must hash the exact raw-route bytes and must not canonicalize. **Escalation:** the upstream intent (Guide vs implementation) remains a developer-owned clarification; nothing has been sent externally. [P04.03L report](../reports/P04.03L_ENGINEERING_REPORT.md)
