# P02–P04 closure preparation

Recommendations only. Canonical counts, ledgers, historical failures and Windows obligations are preserved exactly; the machine-readable form is [CRITERION_EVIDENCE_MAP.json](CRITERION_EVIDENCE_MAP.json). Source aliases resolve to commits in [EVIDENCE_INDEX.json](../EVIDENCE_INDEX.json): **B** baseline `28968c9`, **C01** `claude/gifted-faraday-x2pid0@567c80b` (CLAUDE.CORE.COMPELLIO.01, selected images), **L** `claude/hopeful-ramanujan-wxxgeb@b70c1af` (P04.03L, MEC04.x).

No external write was made for this package. The Codex Local genuine block-2 workflow report is **not published** in any branch (F03 records the same), so nothing below relies on it; the exact sanitized artifacts needed are listed in [EVIDENCE_REQUESTS.md](../EVIDENCE_REQUESTS.md).

## P02 — 28 PASS / 2 PARTIAL

| Criterion | Canonical basis | New evidence | Candidate | Conditions |
|---|---|---|---|---|
| AC-P02-18 BCBCTI API contracts and exact wire semantics | PARTIAL: "response errors and page boundaries pending" | C01 NEG/ENV/STATUS/PAGE/OBJ on image `8c486b99` (Production and Development); L E7 on unpatched pin; B native TAXII read contract (patched) | **PASS_CANDIDATE** | V0-02, V0-03. EXT-CTI-01..07 stay as P04/P09 blockers |
| AC-P02-23 Compose and image provenance | PARTIAL: "exact digest/architecture unresolved" | Registry `3784b77c` 65/65 files equal to `341ddd7a`, IL 306/306 (Debug build); BCBCTI 16/16 vs rc.3, 15/16 vs pin (only `appsettings.json`); SLSA unsigned; C01-PORT finding | **REMAINS PARTIAL** | V0-04, V0-07, V0-12 (no official Explorer image), V0-13 (SD-C01-03) |

## P03 — 25 PASS / 11 PARTIAL

| Criterion | Windows-specific | Canonical gap (verbatim) | Candidate | Conditions |
|---|---|---|---|---|
| AC-P03-05 Docker Engine | yes | Restore approved storage and validate the Engine execution path. | REMAINS PARTIAL | V0-11 |
| AC-P03-06 Engine-backed Compose | yes | Verify both approved Engine-backed profiles after recovery. | REMAINS PARTIAL | V0-11, V0-13 |
| AC-P03-07 WSL runtime | yes | Verify healthy backend operation after approved recovery. | REMAINS PARTIAL | V0-11 |
| AC-P03-12 Container image identities | no | Record matching identities for the BCBCTI image and genuine, security-patched Explorer container. | REMAINS PARTIAL (BCBCTI half evidenced) | V0-07, V0-12 |
| AC-P03-14 Effective port contracts | yes | Verify approved Windows-to-container host publication and exact port isolation. | REMAINS PARTIAL; C01-PORT blocking observation | V0-11, V0-13 |
| AC-P03-15 Project-specific networks | no | Verify the integrated Engine-backed network. | PASS_CANDIDATE | V0-01 |
| AC-P03-16 Dedicated persistent volumes | no | Verify persistent integrated container mounts and state. | PASS_CANDIDATE | V0-01 |
| AC-P03-23 Runtime and source API comparison | no | CTI status, pagination, limits, fault and selected-image evidence remain pending. | PASS_CANDIDATE | V0-02 (independent of V0-01) |
| AC-P03-24 Standalone-to-integrated transition | no | Complete the Engine-backed transition with approved protection and verified service bindings. | PASS_CANDIDATE | V0-01, V0-07; "approved protection" is an owner judgment |
| AC-P03-29 Effective network bindings | yes | Verify the container bind, forwarding and topology. | REMAINS PARTIAL | V0-11, V0-13 |
| AC-P03-30 Persistence and restart readiness | no | Exercise approved same-state restart and integrated recovery. | PASS_CANDIDATE | V0-01; interrupted-write recovery stays with T02 |

The 25 PASS criteria are not reassessed. AC-P03-27 is corroborated by 9/9 BCBCTI-originated bindings on the selected image.

**Windows restoration obligations preserved.** Docker maintenance stays DEFERRED and recovery BLOCKED until: an independent encrypted destination sized to the actual backups, verified application-consistent backups, successful isolated restores, approval from every affected owner, and an approved CET window (P03.05). Unrelated workloads on the shared host must stay protected. This package executed none of it.

## P04 — 16 canonical cases: 4 PASS / 10 FAIL / 1 PARTIAL / 1 UNEXECUTED

| Case | Canonical | New evidence | Disposition path |
|---|---|---|---|
| J01–J03, J05–J09, J12 | 9 FAIL | C01-J17 17/17 reproduction on the selected image; C01-JCS FAIL vs J assertions while the reference implementation passes 15/15; L E1 19/19 lexical root, JCS 2/12 | **FAIL preserved.** They measure the pinned upstream. Closure only through V0-08 (representation policy) |
| J04 | PASS | — | unchanged |
| J10, J11 | PASS (VERITRACE boundary) | The Registry itself committed J10 and J11-1 (EXT-REG-04/05) | unchanged; upstream acceptance recorded as defects |
| V01 | PASS | C01-R01 PASS on image; L E3 shows `index = version − 1` fails after a silent update failure | unchanged; REG04.1 contract needs checksum-lookup binding (V0-06 decides E3's weight) |
| T01 | FAIL (historical, Windows filename) | B fresh T01 PASS (patched, block 19); L E7 PASS 6/6 (unpatched source, Linux, artifact URL 404); C01-T01X PARTIAL on image | **FAIL preserved.** CURRENT_PASS only by V0-09 with one conforming canonical run on the runtime chosen in V0-07 |
| T02 | PARTIAL | B: versions and bindings PASS; conflicting, older and invalid objects committed. C01-CTI-VER/NEG FAIL on image (no interruption) | Interruption unexecuted: V0-10 (C02-T02I). Sequential assertions fail on every available BCBCTI runtime: V0-07 and V0-09 |
| W01 | UNEXECUTED | L E5 shows acknowledged-write loss (D-REG-03), obtained outside protocol | V0-10 (C02-W01; not W01C) |

Supporting open items: X06 independent export (no BCBCTI export; artifact URLs 404), B10/X04 gateway tenant principals, X02 second network.

## Contract ledger — 19 occurrences: 10 RESOLVED_NATIVE / 9 OPEN

| Occurrence | Canonical | C01 recommendation | P04.03L disposition | Reading for the owner |
|---|---|---|---|---|
| REG01.1 wire errors and limits | OPEN | Resolve (selected image) | RESOLVED_LOCKED_IMAGE | Both agree; candidate under V0-03. Production-mode bodies unmeasured |
| REG01.2 image provenance | OPEN | Resolve with "unsigned" residual | OPEN | **Disagreement** → V0-04 |
| REG03.1 chain failure mapping | OPEN | Open, narrowed (create during outage: 500 + orphan) | RESOLVED, held PROVISIONAL (update during outage: silent 201, E3 outside protocol) | **Disagreement** → V0-06, V0-10 |
| REG06.1 size and performance bounds | OPEN | Resolve | OPEN (no approved sizing envelope) | **Disagreement**; canonical text needs an approved envelope → V0-05 |
| CTI01.1, CTI01.2, CTI02.1, CTI03.1, CTI04.1 | OPEN | Open; evidence complete, defects | Open (characterized on unpatched source) | Depends on ledger semantics → V0-03, V0-07 |
| CTI08.1 | RESOLVED_NATIVE (patched build only) | Differs on selected image (500) | unchanged | → V0-07 |
| REG04.1 | RESOLVED_NATIVE | — | contract corrected (bind by checksum) | Keep resolved; amend contract text |
| REG07.1, REG10.1 | RESOLVED_NATIVE | — | — | MEC04.02 attributes the genuine calibration's INVALID verdict to a JSON-first `Accept` on both raw routes (quoted JSON string, not exact bytes); the genuine artifacts are unpublished (ER-01). Media-negotiation scope sharpened |
| REG01.3, REG02.1, REG03.2, REG05.1, REG08.1, REG11.1 | RESOLVED_NATIVE | reproduced on image | reproduced on image | unchanged; RFC 8785 discrepancy stays open (V0-08) |

## Preserved upstream discrepancies and limitations

- **SD-C01-01** Guide v1.1 p.1 RFC 8785 versus the lexical commitment of `TAR.cs:53-55`; the `canonicalized` routes return raw bytes. The clarification draft is unsent.
- **SD-C01-02** Native CTI results came from a 928-line local compatibility patch and do not transfer to the selected unpatched image.
- **SD-C01-03** The canonical compose publication pattern is silently not created on Engine 29.9.3.
- **Registry defects** EXT-REG-01..08 (C01) and D-REG-01..09 (P04.03L), including critical silent 201 on failed updates, index drift and acknowledged-write loss under concurrency.
- **BCBCTI defects** EXT-CTI-01..07 and D-CTI-01..04: invalid and conflicting STIX committed, object routes unimplemented, artifact URLs 404, unknown status 500, paging without `next`.
- **Explorer** No official image; native audited patched build only; CTI-specific rendering and historical display limits from P04.02.
- **Historical** T01 Windows FAIL, nine JCS failures, the block-29 native chain and every Windows evidence file are unchanged.
