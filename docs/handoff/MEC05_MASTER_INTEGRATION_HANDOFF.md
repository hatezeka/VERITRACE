# MEC05 → integrated product candidate: master integration handoff

This handoff is executable. Every command below has been run on the exact MEC05 candidate (§6 of `MEC05_PUBLICATION_REPORT.md`). It is not authorization to merge. Integration needs its own authorization, its own branch and its own regression run.

## 1. What is published

| Item | Value |
|---|---|
| Branch | `feature/veritrace-mec05-forensics-provenance-custody`. Dedicated, not merged, no pull request. |
| Base | `b70c1af0ba56bfada13df6faade7bfa9e3a850ef` (MEC04.02); product tree `dfb7b9c4973a6e4ac2344c5374614d3c76848a21` |
| Qualified commit | `8b6b5c1a954a167aba0dce967a119eb0f5e4fccf`; product tree `8e0b1d30f4c337f2517955dfb2d3954c28a2ac37` |
| Publication commit | The branch head that contains this file. Its parent is `8b6b5c1`, and it changes nothing under `product/`. |
| Migration head | `0006_forensics_provenance_custody.sql`, SHA-256 `b0dc5e0a44f5d557ef55911994a6fea872ad29670629a065069a40ab088d3360` |
| Status | Laboratory engineering candidate. P19, P20 and P21 are NOT_ACCEPTED. PD-02 and PD-04 are OPEN. OD-G-1..6 and OD-MEC05-05 are OPEN. |

**Verify before use.** Run these from the repository root:

```bash
git fetch origin feature/veritrace-mec05-forensics-provenance-custody
B=origin/feature/veritrace-mec05-forensics-provenance-custody
git merge-base --is-ancestor b70c1af0ba56bfada13df6faade7bfa9e3a850ef $B && echo base-ok
test "$(git rev-parse $B^:product)" = 8e0b1d30f4c337f2517955dfb2d3954c28a2ac37 && echo qualified-product-tree-ok
test "$(git rev-parse $B:product)" = 8e0b1d30f4c337f2517955dfb2d3954c28a2ac37 && echo published-product-tree-ok
git show $B:product/src/veritrace/migrations/0006_forensics_provenance_custody.sql | sha256sum   # b0dc5e0a…3360
git worktree add --detach /tmp/m5chk $B && ( cd /tmp/m5chk && sha256sum -c docs/reports/MEC05_PUBLICATION_SHA256SUMS \
  && cd docs/evidence/MEC05_PUBLICATION && sha256sum -c --quiet SHA256SUMS && echo evidence-ok ); git worktree remove /tmp/m5chk
```

## 2. Integration order (recommended)

1. **MEC04.03** (negative-verifier correction). It is unpublished. Once published, integrate it first or together with MEC05:
   - expect a textual conflict in `product/src/veritrace_verify/cli.py`, where MEC05 adds the `custody-check` subcommand;
   - re-run the 23-negative mapping (`docs/evidence/MEC05_PUBLICATION/negative_case_mapping.py`).
2. **MEC05** (this branch). Merge or cherry-pick the three product commits `586937b`, `5f7c3fe` and `8b6b5c1`, plus the publication commit's documents. Hand-merge the appended sections of `docs/progress/{PROGRESS,BLOCKERS,ENGINEERING_LEDGER}.md`.
3. **F04-INT-01** (`feature/veritrace-security-hardening@8dd8114`, patch SHA-256 `ec9b6225…db63b0`). `git apply --check` **fails** on the MEC05 tree in `api.py` and applies cleanly for the other four files. Do not force it. Instead:
   - in `api.py`, take F04's `strictjson` import, `UnsupportedMediaType` and `json_body`, and set `safe_detail` to the union `max_bytes, quarantined_intake_id, original_evidence_id, dependency, reason, witness`;
   - **required MEC05 change:** `ForensicService._read_original` (`product/src/veritrace/forensics/service.py`) must read through F04's `_open_regular` and must not call `Path.stat()` or `Path.read_bytes()`. That way symlinks, FIFOs and special files become `UNAVAILABLE` or an integrity failure and never block;
   - the 13 JSON-bodied MEC05 routes then inherit strict JSON, 415 and the early 413. Re-run the MEC05 HTTP tests and the UI;
   - F04's optional "0006" role-timeout migration (MIG-REQ-02) must be renumbered to 0007 or later;
   - F04-GW-01 (strictjson in `registry/gateway.py`) is still open. MEC05 did not do it.
4. **F01 / Engine G.** Only if a newer F01 publication exists, re-vendor `veritrace_c02/{__init__,common,graph}.py` byte-identical, then re-run the 86 upstream tests, the three differential seeds and mutants G1–G4.
5. **SOC-CTI.01, F02, F03 React, MEC06.** These go after the integrated MEC05+F04 candidate passes. SOC-CTI.01 and MEC06 are unpublished; F02 and the frontend have no file overlap.

## 3. Executable integrated regression

Run this on the integrated tree, from `product/`, with `LAB_DIR=/var/tmp/veritrace-lab`. Use the isolated loopback cluster only.

```bash
scripts/lab-postgres.sh start                                      # isolated cluster; never a shared DB
PYTHONPATH=src python3 -m pytest -q tests --junitxml=/tmp/i/junit.xml        # MEC05 alone: 502 passed
python3 ../docs/evidence/MEC05_PUBLICATION/negative_case_mapping.py /tmp/i/junit.xml   # 23/23
PYTHONPATH=src python3 scripts/mec05_db_qualification.py /tmp/i/dbq.json      # PASS (do not run concurrently with pytest)
scripts/lab-up.sh fresh --double                                    # applied [1..6] (+ later migrations)
PYTHONPATH=src python3 scripts/e2e_workflow.py --credentials $LAB_DIR/credentials.json --trust $LAB_DIR/trust.json \
  --out /tmp/i/e2e --registry-control http://127.0.0.1:26061       # 42/42
node tests/ui/console_walkthrough.mjs $LAB_DIR/credentials.json /tmp/i/ui    # 26/26
PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env python3 scripts/recovery_demo.py --credentials $LAB_DIR/credentials.json --out /tmp/i/rec   # 14/14
PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env python3 scripts/e2e_workflow.py --require-genuine \
  --credentials $LAB_DIR/credentials.json --trust $LAB_DIR/trust.json --out /tmp/i/guard   # exit 3 (expected)
PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env python3 -m veritrace audit verify --tenant lab-alpha   # valid, exit 0
PYTHONPATH=src python3 scripts/keccak_qualification.py --out /tmp/i/keccak.json   # 92/92
VERITRACE_BATCH_ANCHORING=false scripts/lab-up.sh fresh --double
PYTHONPATH=src python3 scripts/e2e_workflow.py --credentials $LAB_DIR/credentials.json --trust $LAB_DIR/trust.json --out /tmp/i/e2e1   # 35/35, 1 TAR POST
PYTHONPATH=src python3 scripts/mec05_workflow.py --credentials $LAB_DIR/credentials.json --out /tmp/i/m5 \
  --registry-control http://127.0.0.1:26061                         # 28/28 incl. M22 zero writes
PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env python3 scripts/mec05_performance.py \
  --credentials $LAB_DIR/credentials.json --out /tmp/i/perf.json   # 0 failures (not SLAs)
# with F04 integrated, also:
( cd ../security/f04 && VT_PRODUCT_ROOT=$PWD/../../product python3 -m pytest -q -p no:cacheprovider tests )   # F04: 44 passed
( cd ../security/f04 && python3 tools/mutate.py --product $PWD/../../product --out /tmp/i/mut.json )
```

Expected integrated counts: 502, plus any tests MEC04.03 or F04 add to `product/tests`. F04's 44 tests live in `security/f04` and are counted separately.

Each of these is a stop condition:

- a skipped test, because skips are never passes (restart the cluster if it stopped);
- any drift in 0001–0006;
- a UI check below 26;
- a non-zero write count at M22.

Do **not** use `--registry-control`, `recovery_demo.py` or the UI walkthrough against a genuine laboratory. No further genuine writes are authorized.

## 4. Semantic contracts the integrator must keep

| Axis | MEC05 contract |
|---|---|
| Authentication | `identity.py` unchanged. The demo principals `forensic-2` and `custodian-2` exist for separation of duties. |
| Authorization | 11 operations: forensic.prepare, forensic.review, forensic.read_any, forensic.read, forensic.adjudicate, forensic.timeline_read, provenance.append, provenance.read, custody.request, custody.approve and custody.read. They map onto CAP-09-01, CAP-09-02, CAP-10-01, CAP-10-02 and CAP-11-01. A resource-scoped refusal returns 404; otherwise 403. |
| Request parsing | Every JSON body goes through `api.json_body`. Under F04 that becomes strict. |
| Vault access | `storage.resolve`, `verify`, `read_verified`, `writer` and `commit`. Fix `_read_original` (§2.3). |
| Signing-key state | `Keyring.require_registered` before every laboratory signature. Do not remove it when merging `keys.py`, `evidence.py` or `packages.py`. |
| Independent verification | `veritrace_verify custody-check` never returns VERIFIED; unsigned records give INCONCLUSIVE, exit 2. |
| Migration sequence | 0001–0005 byte-identical to `b70c1af`; 0006 is MEC05; everything else is 0007 or later. |
| Audit | Denials are committed in separate transactions. `list_audit` filters: action_prefix, outcome, resource_id, before_seq, limit ≤ 200. |
| Routes | `api.ROUTES` appends `*api_forensics.ROUTES` (30). Do not reuse `/api/v1/forensics/examinations` as incident cases. |

## 5. F03 (React) adapter handoff

The published base is Package A on `feature/veritrace-frontend@25e2f4cb`: React 19 and TypeScript, the `DataAdapter` in `prototypes/frontend/src/data/adapters/types.ts`, and synthetic fixtures. The production adapter must use MEC05 `mec05.v1` with these contract tests per method:

| Adapter method (A02) | MEC05 source | Rules |
|---|---|---|
| `listEvidence` / `getEvidence` | `GET /api/v1/evidence`, `GET /api/v1/evidence/{id}` (MEC03/04) | Unchanged |
| `getCustodyTimeline(key)` | `GET /api/v1/evidence/{id}/custody` → `veritrace.custody-timeline/v1` (`head`, `status`, `recorded_chain`, `holders`, `actions[]`, `disputed_actions`, `conflicts`, `assurance`) | Pass `actions[].kind` through unchanged (ESTABLISH, TRANSFER, EXAMINATION_HANDOVER, RETURN, STORAGE_ASSIGNMENT, CLOSE, CORRECTION); never translate it into the prototype's ACQUIRED, TRANSFER_RECEIPT or similar. Set `transfer.receipt = 'UNKNOWN'` and `receiptRef = null` (PD-02). Set `signature = {outcome: 'UNSIGNED', keyRef: null}` (PD-04). `verification` is INCONCLUSIVE at best. Show the `assurance` strings verbatim. |
| `listCustody` | `GET /api/v1/custody/actions` (open actions in scope) | It lists open actions, not a per-evidence summary. Return `partial` with `missingParts` until a summary route exists. |
| `getProjection(id)` | `GET /api/v1/provenance/nodes/{nid}/graph?direction=…&edge_types=…` (`veritrace.provenance-projection/v1`); lookup via `GET /api/v1/provenance/lookup?type=EVIDENCE&key=` | Engine G `completeness` PARTIAL plus `truncated[].reason` map to `ViewResult` `partial`. Edges are assertions with `support_status`. Do not set `category: 'CASE'` for an examination. |
| `listProjections` | — | No list route. Return `unavailable` and name the dependency. |
| `listIncidents` / `getIncident` | — | ENT-INCIDENT is not implemented (M15/P25). Return `unavailable`, never `empty`. |
| Forensic examinations | `/api/v1/forensics/examinations[...]` | Findings are assertions with uncertainty. COMPLETED or FAILED means "pending independent review" until REVIEWED. Export contains no original bytes. |
| Errors | `{"error": {code, message, correlation_id, detail?}}` | 401 → re-authenticate. 403 or 404 → `denied`, identical for hidden, foreign, missing and malformed ids. 409 → conflict shown, not retried silently. |

The console (`product/web/app.js`) is the reference rendering for these labels: UNSIGNED, BLOCKED (PD-02), pending review, DISPUTED, PARTIAL, INCONCLUSIVE, and TEST DOUBLE or simulated versus genuine.

## 6. Open items that travel with MEC05

| Item | Owner | State |
|---|---|---|
| OD-G-1..6 | F01 mathematical governance | OPEN |
| OD-MEC05-01..04, 06, 07 | Developer | Conditionally accepted (laboratory) |
| OD-MEC05-05 | Developer | OPEN |
| CC-1 SM-07 Worker vs named executor | Architecture (SM-07) | OPEN |
| CC-2 ESTABLISH and recovery authority | Product / M11 | OPEN; recovery not implemented |
| CC-3 recording vs receipt attestation | PD-02 | BLOCKED |
| CC-4 examination vs incident case | M15 / P25 | Corrected wording; case management pending |
| PD-02 | P18/P21/P35 | OPEN (proposal in the register, §5) |
| PD-04 | P16/P24 | OPEN; custody records unsigned |
| F04-DEP-01 (PostgreSQL ≥ 16.16) | Deployment | OPEN; the lab runs 16.15 |
| F04-GW-01 | Integrator | OPEN |
| EXP-07, BB-09, BB-12, P36, P38 | — | OPEN |

## 7. Checksums

`docs/reports/MEC05_PUBLICATION_SHA256SUMS` covers:

- this handoff;
- `MEC05_PUBLICATION_REPORT.md`;
- `MEC05_DEVELOPER_DECISION_REGISTER.md`;
- `MEC05_PUBLICATION_REGRESSION_RESULTS.json`;
- `MEC05_CONCURRENT_INTEGRATION_MATRIX.json`;
- `docs/evidence/MEC05_PUBLICATION/SHA256SUMS` (82 entries, `a1637aec…48e7`).

**Next eligible implementation.** After authorization: integrate MEC04.03 (when published), MEC05 and F04-INT-01 into one candidate on a new integration branch, with the `_read_original` hardening. Then run §3. MEC06 must not start before that.
