# MEC05 integration handoff: forensics, provenance and custody

## Status

| Item | Value |
|---|---|
| Branch | `feature/veritrace-mec05-forensics-provenance-custody` (local only, created from `b70c1af`) |
| Commits | none: this work is the uncommitted working tree; nothing is pushed or merged (no commit authorization) |
| Published MEC04.02 candidate | `claude/hopeful-ramanujan-wxxgeb` @ `b70c1af`, product tree `dfb7b9c4…`, unchanged locally and on the remote |
| Codex Local | must keep qualifying `b70c1af`; nothing in MEC05 changes it |

To publish, the developer must separately authorize a commit and push of this branch. Re-run the gate in §6 on the
exact commit first.

## 1. Contracts for the future React frontend (F03)

**Frontend.** The minimal console (`product/web/app.js`) projects:

- DASH-02: forensic examinations;
- DASH-03: typed provenance and the snapshot check;
- DASH-04: custody timeline, approvals and recording;
- DASH-09: MEC04.02 requalification records and product disposition.

F03 should build on the JSON contracts, not on this console:

| View | Contract | Source |
|---|---|---|
| Forensic cases (examinations) | `GET /api/v1/forensics/examinations[/{id}]`, runs, findings, derived, timeline, export, history | `MEC05_API_CONTRACTS.md` |
| Evidence examination | run detail: `observations[]` with `kind`, `outcome`, `value`, `interval_ms`, `clock_source`, `basis` | same |
| Provenance graph | `veritrace.provenance-projection/v1`: nodes, edges, `support_status`, `completeness`, `truncated`, `conflicts`, `projection_sha256` | same |
| Custody timeline | `veritrace.custody-timeline/v1` | same |
| Integrity observations | `SHA256_VERIFICATION`, `MANIFEST_CONSISTENCY`, `CONTENT_AVAILABILITY`, custody `EVIDENCE_INTEGRITY_FAILURE` conflicts | same |
| Audit history | `GET /api/v1/audit?action_prefix=&outcome=&resource_id=&before_seq=&limit=` | same |
| Verification outcomes | `custody-check` report (`veritrace-lab.custody-check-report/v1`); never VERIFIED | `veritrace_verify/custody.py` |

**Display rules the frontend must keep:**

- Findings are assertions (`DECLARED`). Never style them as verified.
- `PARTIAL` projections are not proof of absence.
- `DISPUTED` and `CONFLICTED` states are not errors to hide.
- TEST DOUBLE results are never positive.
- Requalification shows `…_ORIGINAL_INVALID_RETAINED`, never a rewritten verdict.

## 2. F01 (mathematical reference engines)

Engine G is vendored unmodified from `research/veritrace-mathematics@abc5b7a`, and its byte hashes are recorded in
`MEC05_PROVENANCE_IMPLEMENTATION.md`. If F01 publishes a correction:

1. Replace the three files in `product/src/veritrace_c02/`.
2. Re-run `tests/engines/c02` and `tests/test_mec05_provenance.py`.
3. Record the new hashes.

The product depends on these Engine G behaviours:

- `EDGE_RULES`;
- `add_node` and `add_edge` dispositions and reasons;
- `traverse`;
- `support_status`;
- `verify_snapshot`;
- `Interval.definitely_before`.

**Decisions needing F01 or developer input:**

- OD-G-1 to OD-G-6;
- the cycle-check bound (OD-G-5 product bound: 10,000);
- per-tenant write serialization (OD-MEC05-07).

## 3. SOC/CTI engineering

- Provenance supports EVENT, INCIDENT and correlation types (`reports`, `correlates_with`).
- SOC/CTI may append them through `POST /api/v1/provenance/edges`. That needs CAP-10-01 `request`: ACT-CTI and
  ACT-INCIDENT are granted by the matrix, but no lab principal holds those roles.
- No event or incident table was created here. Incident linkage of examinations waits for M15 (P25).

## 4. F04 (dependency security)

- No new dependency was added.
- The examination recipe uses only the standard library (`zipfile` reads the central directory only).

**New untrusted-input surfaces to include in hardening review:**

- derived artifact upload (16 MiB bound);
- the ZIP, PDF and PNG metadata parsers;
- the custody-check JSON input.

## 5. Codex Local

There is no action for MEC05.

- MEC05 adds no Registry, chain or STIX operation.
- The MEC05 workflow proves zero Registry writes against the double (step M22).

## 6. Reproducible gate (run on the exact commit before publication)

```bash
cd product
scripts/lab-postgres.sh start
PYTHONPATH=src python3 -m pytest -q tests                                   # expect 502 passed
scripts/lab-up.sh fresh --double                                            # applied [1,2,3,4,5,6]
PYTHONPATH=src python3 scripts/e2e_workflow.py --credentials $LAB_DIR/credentials.json --trust $LAB_DIR/trust.json \
  --out /tmp/e2e --registry-control http://127.0.0.1:26061                  # 42/42
node tests/ui/console_walkthrough.mjs $LAB_DIR/credentials.json /tmp/ui     # 26/26
PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env python3 scripts/recovery_demo.py --credentials $LAB_DIR/credentials.json --out /tmp/rec   # 14/14
VERITRACE_BATCH_ANCHORING=false scripts/lab-up.sh fresh --double
PYTHONPATH=src python3 scripts/e2e_workflow.py --credentials $LAB_DIR/credentials.json --trust $LAB_DIR/trust.json --out /tmp/e2e1   # 35/35
PYTHONPATH=src python3 scripts/mec05_workflow.py --credentials $LAB_DIR/credentials.json --out /tmp/m5 \
  --registry-control http://127.0.0.1:26061                                 # 28/28 incl. M22 zero writes
PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env python3 scripts/mec05_performance.py \
  --credentials $LAB_DIR/credentials.json --out /tmp/perf.json              # 0 failures
```

## 7. Blockers kept visible

| Blocker | Effect |
|---|---|
| PD-02 | blocks US-M11-002 (receipt attestation for disclosure) and retention |
| PD-04 | key validity periods and trusted signing time; custody and examination attestations are unsigned |
| P25 / M15 ownership | incident case assignment and closure |
| OD-G-1 to OD-G-6 and OD-MEC05-01 to OD-MEC05-07 | need approval |
| EXP-07, BB-09, BB-12 and P36/P38 | independent validation not executed |
| Phase acceptance | P19, P20 and P21 are **not accepted** |
