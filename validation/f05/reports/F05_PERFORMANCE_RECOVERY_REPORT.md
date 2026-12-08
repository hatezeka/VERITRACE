# F05 performance and recovery report (EXP-12, BB-18, BB-11, SC-16; P34/P37 preparation)

| | |
|---|---|
| Candidate | MEC05 qualified tree `8b6b5c1` (product tree `8e0b1d30…`). **Pre-freeze; not the release candidate.** |
| Run | `runs/A3-mec05-8b6b5c1` (`performance.json`, `recovery.json`) |
| Host | Ephemeral 2-vCPU, 8 GiB cloud workspace. The API, PostgreSQL 16.15, the TEST DOUBLE and the load generator share this host. |
| Judgement | **None.** No approved SLA, latency envelope, RPO or RTO exists, and F05 invents none. Everything below is a measurement. BB-18 and EXP-12 are therefore NOT_VERIFIED, not PASS. |

## Bounded workload envelope

These are fixed in `f05/perf.py` and never adapted to the results:

- **Intake:** 60 requests per concurrency level (1, 4, 8) for 1 KiB and 64 KiB payloads, using fresh random bytes and unique idempotency keys.
- **Evidence detail reads:** 100 requests at concurrency 1 and 8.
- **Logins:** 12 at concurrency 1 and 4.
- **Commitments:** 10 serial requests, each followed until it reaches a terminal state.
- **Percentiles:** nearest-rank (D03).
- **Load model:** closed-loop.

## Latency, throughput and errors

<!-- TABLE:perf -->
| Workload | n | Errors | p50 ms | p95 ms | p99 ms | max ms | Throughput (req/s) |
|---|---|---|---|---|---|---|---|
| `commitment_request_to_terminal` | 10 | 0 | 272.1 | 280.27 | 280.27 | 280.27 | 3.66 |
| `intake/1024B/c1` | 60 | 0 | 8.84 | 12.71 | 15.47 | 15.47 | 106.78 |
| `intake/1024B/c4` | 60 | 0 | 24.46 | 31.95 | 56.59 | 56.59 | 159.13 |
| `intake/1024B/c8` | 60 | 0 | 43.64 | 58.02 | 66.17 | 66.17 | 177.14 |
| `intake/65536B/c1` | 60 | 0 | 10.32 | 15.48 | 18.64 | 18.64 | 92.56 |
| `intake/65536B/c4` | 60 | 0 | 27.71 | 36.16 | 38.84 | 38.84 | 139.36 |
| `intake/65536B/c8` | 60 | 0 | 55.04 | 66.98 | 69.79 | 69.79 | 140.67 |
| `login/c1` | 12 | 0 | 87.3 | 105.41 | 105.41 | 105.41 | 10.8 |
| `login/c4` | 12 | 0 | 218.96 | 380.02 | 380.02 | 380.02 | 14.94 |
| `read_detail/c1` | 100 | 0 | 6.01 | 8.65 | 11.54 | 12.99 | 157.06 |
| `read_detail/c8` | 100 | 0 | 30.57 | 42.68 | 44.74 | 46.17 | 247.5 |
<!-- /TABLE:perf -->

## Sealing, Merkle batching and memory

<!-- TABLE:perf-batch -->
- Evidence in the bounded intake burst: 360; sealed/published: 360
- Evidence included in a Merkle batch: 360; distinct batches: 7; batch sizes: [1, 2, 9, 17, 27, 124, 180]
- Publish-to-batch-seal delay (s): {'max': 2.26, 'p50': 1.07, 'p95': 2.06}
- API process memory (kB) before: {'5821': {'VmHWM': 126052, 'VmRSS': 93356}}; after: {'5821': {'VmHWM': 258148, 'VmRSS': 192868}}
<!-- /TABLE:perf-batch -->

The candidate seals a deadline-bounded Merkle batch about 5 s after the first sealed manifest, with at most 256
leaves. EXP-12's hypothesis is that adaptive batching saves commitments within deadlines. Its comparator,
fixed-size and fixed-time batching, cannot be configured in the candidate, and no deadline was preregistered,
so the hypothesis is **not tested**. The batch counts above are observations only.

## Recovery

<!-- TABLE:recovery -->
- Restart after SIGKILL: 0.43 s to readiness
- Restart after SIGTERM: 0.32 s to readiness
- `backup_seconds`: 0.186
- `backup_bytes`: 20020987
- `pg_dump_rc`: 0
- `pg_restore_rc`: 0
- `restore_seconds_to_ready`: 2.721
- `app_start_on_restored_state_s`: 0.53
- `pre_backup_evidence_exact`: 3/3
- `post_backup_evidence_absent`: 2/2
- `audit_chain_verify_rc`: 0
- `audit_chain_verify`: {"valid": true, "entries": 1203, "head": "39c174b49715f2b5aadb83cd0ec2ea266c25d5ec921883290960cadadd8a1892"}
- `method`: pg_dump -Fc of the lab database (logical, single-database) plus a copy of the vault data directory taken after the dump; not application-quiesced
- Audit tamper (SC-11): before rc 0, after rc 1 - `{"valid": false, "entries": 1203, "first_invalid_seq": 1200}`
- Truncated backup restore (SC-16 negative): rc 1 - `pg_restore: error: could not read from input file: end of file`
- BB-11 crash during dispatch: API ready 0.54 s after restart; pending intent resolved 55.1 s after restart (state AMBIGUOUS, reason DISPATCH_INTERRUPTED)
<!-- /TABLE:recovery -->

These measurements come from the following procedures:

- **Restart.** The API process was stopped with SIGTERM and SIGKILL, then restarted against the same state.
  Readiness was polled every 100 ms.
- **Crash during dispatch (BB-11).** The upstream was frozen, a commitment was requested, the API was killed
  with SIGKILL, the upstream was resumed and the API restarted. The pending intent is held by the dead worker's
  fenced lease (`worker_lease_seconds`, 60 s by default) until that lease expires. After that it reaches
  `AMBIGUOUS / DISPATCH_INTERRUPTED`, and read-only reconciliation resolves it deterministically with no second
  write.
- **Isolated backup and restore of a novel checkpoint (SC-16, BB-11).**
  - Three new evidence items were created, then a `pg_dump -Fc` and a copy of the vault directory were taken.
  - Two more items were created after that point.
  - The dump was restored into a separate database (`veritrace_upgrade`) and the vault copy into a separate
    directory, and the API was started against them.
  - Every pre-backup item returned its exact bytes, every post-backup item was absent, the audit hash chain
    verified, and migrations were current.
  - A truncated dump failed to restore.
  - Changing one audit row in the restored copy made the chain verification fail (SC-11).

## Limits

- **The backup is not application-consistent.** The vault copy is taken after the dump, with no quiescing. It
  is not encrypted, not off-host, and not the encrypted independent destination that BLOCKERS requires for the
  developer's host. No RPO or RTO is claimed.
- **One host and one session.** The timings carry host and noisy-neighbour effects and are not a capacity claim.
- **API memory.** Peak memory grows under login concurrency, which needs scrypt memory. F04 measured the effect
  of `MALLOC_ARENA_MAX=2`; F05 did not apply it, because the evaluated product is not modified.
- **No general API request quota exists.** The bounded intake burst at concurrency 8 was never limited (SC-10).
