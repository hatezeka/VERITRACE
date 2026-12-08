# F05 security evidence: SC-01 to SC-20 on the evaluated candidates (P35 inputs, coordinated with F04)

| | |
|---|---|
| Primary candidate | MEC05 qualified tree `8b6b5c1` (product tree `8e0b1d30…`), run `runs/A3-mec05-8b6b5c1` |
| Cross-check candidate | MEC04.02 + F04-INT-01 (product tree `645fd3c4…`), targeted run `runs/B3-mec0402-f04int01` |
| Release candidate | **None exists.** These are pre-freeze qualifications, not a release decision. |
| Rule | An unavailable test or an unassessed dependency is never PASS. |

## SC-01 to SC-20 on the MEC05 candidate

<!-- TABLE:sc -->
| ID | Control | Status | Basis |
|---|---|---|---|
| SC-01 | TLS and Transport Security | **NOT_VERIFIED** | No authenticated transport is configured in the candidate; the F04 TLS proxy is an undeployed candidate. Peer identity, expiry and downgrade cannot be exercised. |
| SC-02 | Identity and Authentication | **PARTIAL** | Failed authentication issues no session and revoked sessions are denied. Expiry (TTL >= 60 s by configuration) and authenticator revocation of a principal were not exercised. |
| SC-03 | Role-Based Access Control | **PASS** | Granted operations equal the canonical matrix through the declared operation map; live denials are exercised in BB-05/BB-09/BB-12. |
| SC-04 | Multi-Tenant Isolation | **PARTIAL** | API isolation per BB-12; retrieval/citation isolation not exercisable (no RAG route). |
| SC-05 | PostgreSQL Row-Level Security | **PASS** | Runtime role has no SUPERUSER/BYPASSRLS; every vt table with tenant_id has FORCE RLS; foreign rows invisible and unmodifiable; audit rows not deletable. |
| SC-06 | Encryption at Rest | **FAIL** | Original evidence bytes are stored in plaintext in the vault directory (no encryption at rest; PD-04 open, documented as a known limitation). |
| SC-07 | Cryptographic Key Management | **FAIL** | Wrong key, scope, purpose, domain, chain and version cases through the independent verifier (BB-04, BB-17); genuine-chain part BLOCKED. |
| SC-08 | Secrets Management | **PASS** | Generated lab credentials appear only in the 0600 env file; not in logs, API responses or tracked files. Exported packages are checked in BB (no credential fields). |
| SC-09 | Input Validation | **FAIL** | Malformed, duplicate-property and oversize inputs (BB-05, BB-03 duplicate member). |
| SC-10 | Rate Limiting | **PARTIAL** | Login attempts are limited (observed statuses). No general API request quota exists: the bounded intake load at concurrency 8 was never limited. Recovery after the lockout window was not awaited. |
| SC-11 | Security Audit Logging | **PASS** | Audit hash-chain verification detects a single altered row in an isolated restored copy. |
| SC-12 | Replay Protection | **PARTIAL** | Replay and uncertain-outcome cases on the TEST DOUBLE; genuine part BLOCKED. |
| SC-13 | Dependency Security Scanning | **NOT_VERIFIED** | No hash-pinned product lock exists and no advisory source is reachable from this workspace (network allowlist). Installed distribution identities are recorded in the freeze manifest; F04's published scan (npm, NuGet, images NOT assessed) is not re-executed here. |
| SC-14 | Container Hardening | **NOT_VERIFIED** | The candidate runs natively; no container image or compose deployment is part of it. Listeners observed loopback-only (BB-16). |
| SC-15 | Prompt Injection Protection | **BLOCKED** | No grounded-answer route in the candidate (F02 not integrated). |
| SC-16 | Backup and Disaster Recovery | **PASS** | Isolated logical backup and restore of a novel checkpoint matched the oracle; a truncated backup failed restore. Not an application-consistent, encrypted or off-host backup; no RPO/RTO. |
| SC-17 | Key Rotation and Revocation | **BLOCKED** | PD-04 (rotation, revocation, validity periods) is open; a REVOKED trust entry is refused (BB-04) but current-versus-historical trust outcomes are not implemented. |
| SC-18 | Evidence Retention Policies | **BLOCKED** | No retention schedule, legal hold or deletion policy is implemented or configured in the candidate; nothing to evaluate. |
| SC-19 | Separation of Duties | **FAIL** | Package self-approval refused (404), download before approval 409, refusal audited: False; custody self-approval denial is audited (BB-09). Required: denied and logged. |
| SC-20 | Security Regression Testing | **FAIL** | F04's published security regression suite run against this exact candidate tree. A failure means a known F04 security regression is present in the candidate. |
<!-- /TABLE:sc -->

## F04 coordination

F05 ran F04's published security suite (`security/f04/tests`, branch head `8dd8114`) unchanged against each
evaluated tree. Each test file ran under a time bound; a test that never returned is recorded as **HANG**, a
failure, and is never skipped.

| Tree | F04 suite result |
|---|---|
| MEC05 `8e0b1d30…` | **31 PASS, 12 FAIL, 1 HANG** of 44. The failures are strict JSON (5), login throttle and bounded scrypt verification (6) and vault symlink (1). The hang is a vault read of a FIFO, which blocks forever. |
| MEC04.02 + F04-INT-01 `645fd3c4…` | **44 PASS of 44** (run B3) |

These are exactly F04-APP-01 to F04-APP-05 and F04-VLT-01/02. They are present in MEC05 because MEC05 forked
before F04 and does not contain the patch. That patch **conflicts with MEC05's `api.py`**, and MEC05's
`ForensicService._read_original` must also move to F04's `_open_regular`, as the MEC05 handoff §2.3 says.

### Where F05 differs from F04's control matrix

F04's statuses are for its own patched candidate; F05's are for MEC05.

| Control | F04 (candidate) | F05 (MEC05) | Reason |
|---|---|---|---|
| SC-06 | BLOCKED | **FAIL** | F05 found a fresh plaintext canary in the vault directory. The control's negative test, "read detached stored bytes without access to key", succeeds because there is no key. PD-04 explains the gap but does not remove the observed failure. Developer decision needed: either record the encryption-at-rest gap as a release FAIL or approve an exception. |
| SC-07 | PARTIAL | **FAIL** | DEF-F05-04: a malformed signature encoding makes the verifier exit 3 as a "trust configuration error" with no package verdict. |
| SC-09 | PASS | **FAIL** on MEC05 | The F04 correction is absent from MEC05 (BB-05). |
| SC-12 | PASS | PARTIAL | Replay invariants hold on the TEST DOUBLE. The genuine part is BLOCKED. |
| SC-19 | PASS | **FAIL** | DEF-F05-07: a refused package self-approval is not written to the audit log. The custody self-approval denial **is** audited. |
| SC-20 | PARTIAL | FAIL on MEC05 | Known F04 regressions are present in this tree. |

## B3 cross-check: MEC04.02 + F04-INT-01

| Check | MEC05 (A3) | MEC04.02 + F04-INT-01 (B3) |
|---|---|---|
| BB-02 | PARTIAL | PARTIAL |
| BB-04 | FAIL | FAIL |
| BB-05 | FAIL | PARTIAL |
| BB-12 | PARTIAL | PARTIAL |
| BB-16 | PARTIAL | PARTIAL |
| SC-02 | PARTIAL | PARTIAL |
| SC-05 | PASS | PASS |
| SC-06 | FAIL | FAIL |
| SC-07 | FAIL | FAIL |
| SC-08 | PASS | PASS |
| SC-09 | FAIL | PARTIAL |
| SC-10 | PARTIAL | PARTIAL |
| SC-19 | FAIL | FAIL |
| SC-20 | FAIL | PASS |

F04 suite on `645fd3c4…`: **44/44 PASS, 0 FAIL, 0 HANG**, reproducing F04's published 44/44 independently. Every BB-05 JSON case was refused on this tree: 400 for duplicate keys, NaN, a lone surrogate, deep nesting and ambiguous login; 415 for the wrong media type. Nothing changed state. Still open on this tree: DEF-F05-04 (verifier exit 3, BB-04), DEF-F05-07 (unaudited package self-approval, SC-19), DEF-F05-10 (plaintext vault, SC-06). Not executed in the targeted run: BB-03, BB-08 to BB-11, BB-17, EXP and recovery.


## Dependencies and environment (SC-13, F04-DEP-01)

- **Unassessed dependencies.** The product has no hash-pinned lock. This workspace's network allowlist does
  not reach any advisory source, so SC-13 is NOT_VERIFIED. F05 does not re-execute F04's scan. F04 records
  npm (562 packages), NuGet (69) and container images (6) as **not assessed**.
- **PostgreSQL version.** The evaluated cluster runs PostgreSQL **16.15**. The upstream release of
  12 November 2026 (16.16 and parallel versions) fixes 52 vulnerabilities, so 16.15 is behind the current
  security release. This independently supports F04-DEP-01 (requirement: 16.16 or later everywhere). F05 did
  not verify the specific CVE identifier that F04 cites.
