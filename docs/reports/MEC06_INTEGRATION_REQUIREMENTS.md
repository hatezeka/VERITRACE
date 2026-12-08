# MEC06 integration requirements: persistence, API, permissions, events

Component: `MEC06.COLLECTORS-VAULT.01` (`components/mec06`, version 1.0.0). Base: published MEC05 `ce489385`, F04 contract `8dd8114a`. Architecture V3.0.

Everything here is a requirement on the integration step. MEC06 did not modify the product tree; the integration candidate was staged in an isolated copy and regression-tested there (see the engineering report).

## 1. Persistence

**Candidate schema:** `components/mec06/sql/MEC06_C01_collectors_vault.sql` (SHA-256 in `components/mec06/COMPONENTS.json`).

| Requirement | Detail |
|---|---|
| INT-REQ-01 Placement | Add C01 as the **next free** number in the single linear sequence (`tools/stage_integration.py` computes it). On MEC05 `ce489385` that is `0007_collectors_vault.sql`. MEC06.INTEGRATION.01 is unpublished and may already hold 0007: re-run the staging tool on the actual integration tree, never hard-code the number. |
| INT-REQ-02 Identity preservation | Migrations 0001–0006 must remain byte-identical (digests in `tests/test_mec06_integrity.py`; 0006 = `b0dc5e0a…3360`, DR-09). C01 creates tables, functions and triggers only, and alters only tables it creates. |
| INT-REQ-03 Dependencies | C01 uses `vt.current_tenant()` (0001) and `vt.append_only_guard()` (0006). It must follow 0006. |
| INT-REQ-04 Tables | `collector_source`, `collector_stream_profile`, `collector_enrollment`, `collector_epoch`, `collector_observation`, `asset`, `asset_alias`, `source_attribution`, `vault_object`, `vault_retention_request`. All have tenant_id, FORCE RLS, `tenant_isolation` policy, runtime `SELECT, INSERT`. |
| INT-REQ-05 Column-scoped updates | source `state`; profile `state, approved_by, approved_at, superseded_at`; enrollment `state, approved_by, approved_at, revoked_by, revoked_at, revoked_reason`; epoch `state, authorized_by, authorized_at, ended_at, decision_reason`; vault_object `state, verified_at`. No DELETE or TRUNCATE for the runtime role. |
| INT-REQ-06 Guards | Append-only triggers on observations, assets, alias revisions, attributions and retention requests. Transition triggers on enrollment, profile, epoch and vault_object. Approver ≠ requester and ≠ collector principal (CHECK). Credential fingerprint unique across all tenants. One in-force and one pending enrollment per collector; one ACTIVE enrollment, profile and epoch per stream; one pending epoch per stream. |
| INT-REQ-07 Derived namespace | `vault.put_derived_bytes` writes derivative bytes to `<data>/derived/<tenant>/<aa>/<sha>` and returns `drv:` locators. MEC05 `ForensicService._store_derived` still writes derivatives into the originals namespace (`obj:`). Switching it is a MEC05-owned change. `VaultService.read_derived` and `locator_parts` already accept both `obj:` and `drv:`, so either order is safe. Not patched by MEC06. |
| INT-REQ-08 Encryption | `vault_object.encryption_status` accepts only `NOT_APPLIED_PD04_OPEN`. A PD-04 decision needs a forward migration that widens this CHECK and adds key references. F04 `EnvelopeCipher` stays unwired. |

## 2. Product code patches (scoped, tested)

| Patch | File | Purpose |
|---|---|---|
| `MEC06-INT-01_intake_stream_epoch_scope.patch` | `evidence.py` | Adds optional `stream_id` (default `default`) and `epoch` (default 1) to `IntakeRequest`, validated and inserted into `vt.evidence`, so the M07 per-epoch hash chain follows the authenticated collector stream and epoch. Existing callers are unchanged. Without it, the adapter reports `product_chain_scope = PRODUCT_DEFAULT_STREAM_EPOCH` in every receipt. |
| `MEC06-INT-02_forensics_hardened_original_read.patch` | `forensics/service.py` | Brings `_read_original` onto the F04-VLT-01 contract. It refuses links at the object and its two parent directories, uses `O_NOFOLLOW \| O_NONBLOCK`, requires `S_ISREG`, and bounds the read by the descriptor. This closes the MEC05.PUBLICATION blocker "`_read_original` must adopt F04's hardened vault opener" without depending on F04-INT-01. |
| `MEC06-INT-03_api_mount_routes.patch` | `api.py` | Mounts `vt_mec06.http.ROUTES` in `create_app`. Requires `vt_mec06` on the import path (the staging tool vendors it into `product/src/vt_mec06`). |
| `MEC06-INT-04_mec05_upgrade_tests_head_agnostic.patch` | `tests/test_mec05_database.py` | The two MEC05 upgrade tests pin the migration head at 0006. The patch keeps 0001–0006 pinned byte-for-byte and the MEC04.02 → MEC05 step exactly `[6]`, and lets later forward-only migrations apply after it. |

**Order and conflicts:**

- All four patches apply without fuzz to `ce489385`.
- F04-INT-01 rejects the same two `api.py` hunks with and without the MEC06 patches applied. That conflict is the known MEC05/F04 one; MEC06 adds no new conflict.
- MEC06 does not touch `storage.py`, `identity.py`, `errors.py` or `strictjson.py`.

## 3. API (IF-04, IF-05, IF-06, IF-08)

All routes use the product conventions:

- bearer session resolved by `veritrace.api.principal`;
- server-side tenant;
- canonical matrix check;
- RLS;
- uniform 404;
- product error envelope (`error.code`, `error.detail.reason`).

| Method and path | Operation | Success |
|---|---|---|
| `POST /api/v1/collectors/submissions` | DATA, HEARTBEAT or RESTART. Headers `X-VT-Envelope` (base64url JCS) and `X-VT-Signature` (base64url Ed25519); body is the exact payload. | 201 admitted, 200 duplicate or recovered, 202 held |
| `POST /api/v1/collectors/sources` | register synthetic source | 201 |
| `POST /api/v1/collectors/profiles` | propose immutable profile version (DRAFT) | 201 |
| `POST /api/v1/collectors/profiles/approve` | activate profile (separate approver) | 200 |
| `POST /api/v1/collectors/enrollments` | request enrollment or rotation (`collector_id` for rotation) | 201 |
| `POST /api/v1/collectors/enrollments/{id}/{v}/decision` | APPROVE or REJECT (separate approver) | 200 |
| `POST /api/v1/collectors/enrollments/{id}/{v}/revocation` | suspend or revoke | 200 |
| `POST /api/v1/collectors/streams/{src}/{stream}/epochs/{n}/decision` | authorize or reject a pending epoch | 200 |
| `GET /api/v1/collectors/streams/{src}/{stream}` | profile, epochs, high-water, observed gaps, late fills, heartbeat | 200 |
| `GET /api/v1/collectors/provenance/{evidence_id}` | source provenance projection | 200 |
| `POST /api/v1/assets` (Idempotency-Key) | register asset | 201 or 200 replay |
| `POST /api/v1/assets/{id}/aliases` (Idempotency-Key) | alias revision; DISPUTED is 409 with competing references | 201 |
| `GET /api/v1/assets/resolve?kind&value&at[&known_at][&asset_type]` | as-of resolution | 200 |
| `GET /api/v1/vault/evidence/{id}/content?purpose[&sha256]` | exact-version bytes with `X-Evidence-SHA256` and `X-Encryption-Status` | 200 |
| `POST /api/v1/vault/evidence/{id}/registration` | ENT-VAULT record after read-back | 200 |
| `POST /api/v1/vault/evidence/{id}/archive-inspection` | F04 `inspect_zip` verdict, nothing extracted | 200 |
| `POST /api/v1/vault/objects/{id}/retention-requests` | recorded and HELD (PD-02) | 409 `POLICY_DECISION_REQUIRED` |

Error codes:

- 401 `COLLECTOR_UNAUTHENTICATED`: signature, enrollment state or principal binding;
- 403: scope or self-approval;
- 404: not visible, including another tenant's envelope;
- 409: conflict or policy hold;
- 413: payload bound;
- 422 `SUBMISSION_REJECTED`: schema, sequence or epoch rule.

The submission endpoint is a laboratory fixture transport (`LAB_SIGNED_ENVELOPE_V1`). It is not a PD-03 transport approval.

## 4. Permissions

`vt_mec06.permissions` reads the canonical matrix through `veritrace.permissions.matrix()`. The product `OPERATIONS` table is not modified. At integration, add these names to the product table, or keep the MEC06 map.

| Operation | Capability and verbs (all required) | Granted to (matrix) |
|---|---|---|
| collector.source.register, collector.profile.propose, collector.enrollment.request | CAP-05-01 request | ORG-ADMIN, CUSTODIAN, COLLECTOR |
| collector.profile.approve, collector.enrollment.approve, collector.enrollment.revoke, collector.epoch.authorize | CAP-05-01 approve | ORG-ADMIN |
| collector.submit | CAP-05-02 submit **and** CAP-06-01 submit | COLLECTOR |
| collector.observe | CAP-05-02 observe | COLLECTOR |
| collector.read | CAP-05-02 read | CUSTODIAN |
| collector.provenance.read, vault.read | CAP-08-02 read | CUSTODIAN, FORENSIC, INCIDENT, ANALYST, CTI, AUDITOR, VERIFIER |
| asset.manage | CAP-04-01 manage | ORG-ADMIN, SOC-MANAGER |
| asset.read | CAP-04-01 manage or read | adds ANALYST, INCIDENT, FORENSIC, CTI, COLLECTOR |
| asset.resolve | CAP-04-02 read | SOC-MANAGER, ANALYST, INCIDENT, CTI |
| vault.register | CAP-08-01 request or execute | CUSTODIAN, WORKER |
| vault.retention.request | CAP-08-03 request | CUSTODIAN |
| vault.recover | CAP-08-01 execute | WORKER |

**Separation of duties.** These rules hold regardless of roles; they are enforced in code and, where expressible, in the database:

- a profile author never approves the profile;
- an enrollment requester and the collector principal never approve the enrollment;
- the proposing collector principal never authorizes its own restart, even with ORG-ADMIN (mutation M09).

## 5. Events

| Kind | Detail |
|---|---|
| Audit actions (product hash chain, payload-free) | `collector.source.register`, `collector.profile.propose`, `collector.profile.approve`, `collector.enrollment.request`, `collector.enrollment.decide`, `collector.enrollment.revoke`, `collector.epoch.authorize`, `collector.submit`, `asset.register`, `asset.revise`, `asset.alias.add`, `asset.alias.retire`, `asset.resolve`, `asset.attribute_source`, `vault.read_original`, `vault.read_derived`, `vault.register`, `vault.inspect_archive`, `vault.retention.request`, `vault.recover_staging`. MEC06 outcomes are mapped onto the closed product set (SUCCESS, DENIED, FAILED, CONFLICT, PENDING); the specific outcome is in `detail`. Denials and integrity failures are written in their own transaction, so they survive the caller's rollback (cf. DR-02). |
| Outbox | No new work kinds. An admitted DATA submission produces the product's existing `SEAL_EVIDENCE` item through `EvidenceService.accept`. Heartbeats, holds, rejections and conflicts produce no outbox item. |
| Downstream (not implemented) | M14 gap interpretation should read `collector_observation` (`gap_from`/`gap_to`, `LATE_FILL`, heartbeat times) and `collector_epoch.coverage_note`. No event bus exists in the product; integration decides whether M14 polls or a new outbox kind is introduced. |

## 6. Missing M02/M04 capabilities mapped to integration requirements

| Gap | Requirement |
|---|---|
| M02 tenant lifecycle: suspension/archival (proposed/active/suspended/archived) is not in the product | INT-REQ-09: collectors, enrollments and vault reads must deny when the tenant is not ACTIVE. Today the product's session resolution already refuses inactive tenants; no MEC06 change is needed if that remains the only entry point. |
| M02 membership revocation (US-M02-002) | INT-REQ-10: revoking the collector principal's membership must stop submissions. Covered transitively: the product session check fails and `_load_enrollment` binds to the session principal. Add an explicit regression test when US-M02-002 lands. |
| M04 asset lifecycle PROPOSED and registration evidence | INT-REQ-11: decide whether asset registration needs a proposal and approval step and an evidence attachment. MEC06 registers ACTIVE for ORG-ADMIN or SOC-MANAGER (CAP-04-01 manage). |
| M04 alias dispute resolution workflow | INT-REQ-12: DISPUTED aliases have no resolution path (only retire). A reviewer workflow (M10 ENT-CONFLICT) is required; MEC06 does not create ENT-CONFLICT rows. |
| M04 collectors see only their own assignment (ENT-ASSET access boundary) | INT-REQ-13: `asset.read` for ACT-COLLECTOR should be projected to attributed assets of its enrolled sources. No collector read endpoint is exposed yet. |
| M01 service-principal credentials | INT-REQ-14: collectors authenticate with the product password session (laboratory). Service credentials, token ages and revocation propagation are PD-01. |
